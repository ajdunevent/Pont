//! The servers' certificate. Mail clients get only STARTTLS, so a
//! self-signed certificate is created once and kept in the keyring while
//! any account remains; clients accept it after their first certificate
//! warning.

use anyhow::{Context, Result, anyhow};
use std::sync::Arc;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{self, ServerConfig};

/// (certificate PEM, private key PEM).
pub fn new_certificate() -> Result<(String, String)> {
    let made =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .map_err(|e| anyhow!("creating the IMAP certificate: {e}"))?;
    Ok((made.cert.pem(), made.signing_key.serialize_pem()))
}

/// SHA-256 of the certificate, as colon-separated uppercase hex: the form
/// certificate dialogs show.
pub fn fingerprint(cert_pem: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes()).ok()?;
    let digest = Sha256::digest(cert.as_ref());
    Some(
        digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub fn server_config(cert_pem: &str, key_pem: &str) -> Result<Arc<ServerConfig>> {
    let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes())
        .map_err(|e| anyhow!("reading the IMAP certificate: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| anyhow!("reading the IMAP certificate's key: {e}"))?;
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("choosing TLS versions")?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .context("loading the IMAP certificate")?;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    #[test]
    fn fingerprint_is_colon_separated_sha256() {
        let (cert, _) = super::new_certificate().unwrap();
        let fingerprint = super::fingerprint(&cert).unwrap();
        let parts: Vec<&str> = fingerprint.split(':').collect();
        assert_eq!(parts.len(), 32);
        assert!(parts.iter().all(|p| {
            p.len() == 2
                && p.chars()
                    .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
        }));
    }
}
