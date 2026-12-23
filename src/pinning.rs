//! Bridge's TLS pinning (internal/dialer/dialer_pinning.go): Proton's API
//! must present one of these public keys, on top of the usual certificate
//! checks, so a certificate authority that issues a certificate for
//! Proton's domains, or a proxy that intercepts HTTPS, cannot read the
//! session. Pin mismatches are not reported to Proton, unlike in Bridge.

use base64::Engine;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{self, DigitallySignedStruct, SignatureScheme};

/// Bridge's `TrustedAPIPins` (base64 SHA-256 of each key's SPKI) for
/// Proton's API domains and the alternative-routing proxies, taken by
/// build.rs from third_party/proton-bridge/dialer_pinning.go. Proton keeps
/// hot and cold backups there so it can change keys without breaking
/// clients.
pub use generated::PINS;

mod generated {
    include!(concat!(env!("OUT_DIR"), "/pins.rs"));
}

/// The pin of a certificate's public key, as `PINS` writes it.
pub fn pin_of(cert: &CertificateDer<'_>) -> Option<String> {
    let cert = webpki::EndEntityCert::try_from(cert).ok()?;
    let digest = Sha256::digest(cert.subject_public_key_info().as_ref());
    Some(base64::engine::general_purpose::STANDARD.encode(digest))
}

/// The platform's certificate checks, then the pins.
#[derive(Debug)]
pub struct Pinned {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<String>,
}

impl Pinned {
    pub fn new(inner: Arc<dyn ServerCertVerifier>, pins: &[&str]) -> Self {
        Self {
            inner,
            pins: pins.iter().map(|p| (*p).to_owned()).collect(),
        }
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        match pin_of(end_entity) {
            Some(pin) if self.pins.contains(&pin) => Ok(ServerCertVerified::assertion()),
            _ => Err(rustls::Error::General(
                "Proton's server presented a key Pont does not trust; something between this device and Proton may be intercepting the connection".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Bridge's check for its proxies (`CheckCertificate` with chain
/// verification skipped): their certificates are self-signed, so only the
/// pinned key and the handshake signature are checked.
#[derive(Debug)]
pub struct PinsOnly {
    pins: Vec<String>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinsOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match pin_of(end_entity) {
            Some(pin) if self.pins.contains(&pin) => Ok(ServerCertVerified::assertion()),
            _ => Err(rustls::Error::General(
                "the proxy presented a key Pont does not trust".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The TLS settings for Proton's proxies. Bridge reaches them over
/// HTTP/1.1 only, naming the proxy in TLS and the API in the Host header.
pub fn proxy_config() -> anyhow::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = PinsOnly {
        pins: PINS.iter().map(|p| (*p).to_owned()).collect(),
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// The TLS settings for talking to Proton: the platform's trust store, as
/// reqwest uses by default, plus the pins.
pub fn client_config() -> anyhow::Result<rustls::ClientConfig> {
    config_with(&PINS)
}

fn config_with(pins: &[&str]) -> anyhow::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let platform = rustls_platform_verifier::Verifier::new(provider.clone())?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned::new(Arc::new(platform), pins)))
        .with_no_client_auth();
    // reqwest negotiates HTTP/2 only if the preconfigured TLS offers it.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::pki_types::pem::PemObject;

    /// Accepts every chain, so only the pins decide.
    #[derive(Debug)]
    struct AcceptAll;

    impl ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    #[test]
    fn only_pinned_keys_are_accepted() {
        let (pem, _) = crate::tls::new_certificate().unwrap();
        let cert = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let pin = pin_of(&cert).unwrap();
        let name = ServerName::try_from("mail-api.proton.me").unwrap();
        let check = |pins: &[&str]| {
            Pinned::new(Arc::new(AcceptAll), pins).verify_server_cert(
                &cert,
                &[],
                &name,
                &[],
                UnixTime::now(),
            )
        };
        assert!(check(&[pin.as_str()]).is_ok());
        assert!(check(&PINS).is_err());
    }

    #[test]
    fn proxies_need_a_pinned_key_and_nothing_else() {
        let (pem, _) = crate::tls::new_certificate().unwrap();
        let cert = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let check = |pins: Vec<String>| {
            PinsOnly {
                pins,
                algorithms: provider.signature_verification_algorithms,
            }
            .verify_server_cert(
                &cert,
                &[],
                &ServerName::try_from("some-proxy.example").unwrap(),
                &[],
                UnixTime::now(),
            )
        };
        // Self-signed and for another name, yet accepted by its pin alone.
        assert!(check(vec![pin_of(&cert).unwrap()]).is_ok());
        assert!(check(PINS.iter().map(|p| (*p).to_owned()).collect()).is_err());
    }

    #[test]
    fn pins_are_sha256_digests() {
        for pin in PINS {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(pin)
                .unwrap();
            assert_eq!(bytes.len(), 32, "{pin}");
        }
    }

    /// Run by hand: from a network that intercepts HTTPS, Proton must be
    /// refused; from an ordinary one, it must answer.
    #[tokio::test]
    #[ignore]
    async fn live_proton() {
        let pinned = reqwest::Client::builder()
            .tls_backend_preconfigured(client_config().unwrap())
            .build()
            .unwrap();
        let result = pinned
            .get("https://mail-api.proton.me/tests/ping")
            .send()
            .await;
        println!("pinned: {result:?}");
        let plain = reqwest::Client::new()
            .get("https://mail-api.proton.me/tests/ping")
            .send()
            .await;
        println!("unpinned: {:?}", plain.map(|r| r.status()));
        // A key Proton does not use: Proton must then be refused.
        let wrong = reqwest::Client::builder()
            .tls_backend_preconfigured(
                config_with(&["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]).unwrap(),
            )
            .build()
            .unwrap();
        let refused = wrong
            .get("https://mail-api.proton.me/tests/ping")
            .send()
            .await;
        let error = refused.expect_err("Proton's keys are not in this list");
        println!("wrong pins: {error:?}");
    }
}
