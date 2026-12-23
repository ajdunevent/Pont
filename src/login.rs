use crate::api::{self, ApiError, Client, Cookies, HumanVerification, TWO_PASSWORD_MODE};
use crate::keys;
use anyhow::{Result, anyhow, bail};
use proton_crypto::new_srp_provider;
use proton_crypto::srp::SRPProvider;
use proton_crypto_account::salts::Salts;
use std::sync::Arc;

const FREE_PLAN: &str =
    "This account is on a free plan. Pont, like Proton Mail Bridge, needs a paid Proton Mail plan.";

pub struct SignedIn {
    pub client: Client,
    pub user: api::User,
    pub addresses: Vec<api::Address>,
    pub key_secret: zeroize::Zeroizing<Vec<u8>>,
}

/// What a sign-in needs from the user next.
pub enum Step {
    /// Open the URL in a browser, complete it, then continue with any
    /// input.
    HumanVerification(String),
    TwoFactor,
    MailboxPassword,
    Done(Box<SignedIn>),
}

enum Stage {
    Verify(HumanVerification),
    TwoFactor(api::Auth),
    MailboxPassword(api::Auth),
    Finished,
}

/// A sign-in in progress. Each step is a separate call, so a window can
/// ask for the next input between them.
pub struct SignIn {
    client: Client,
    username: String,
    /// Wiped when the sign-in ends.
    password: zeroize::Zeroizing<String>,
    /// Sent again with the first user fetch (Bridge's `GetUserWithHV`).
    hv: Option<HumanVerification>,
    stage: Stage,
}

fn explain(e: anyhow::Error) -> anyhow::Error {
    match e.downcast_ref::<ApiError>() {
        Some(api) if api.code == api::CODE_PAID_PLAN_REQUIRED => anyhow!(FREE_PLAN),
        Some(api) if api.code == api::CODE_UNKNOWN_PRODUCT => anyhow!(
            "Proton does not accept Pont's app identity ({}). Proton only accepts product names it knows; \
             see \"App identity\" in README.md. PONT_APP_VERSION overrides the identity.",
            api.message
        ),
        Some(api) if api.code == api::CODE_PASSWORD_WRONG => anyhow!("{}", api.message),
        _ => e,
    }
}

impl SignIn {
    pub async fn start(
        app_version: String,
        username: &str,
        password: &str,
    ) -> Result<(Self, Step)> {
        let mut this = Self {
            client: Client::new(app_version, Arc::new(Cookies::for_device()))?,
            username: username.to_owned(),
            password: zeroize::Zeroizing::new(password.to_owned()),
            hv: None,
            stage: Stage::Finished,
        };
        let step = this.authenticate().await.map_err(explain)?;
        Ok((this, step))
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    /// Tried once more after human verification.
    async fn authenticate(&mut self) -> Result<Step> {
        let srp = new_srp_provider();
        let info = self.client.auth_info(&self.username).await?;
        let proof = srp
            .generate_client_proof(
                &self.username,
                &self.password,
                info.version,
                &info.salt,
                &info.modulus,
                &info.server_ephemeral,
            )
            .map_err(|e| anyhow!("computing the SRP proof: {e}"))?;
        let result = self
            .client
            .auth(
                &self.username,
                &proof.ephemeral,
                &proof.proof,
                &info.srp_session,
                self.hv.as_ref(),
            )
            .await;
        let auth = match result {
            Ok(auth) => auth,
            Err(e) => {
                let asked = e
                    .downcast_ref::<ApiError>()
                    .and_then(ApiError::human_verification);
                return match (asked, &self.hv) {
                    (Some(asked), None) => {
                        let url = asked.url();
                        self.stage = Stage::Verify(asked);
                        Ok(Step::HumanVerification(url))
                    }
                    _ => Err(e),
                };
            }
        };
        if !proof.compare_server_proof(&auth.server_proof) {
            bail!("Proton's server proof does not match; refusing the session");
        }
        if auth.two_factor.totp() {
            self.stage = Stage::TwoFactor(auth);
            return Ok(Step::TwoFactor);
        }
        if auth.two_factor.security_key() {
            bail!(
                "This account signs in with a security key only. Pont needs an authenticator app (TOTP) as well."
            );
        }
        self.after_two_factor(auth).await
    }

    async fn after_two_factor(&mut self, auth: api::Auth) -> Result<Step> {
        let user = self.client.user(self.hv.as_ref()).await?;
        if !user.has_paid_mail() {
            bail!(FREE_PLAN);
        }
        if auth.password_mode == TWO_PASSWORD_MODE {
            self.stage = Stage::MailboxPassword(auth);
            return Ok(Step::MailboxPassword);
        }
        let password = self.password.clone();
        self.unlock(user, password.as_str()).await
    }

    async fn unlock(&mut self, user: api::User, mailbox_password: &str) -> Result<Step> {
        let primary = user
            .keys
            .iter()
            .find(|k| k.primary)
            .or_else(|| user.keys.first())
            .ok_or_else(|| anyhow!("the account has no user key"))?;
        let salts = Salts::new(self.client.key_salts().await?);
        let secret = salts
            .salt_for_key(
                &new_srp_provider(),
                &primary.id,
                mailbox_password.as_bytes(),
            )
            .map_err(|e| anyhow!("deriving the key passphrase: {e}"))?;
        let key_secret = zeroize::Zeroizing::new(secret.as_bytes().to_vec());
        let addresses = self.client.addresses().await?;
        keys::unlock(&user, &addresses, &key_secret)?;
        self.stage = Stage::Finished;
        let client = std::mem::replace(
            &mut self.client,
            Client::new(String::new(), Arc::new(Cookies::for_device()))?,
        );
        Ok(Step::Done(Box::new(SignedIn {
            client,
            user,
            addresses,
            key_secret,
        })))
    }

    /// Continues after the step last returned. A wrong two-factor code or
    /// mailbox password leaves the step in place, so it can be retried.
    pub async fn submit(&mut self, input: &str) -> Result<Step> {
        let stage = std::mem::replace(&mut self.stage, Stage::Finished);
        let result = match stage {
            Stage::Verify(hv) => {
                self.hv = Some(hv);
                self.authenticate().await
            }
            Stage::TwoFactor(auth) => match self.client.auth_2fa(input.trim()).await {
                Ok(()) => self.after_two_factor(auth).await,
                Err(e) => {
                    self.stage = Stage::TwoFactor(auth);
                    Err(e.context("The two-factor code was not accepted"))
                }
            },
            Stage::MailboxPassword(auth) => {
                // A failure here leaves the step in place too, so a network
                // error does not restart the whole sign-in.
                let user = match self.client.user(self.hv.as_ref()).await {
                    Ok(user) => user,
                    Err(e) => {
                        self.stage = Stage::MailboxPassword(auth);
                        return Err(explain(e));
                    }
                };
                match self.unlock(user, input).await {
                    Ok(step) => Ok(step),
                    Err(e) => {
                        self.stage = Stage::MailboxPassword(auth);
                        Err(e.context("The mailbox password did not unlock the account"))
                    }
                }
            }
            Stage::Finished => bail!("No sign-in is waiting for input"),
        };
        result.map_err(explain)
    }
}
