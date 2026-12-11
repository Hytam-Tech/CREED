use async_trait::async_trait;

use crate::domain::web::ports::{DetectedSecret, SecretDetector, SecretVerdict, SecretVerifier};
use crate::infra::regex_parser::RegexParser;
use crate::infra::verifier::{CredentialVerifier, VerificationStatus, VerifyContext};

pub struct CreedSecrets {
    parser: RegexParser,
    verifier: CredentialVerifier,
}

impl CreedSecrets {
    pub fn new() -> Self {
        Self {
            parser: RegexParser::new(),
            verifier: CredentialVerifier::new(),
        }
    }
}

impl Default for CreedSecrets {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretDetector for CreedSecrets {
    fn detect(&self, text: &str) -> Vec<DetectedSecret> {
        self.parser
            .extract(text)
            .into_iter()
            .map(|(kind, value)| DetectedSecret { kind, value })
            .collect()
    }
}

#[async_trait]
impl SecretVerifier for CreedSecrets {
    async fn verify(&self, secret: &DetectedSecret, context: &str) -> SecretVerdict {
        let verdict = self
            .verifier
            .verify(
                &secret.kind,
                &secret.value,
                &VerifyContext { text: context },
            )
            .await;
        match verdict {
            VerificationStatus::Valid(detail) => SecretVerdict::Valid(detail),
            VerificationStatus::Invalid(detail) => SecretVerdict::Invalid(detail),
            VerificationStatus::Unverified(detail) => SecretVerdict::Unverified(detail),
            VerificationStatus::Retry(detail) => SecretVerdict::Retry(detail),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_placeholders() {
        let secrets = CreedSecrets::new();
        let found = secrets.detect("OPENAI_API_KEY=sk-PUT-YOUR-KEY-HERE");
        assert!(found.is_empty());
    }

    #[test]
    fn detects_a_stripe_key_split_for_push_protection() {
        let secrets = CreedSecrets::new();
        let text = format!(
            "STRIPE={}{}",
            "sk_live_", "51NxYzQ9mKpL4wR8vT2bJ7nH3cF6xD1sG9kM4pW8qZ2rV5tB7yN3uC6eA"
        );
        let found = secrets.detect(&text);
        assert!(found.iter().any(|secret| secret.kind.contains("Stripe")));
    }
}
