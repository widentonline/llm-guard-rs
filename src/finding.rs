//! What a scan found, and what kind of thing it is.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The families a policy acts on. A policy decides per group, not per
/// category: a caller wants "no cloud credentials" rather than a list of the
/// seventeen prefixes that are one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// Data about a person: contact details, identifiers, card numbers.
    Pii,
    /// Long-lived credentials for a cloud or SaaS account.
    CloudCredential,
    /// Short-lived bearer material: JWTs, `Authorization: Bearer` values.
    Token,
    /// An instruction aimed at the model rather than at the reader.
    Injection,
}

impl Group {
    pub const ALL: [Group; 4] = [
        Group::Pii,
        Group::CloudCredential,
        Group::Token,
        Group::Injection,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Group::Pii => "pii",
            Group::CloudCredential => "cloud_credential",
            Group::Token => "token",
            Group::Injection => "injection",
        }
    }
}

impl fmt::Display for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Group {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().replace('-', "_").as_str() {
            "pii" => Ok(Group::Pii),
            "cloud_credential" | "cloud" | "credential" => Ok(Group::CloudCredential),
            "token" => Ok(Group::Token),
            "injection" | "prompt_injection" => Ok(Group::Injection),
            other => Err(format!("unknown group `{other}`")),
        }
    }
}

/// How serious a finding is. Not a CVSS score: it orders an audit log and
/// decides what a `--min-severity` flag shows, nothing more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Severity {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(format!("unknown severity `{other}`")),
        }
    }
}

/// What was found. One variant per thing the scanner can recognise, because
/// the mask token and the severity differ: an email address and a live AWS key
/// in the same prompt are not the same problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Email,
    Phone,
    IpAddress,
    CreditCard,
    Iban,
    AwsAccessKeyId,
    AwsSecretAccessKey,
    AwsSessionToken,
    GoogleApiKey,
    GitHubToken,
    OpenAiKey,
    AnthropicKey,
    SlackToken,
    StripeKey,
    PrivateKey,
    Jwt,
    BearerToken,
    PromptInjection,
}

impl Category {
    pub fn group(self) -> Group {
        match self {
            Category::Email
            | Category::Phone
            | Category::IpAddress
            | Category::CreditCard
            | Category::Iban => Group::Pii,

            Category::AwsAccessKeyId
            | Category::AwsSecretAccessKey
            | Category::AwsSessionToken
            | Category::GoogleApiKey
            | Category::GitHubToken
            | Category::OpenAiKey
            | Category::AnthropicKey
            | Category::SlackToken
            | Category::StripeKey
            | Category::PrivateKey => Group::CloudCredential,

            Category::Jwt | Category::BearerToken => Group::Token,

            Category::PromptInjection => Group::Injection,
        }
    }

    /// The text a masked value is replaced with. Stable: a caller may match on
    /// it, and a prompt that changes its placeholders between releases changes
    /// the model's output for no reason.
    pub fn placeholder(self) -> &'static str {
        match self {
            Category::Email => "[REDACTED_EMAIL]",
            Category::Phone => "[REDACTED_PHONE]",
            Category::IpAddress => "[REDACTED_IP]",
            Category::CreditCard => "[REDACTED_CARD]",
            Category::Iban => "[REDACTED_IBAN]",
            Category::AwsAccessKeyId => "[REDACTED_AWS_KEY]",
            Category::AwsSecretAccessKey => "[REDACTED_AWS_SECRET]",
            Category::AwsSessionToken => "[REDACTED_AWS_SESSION_TOKEN]",
            Category::GoogleApiKey => "[REDACTED_GOOGLE_API_KEY]",
            Category::GitHubToken => "[REDACTED_GITHUB_TOKEN]",
            Category::OpenAiKey => "[REDACTED_OPENAI_KEY]",
            Category::AnthropicKey => "[REDACTED_ANTHROPIC_KEY]",
            Category::SlackToken => "[REDACTED_SLACK_TOKEN]",
            Category::StripeKey => "[REDACTED_STRIPE_KEY]",
            Category::PrivateKey => "[REDACTED_PRIVATE_KEY]",
            Category::Jwt => "[REDACTED_JWT]",
            Category::BearerToken => "[REDACTED_BEARER_TOKEN]",
            // Never substituted: an injection is refused, not rewritten.
            // Rewriting it would leave a prompt that reads as if the
            // instruction had been accepted and then lost.
            Category::PromptInjection => "[REMOVED_INSTRUCTION]",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            // A live long-lived credential in a prompt is the worst case: it
            // reaches a model's context, and from there a log or a cache.
            Category::AwsSecretAccessKey
            | Category::AwsAccessKeyId
            | Category::PrivateKey
            | Category::StripeKey
            | Category::AnthropicKey
            | Category::OpenAiKey
            | Category::GitHubToken
            | Category::SlackToken
            | Category::GoogleApiKey => Severity::Critical,

            Category::AwsSessionToken | Category::Jwt | Category::BearerToken => Severity::High,

            Category::PromptInjection => Severity::High,

            Category::CreditCard | Category::Iban => Severity::High,

            Category::Email | Category::Phone => Severity::Medium,

            // An address is identifying in context but is also in every
            // traceroute a developer pastes, so it is the mildest of these.
            Category::IpAddress => Severity::Low,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Email => "email",
            Category::Phone => "phone",
            Category::IpAddress => "ip_address",
            Category::CreditCard => "credit_card",
            Category::Iban => "iban",
            Category::AwsAccessKeyId => "aws_access_key_id",
            Category::AwsSecretAccessKey => "aws_secret_access_key",
            Category::AwsSessionToken => "aws_session_token",
            Category::GoogleApiKey => "google_api_key",
            Category::GitHubToken => "github_token",
            Category::OpenAiKey => "openai_key",
            Category::AnthropicKey => "anthropic_key",
            Category::SlackToken => "slack_token",
            Category::StripeKey => "stripe_key",
            Category::PrivateKey => "private_key",
            Category::Jwt => "jwt",
            Category::BearerToken => "bearer_token",
            Category::PromptInjection => "prompt_injection",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One match, as a byte range over the text that was scanned.
///
/// The matched text itself is deliberately absent. A `Finding` is what goes
/// into the audit log, and the whole point of the tool is that the value does
/// not travel: a log line holding the key it redacted is the same leak one step
/// later. [`Finding::fingerprint`] is there for correlation instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub category: Category,
    /// Byte offsets into the scanned string, on character boundaries.
    pub start: usize,
    pub end: usize,
    /// First 16 hex characters of the SHA-256 of the matched value. Enough to
    /// tell "the same key again" from "a different key", and not enough to
    /// recover a key that is not already known to whoever reads the log.
    pub fingerprint: String,
    /// Why the scanner says so, where that is not obvious from the category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Finding {
    pub fn new(category: Category, start: usize, end: usize, value: &str) -> Self {
        Self {
            category,
            start,
            end,
            fingerprint: fingerprint(value),
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());

        self
    }

    pub fn group(&self) -> Group {
        self.category.group()
    }

    pub fn severity(&self) -> Severity {
        self.category.severity()
    }

    pub fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A truncated SHA-256, hex encoded.
pub fn fingerprint(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());

    hex::encode(&digest[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_category_has_a_distinct_placeholder() {
        let categories = [
            Category::Email,
            Category::Phone,
            Category::IpAddress,
            Category::CreditCard,
            Category::Iban,
            Category::AwsAccessKeyId,
            Category::AwsSecretAccessKey,
            Category::AwsSessionToken,
            Category::GoogleApiKey,
            Category::GitHubToken,
            Category::OpenAiKey,
            Category::AnthropicKey,
            Category::SlackToken,
            Category::StripeKey,
            Category::PrivateKey,
            Category::Jwt,
            Category::BearerToken,
            Category::PromptInjection,
        ];

        let mut placeholders: Vec<&str> = categories
            .iter()
            .map(|category| category.placeholder())
            .collect();

        placeholders.sort_unstable();
        let total = placeholders.len();
        placeholders.dedup();

        assert_eq!(
            placeholders.len(),
            total,
            "two categories share a placeholder"
        );

        // A placeholder that could itself be produced by a user is a way to
        // forge a redaction, so the shape is checked rather than assumed.
        for placeholder in placeholders {
            assert!(placeholder.starts_with('['), "{placeholder}");
            assert!(placeholder.ends_with(']'), "{placeholder}");
        }
    }

    #[test]
    fn a_finding_never_carries_the_value_it_found() {
        let finding = Finding::new(Category::AwsAccessKeyId, 0, 20, "AKIAIOSFODNN7EXAMPLE");
        let line = serde_json::to_string(&finding).expect("serialises");

        assert!(
            !line.contains("AKIAIOSFODNN7EXAMPLE"),
            "the audit record must not hold the secret: {line}",
        );
        assert!(line.contains(&fingerprint("AKIAIOSFODNN7EXAMPLE")));
    }

    #[test]
    fn the_same_value_fingerprints_the_same_way_and_a_different_one_does_not() {
        assert_eq!(
            fingerprint("AKIAIOSFODNN7EXAMPLE"),
            fingerprint("AKIAIOSFODNN7EXAMPLE")
        );
        assert_ne!(
            fingerprint("AKIAIOSFODNN7EXAMPLE"),
            fingerprint("AKIAIOSFODNN7EXAMPLF")
        );
        assert_eq!(fingerprint("x").len(), 16);
    }

    #[test]
    fn categories_fall_into_the_group_a_policy_acts_on() {
        assert_eq!(Category::Email.group(), Group::Pii);
        assert_eq!(Category::AwsSecretAccessKey.group(), Group::CloudCredential);
        assert_eq!(Category::Jwt.group(), Group::Token);
        assert_eq!(Category::PromptInjection.group(), Group::Injection);
    }

    #[test]
    fn a_credential_outranks_an_address() {
        assert!(Category::AwsSecretAccessKey.severity() > Category::IpAddress.severity());
        assert!(Category::CreditCard.severity() > Category::Email.severity());
    }
}
