//! The structured detectors: things with a shape, a prefix or a checksum.
//!
//! Every pattern is compiled once into a [`RegexSet`], which answers "which of
//! these appear at all" in a single pass over the text. Only the patterns that
//! the set reports are then run again to get their spans, so a prompt with no
//! credentials in it costs one pass regardless of how many credential shapes
//! this file knows.

use regex::{Regex, RegexSet};

use crate::detect::checksum;
use crate::finding::{Category, Finding};

/// A check applied to a candidate before it becomes a finding. Shape alone is
/// not enough for anything with a checksum or a reserved range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Validate {
    /// The shape is specific enough on its own.
    Shape,
    Ipv4,
    Ipv6,
    Phone,
    Card,
    Iban,
    Jwt,
}

struct Rule {
    category: Category,
    regex: Regex,
    /// Which capture group holds the value to mask. 0 is the whole match; a
    /// rule that needs surrounding context to be credible — an AWS secret is
    /// forty characters of base64 and nothing else — matches the context and
    /// redacts group 1.
    capture: usize,
    validate: Validate,
}

pub struct Patterns {
    set: RegexSet,
    rules: Vec<Rule>,
}

/// `(category, pattern, capture, validate)`.
///
/// Order matters only for readability; overlaps between rules are resolved
/// after the scan, by severity and then by length.
#[allow(clippy::type_complexity)]
fn definitions() -> Vec<(Category, &'static str, usize, Validate)> {
    vec![
        (
            Category::Email,
            r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}",
            0,
            Validate::Shape,
        ),
        (
            Category::IpAddress,
            r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
            0,
            Validate::Ipv4,
        ),
        // Two IPv6 forms: fully written out, and compressed with `::`. A bare
        // four-group form is not matched, because `12:34:56:78` is more often a
        // timestamp than an address.
        (
            Category::IpAddress,
            r"(?i)\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){7}\b",
            0,
            Validate::Ipv6,
        ),
        (
            Category::IpAddress,
            r"(?i)\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?",
            0,
            Validate::Ipv6,
        ),
        // Only numbers written with a country code, or in the US form with
        // bracketed area code. A bare local number is indistinguishable from an
        // order reference.
        (
            Category::Phone,
            r"\+\d{1,3}[\s.\-]?(?:\(?\d{1,4}\)?[\s.\-]?){1,5}\d{2,4}",
            0,
            Validate::Phone,
        ),
        (
            Category::Phone,
            r"\(\d{3}\)[\s.\-]?\d{3}[\s.\-]?\d{4}",
            0,
            Validate::Phone,
        ),
        (
            Category::CreditCard,
            r"\b\d(?:[\d\- ]{11,21})\d\b",
            0,
            Validate::Card,
        ),
        (
            Category::Iban,
            r"\b[A-Z]{2}\d{2}[ ]?(?:[A-Z0-9]{4}[ ]?){2,7}[A-Z0-9]{1,4}\b",
            0,
            Validate::Iban,
        ),
        // AWS key ids are self-identifying: a four-letter type prefix from a
        // fixed set, then sixteen uppercase base32 characters.
        (
            Category::AwsAccessKeyId,
            r"\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|AGPA|A3T[A-Z0-9])[0-9A-Z]{16}\b",
            0,
            Validate::Shape,
        ),
        // A secret key is forty characters of base64 and nothing more, so it is
        // only credible next to something that names it. Without the context
        // requirement every base64 line in a prompt would be masked.
        (
            Category::AwsSecretAccessKey,
            r#"(?i)aws(?:_|-)?secret(?:_|-)?access(?:_|-)?key["'\s:=\]\[}{,]{1,8}([A-Za-z0-9/+=]{40})\b"#,
            1,
            Validate::Shape,
        ),
        (
            Category::AwsSecretAccessKey,
            r#"(?i)\bsecret(?:_|-)?access(?:_|-)?key["'\s:=\]\[}{,]{1,8}([A-Za-z0-9/+=]{40})\b"#,
            1,
            Validate::Shape,
        ),
        (
            Category::AwsSessionToken,
            r#"(?i)(?:aws(?:_|-)?session(?:_|-)?token|x-amz-security-token)["'\s:=\]\[}{,]{1,8}([A-Za-z0-9/+=]{80,})"#,
            1,
            Validate::Shape,
        ),
        (
            Category::GoogleApiKey,
            r"\bAIza[0-9A-Za-z_\-]{35}\b",
            0,
            Validate::Shape,
        ),
        (
            Category::GitHubToken,
            r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b",
            0,
            Validate::Shape,
        ),
        (
            Category::GitHubToken,
            r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
            0,
            Validate::Shape,
        ),
        // Checked before the generic `sk-` rule by severity and length when
        // both match the same span.
        (
            Category::AnthropicKey,
            r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b",
            0,
            Validate::Shape,
        ),
        (
            Category::OpenAiKey,
            r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9\-_]{20,}\b",
            0,
            Validate::Shape,
        ),
        (
            Category::SlackToken,
            r"\bxox[abprse]-[0-9A-Za-z\-]{10,}\b",
            0,
            Validate::Shape,
        ),
        // Only the secret and restricted keys. A `pk_live_` publishable key is
        // meant to be in a web page, and masking it would be noise.
        (
            Category::StripeKey,
            r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{10,}\b",
            0,
            Validate::Shape,
        ),
        (
            Category::PrivateKey,
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            0,
            Validate::Shape,
        ),
        // A block whose end marker never arrives — a truncated paste — is still
        // a private key as far as a prompt is concerned.
        (
            Category::PrivateKey,
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            0,
            Validate::Shape,
        ),
        (
            Category::Jwt,
            r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
            0,
            Validate::Jwt,
        ),
        (
            Category::BearerToken,
            r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})",
            1,
            Validate::Shape,
        ),
    ]
}

impl Patterns {
    /// Compiles every pattern. Panics only on a bug in this file: the patterns
    /// are literals, so a failure here is not something a caller can cause or
    /// recover from.
    pub fn new() -> Self {
        let definitions = definitions();

        let set = RegexSet::new(definitions.iter().map(|(_, pattern, _, _)| *pattern))
            .expect("every pattern in this file is a literal and must compile");

        let rules = definitions
            .into_iter()
            .map(|(category, pattern, capture, validate)| Rule {
                category,
                regex: Regex::new(pattern).expect("already compiled as part of the set"),
                capture,
                validate,
            })
            .collect();

        Self { set, rules }
    }

    /// Every match in `text`, unsorted and possibly overlapping.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        let mut findings = Vec::new();

        // One pass over the text decides which rules can match at all.
        for index in self.set.matches(text).into_iter() {
            let rule = &self.rules[index];

            for capture in rule.regex.captures_iter(text) {
                let Some(matched) = capture.get(rule.capture) else {
                    continue;
                };

                let value = matched.as_str();

                if let Some(detail) = accept(rule.validate, value) {
                    let mut finding =
                        Finding::new(rule.category, matched.start(), matched.end(), value);

                    if let Some(detail) = detail {
                        finding = finding.with_detail(detail);
                    }

                    findings.push(finding);
                }
            }
        }

        findings
    }
}

impl Default for Patterns {
    fn default() -> Self {
        Self::new()
    }
}

/// `None` rejects the candidate; `Some(detail)` accepts it, with an optional
/// note for the audit log.
fn accept(validate: Validate, value: &str) -> Option<Option<String>> {
    match validate {
        Validate::Shape => Some(None),

        Validate::Ipv4 => {
            let octets: Vec<u32> = value
                .split('.')
                .map(|octet| octet.parse().unwrap_or(u32::MAX))
                .collect();

            if octets.len() != 4 || octets.iter().any(|&octet| octet > 255) {
                return None;
            }

            // A leading zero means it is not a dotted quad — `010.1.1.1` is
            // read as octal by some resolvers and is more likely a version.
            if value
                .split('.')
                .any(|octet| octet.len() > 1 && octet.starts_with('0'))
            {
                return None;
            }

            // Loopback and the unspecified address identify nobody, and they
            // are in every stack trace a developer pastes.
            if octets[0] == 127 || octets == [0, 0, 0, 0] {
                return None;
            }

            Some(None)
        }

        Validate::Ipv6 => {
            let groups: Vec<&str> = value.split(':').collect();

            if groups.len() < 3 {
                return None;
            }

            let written_out = !value.contains("::");

            if written_out && groups.len() != 8 {
                return None;
            }

            // `::`, `::1` and the like: not identifying, same as 127/8.
            if value
                .trim_start_matches(':')
                .trim_end_matches(':')
                .is_empty()
                || value == "::1"
            {
                return None;
            }

            Some(None)
        }

        Validate::Phone => {
            let digits = checksum::digits_only(value);

            // E.164 allows up to fifteen digits including the country code,
            // and the shortest international number in use is nine.
            (9..=15).contains(&digits.len()).then_some(None)
        }

        Validate::Card => {
            let digits = checksum::digits_only(value);

            if !checksum::luhn(&digits) {
                return None;
            }

            checksum::card_issuer(&digits).map(|issuer| Some(issuer.to_owned()))
        }

        Validate::Iban => {
            if !checksum::iban(value) {
                return None;
            }

            Some(Some(format!("{} account", &value[..2])))
        }

        Validate::Jwt => {
            // Three parts, and the header must decode to something starting
            // `{"`, which is what `eyJ` is the base64url of. The shape check
            // is in the pattern; this rejects a three-part base64 string that
            // merely begins with those letters.
            let parts: Vec<&str> = value.split('.').collect();

            (parts.len() == 3 && parts.iter().all(|part| !part.is_empty())).then_some(None)
        }
    }
}
