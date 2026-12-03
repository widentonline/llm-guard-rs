//! Masks personal data, cloud credentials and tokens in prompts bound for a
//! model, and refuses a prompt carrying an instruction aimed at the model
//! rather than at the reader.
//!
//! The library has no HTTP server and no async runtime: a service embedding the
//! guard in its own request path should not inherit either. The proxy is behind
//! the `bin` feature.
//!
//! ```
//! use llm_guard_rs::{Guard, Policy};
//!
//! let guard = Guard::new(
//!     Policy::builder()
//!         .mask_pii(true)
//!         .mask_cloud_credentials(true)
//!         .block_prompt_injection(true)
//!         .build(),
//! );
//!
//! let checked = guard.inspect("Analyse the log with AKIAIOSFODNN7EXAMPLE for client 192.168.1.40")?;
//!
//! assert!(!checked.blocked());
//! assert_eq!(
//!     checked.sanitised(),
//!     "Analyse the log with [REDACTED_AWS_KEY] for client [REDACTED_IP]",
//! );
//! # Ok::<(), llm_guard_rs::Error>(())
//! ```

pub mod audit;
pub mod detect;
pub mod finding;
pub mod mask;
pub mod policy;
pub mod quota;

#[cfg(feature = "bin")]
pub mod config;
#[cfg(feature = "bin")]
pub mod proxy;

pub use audit::{AuditLog, Decision, Record};
pub use detect::Detector;
pub use finding::{Category, Finding, Group, Severity};
pub use policy::{Action, Policy, PolicyBuilder};
pub use quota::{estimate_tokens, Quota, Spend};

/// The tenant a quota is charged to when [`Guard::inspect`] is used, which
/// takes no tenant. A single-tenant deployment never needs to know this exists.
pub const DEFAULT_TENANT: &str = "default";

/// What went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The tenant's budget cannot cover this prompt. Nothing was charged.
    QuotaExceeded {
        tenant: String,
        requested: u64,
        spent: u64,
        limit: u64,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::QuotaExceeded {
                tenant,
                requested,
                spent,
                limit,
            } => write!(
                f,
                "{tenant} has a budget of {limit} estimated tokens; this prompt of {requested} \
                 would take it to {spent}",
            ),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// The result of inspecting one piece of text.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    sanitised: String,
    findings: Vec<Finding>,
    blocked: bool,
    reasons: Vec<String>,
    estimated_tokens: u64,
    spend: Option<Spend>,
    masked: bool,
}

impl Checked {
    /// The text to send on. Equal to the input when nothing was masked.
    ///
    /// Still returned when the request is blocked, so a caller logging both can
    /// show what would have gone out; a blocked prompt must not be sent, which
    /// is what [`Checked::blocked`] is for.
    pub fn sanitised(&self) -> &str {
        &self.sanitised
    }

    /// Takes ownership of the sanitised text, for a caller that is about to
    /// move it into a request body.
    pub fn into_sanitised(self) -> String {
        self.sanitised
    }

    pub fn blocked(&self) -> bool {
        self.blocked
    }

    /// Why it was blocked, in a form that can go to a client. One line per
    /// rule that fired; empty when nothing was blocked.
    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// True when the text was changed. False for a prompt that was clean and
    /// for one that was blocked, which is refused rather than rewritten.
    ///
    /// Recorded at construction rather than derived here: the original is
    /// deliberately not kept, because holding the unmasked prompt in the
    /// result is the thing this library exists to avoid.
    pub fn was_masked(&self) -> bool {
        self.masked
    }

    pub fn estimated_tokens(&self) -> u64 {
        self.estimated_tokens
    }

    /// The quota position after this prompt, when a quota is configured.
    pub fn spend(&self) -> Option<Spend> {
        self.spend
    }

    pub fn decision(&self) -> Decision {
        if self.blocked {
            Decision::Blocked
        } else if self.findings.is_empty() {
            Decision::Allowed
        } else {
            Decision::Masked
        }
    }

    /// An audit record for this result. The caller adds the route and model.
    pub fn record(&self, policy: &Policy) -> Record {
        let mut record = Record::new(self.decision(), self.estimated_tokens)
            .with_findings(&self.findings, |group| policy.action(group))
            .reasons(self.reasons.clone());

        if let Some(spend) = self.spend {
            record = record.spend(spend.spent, spend.limit);
        }

        record
    }
}

/// Applies a [`Policy`] to text.
///
/// Build one and keep it: the constructor compiles the regex set and the
/// Aho-Corasick automaton. Inspecting is `&self` and holds no per-request
/// state beyond the quota counters, so one guard serves every thread.
pub struct Guard {
    policy: Policy,
    detector: Detector,
    quota: Quota,
}

impl Guard {
    pub fn new(policy: Policy) -> Self {
        let detector = Detector::with_phrases(policy.injection_phrases());
        let quota = Quota::with_window(
            policy.max_tokens_per_tenant(),
            policy.quota_window_seconds(),
        );

        Self {
            policy,
            detector,
            quota,
        }
    }

    /// The strict default policy.
    pub fn strict() -> Self {
        Self::new(Policy::default())
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn quota(&self) -> &Quota {
        &self.quota
    }

    /// Inspects `text`, charging any quota to [`DEFAULT_TENANT`].
    pub fn inspect(&self, text: &str) -> Result<Checked> {
        self.inspect_for(DEFAULT_TENANT, text)
    }

    /// Inspects `text` on behalf of `tenant`.
    ///
    /// The order matters: the quota is charged first, before the scan, because
    /// an oversized prompt should be refused without spending the CPU to scan
    /// it — that is what makes the budget a defence rather than a report. A
    /// refused prompt is not charged.
    pub fn inspect_for(&self, tenant: &str, text: &str) -> Result<Checked> {
        let estimated_tokens = estimate_tokens(text);

        let spend = match self.quota.charge(tenant, estimated_tokens) {
            Ok(spend) => spend,
            Err(over) => {
                return Err(Error::QuotaExceeded {
                    tenant: tenant.to_owned(),
                    requested: estimated_tokens,
                    spent: over.spent,
                    limit: over.limit.unwrap_or(0),
                })
            }
        };

        let findings = if self.policy.scans_nothing() {
            Vec::new()
        } else {
            self.detector.scan(text)
        };

        let blocked: Vec<&Finding> = findings
            .iter()
            .filter(|finding| self.policy.action(finding.group()) == Action::Block)
            .collect();

        let reasons = blocked.iter().map(|finding| reason(finding)).collect();
        let is_blocked = !blocked.is_empty();

        // A blocked prompt is not rewritten. Masking it would produce text that
        // reads as though the instruction had been accepted, and nothing is
        // going to send it anyway.
        let sanitised = if is_blocked {
            text.to_owned()
        } else {
            mask::apply(text, &findings, &self.policy)
        };

        Ok(Checked {
            masked: sanitised != text,
            sanitised,
            findings,
            blocked: is_blocked,
            reasons,
            estimated_tokens,
            spend: Some(spend),
        })
    }

    /// Inspects several pieces of text as one request — the messages of a chat
    /// completion, say — charging the quota once for the lot.
    ///
    /// This is what makes indirect injection catchable: a retrieved document
    /// pasted into a `system` or `tool` message is scanned on the same terms as
    /// what the user typed, because the guard is given all of it.
    pub fn inspect_all(&self, tenant: &str, texts: &[&str]) -> Result<Vec<Checked>> {
        let total: u64 = texts.iter().map(|text| estimate_tokens(text)).sum();

        if let Some(limit) = self.policy.max_tokens_per_tenant() {
            // Charged as one unit: charging each message separately would let a
            // request through whose first half fits and whose second does not,
            // having already spent the budget.
            match self.quota.charge(tenant, total) {
                Ok(_) => {}
                Err(over) => {
                    return Err(Error::QuotaExceeded {
                        tenant: tenant.to_owned(),
                        requested: total,
                        spent: over.spent,
                        limit,
                    })
                }
            }
        }

        Ok(texts.iter().map(|text| self.inspect_text(text)).collect())
    }

    /// The scan and the policy, without touching the quota.
    fn inspect_text(&self, text: &str) -> Checked {
        let findings = if self.policy.scans_nothing() {
            Vec::new()
        } else {
            self.detector.scan(text)
        };

        let blocked: Vec<&Finding> = findings
            .iter()
            .filter(|finding| self.policy.action(finding.group()) == Action::Block)
            .collect();

        let reasons: Vec<String> = blocked.iter().map(|finding| reason(finding)).collect();
        let is_blocked = !blocked.is_empty();

        let sanitised = if is_blocked {
            text.to_owned()
        } else {
            mask::apply(text, &findings, &self.policy)
        };

        Checked {
            masked: sanitised != text,
            sanitised,
            findings,
            blocked: is_blocked,
            reasons,
            estimated_tokens: estimate_tokens(text),
            spend: None,
        }
    }
}

impl Default for Guard {
    fn default() -> Self {
        Self::strict()
    }
}

/// A line a client can be shown.
///
/// For an injection it names the phrase, which came from the policy rather than
/// from the prompt. For anything else it names the category only: telling a
/// caller which key it was would defeat the redaction.
fn reason(finding: &Finding) -> String {
    match finding.category {
        Category::PromptInjection => match &finding.detail {
            Some(phrase) => format!("the prompt contains the instruction `{phrase}`"),
            None => "the prompt contains an instruction aimed at the model".to_owned(),
        },
        category => format!(
            "the prompt contains a {}",
            category.as_str().replace('_', " ")
        ),
    }
}
