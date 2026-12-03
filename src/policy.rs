//! What to do about what was found.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::finding::Group;

/// What happens to a group when it is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Record it and change nothing.
    Allow,
    /// Replace each match with its placeholder and let the request through.
    Mask,
    /// Refuse the request.
    Block,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Mask => "mask",
            Action::Block => "block",
        }
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Action {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "allow" | "off" | "none" => Ok(Action::Allow),
            "mask" | "redact" => Ok(Action::Mask),
            "block" | "reject" => Ok(Action::Block),
            other => Err(format!("unknown action `{other}`")),
        }
    }
}

/// The rules a [`Guard`](crate::Guard) applies.
///
/// The default is the strict one — mask everything identifying or secret,
/// refuse an injection — because a guard that defaults to permissive is a
/// guard that does nothing in the deployment where someone forgot to configure
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    actions: BTreeMap<Group, Action>,
    /// Estimated prompt tokens one tenant may spend before being refused.
    /// `None` is no limit.
    #[serde(default)]
    max_tokens_per_tenant: Option<u64>,
    /// Seconds a tenant's budget covers before it restarts.
    #[serde(default = "default_window")]
    quota_window_seconds: u64,
    /// Phrases added to the built-in injection set, matched case-insensitively.
    #[serde(default)]
    injection_phrases: Vec<String>,
}

fn default_window() -> u64 {
    crate::quota::DEFAULT_WINDOW_SECONDS
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            actions: BTreeMap::from([
                (Group::Pii, Action::Mask),
                (Group::CloudCredential, Action::Mask),
                (Group::Token, Action::Mask),
                (Group::Injection, Action::Block),
            ]),
            max_tokens_per_tenant: None,
            quota_window_seconds: default_window(),
            injection_phrases: Vec::new(),
        }
    }
}

impl Policy {
    pub fn builder() -> PolicyBuilder {
        PolicyBuilder {
            policy: Policy::default(),
        }
    }

    /// Nothing is masked and nothing is blocked. Findings are still reported,
    /// which is what makes this useful: it is the mode for measuring what a
    /// strict policy would do before turning it on.
    pub fn audit_only() -> Self {
        Self {
            actions: Group::ALL
                .iter()
                .map(|&group| (group, Action::Allow))
                .collect(),
            max_tokens_per_tenant: None,
            quota_window_seconds: default_window(),
            injection_phrases: Vec::new(),
        }
    }

    pub fn action(&self, group: Group) -> Action {
        // An unlisted group is masked rather than allowed: a config file that
        // omits a group that a later release adds must not silently let it
        // through. Injection cannot be masked, so it is blocked instead.
        self.actions.get(&group).copied().unwrap_or(match group {
            Group::Injection => Action::Block,
            _ => Action::Mask,
        })
    }

    pub fn max_tokens_per_tenant(&self) -> Option<u64> {
        self.max_tokens_per_tenant
    }

    /// Changes the budget on an existing policy, for a command-line flag that
    /// overrides a configuration file without rebuilding the rest of it.
    pub fn set_max_tokens_per_tenant(&mut self, tokens: Option<u64>) {
        self.max_tokens_per_tenant = tokens;
    }

    pub fn quota_window_seconds(&self) -> u64 {
        self.quota_window_seconds
    }

    pub fn injection_phrases(&self) -> &[String] {
        &self.injection_phrases
    }

    /// True when nothing in this policy needs a scan at all, so the guard can
    /// skip the work rather than scan and discard.
    pub fn scans_nothing(&self) -> bool {
        Group::ALL
            .iter()
            .all(|&group| self.action(group) == Action::Allow)
    }
}

/// Builds a [`Policy`]. Starts from the strict default, so each call relaxes or
/// tightens one thing rather than assembling a policy from nothing.
#[derive(Debug, Clone)]
pub struct PolicyBuilder {
    policy: Policy,
}

impl PolicyBuilder {
    /// Email addresses, phone numbers, addresses, card and account numbers.
    pub fn mask_pii(mut self, mask: bool) -> Self {
        self.policy.actions.insert(Group::Pii, enabled(mask));

        self
    }

    /// AWS, Google, GitHub, Slack, Stripe and OpenAI credentials, and private
    /// key blocks.
    pub fn mask_cloud_credentials(mut self, mask: bool) -> Self {
        self.policy
            .actions
            .insert(Group::CloudCredential, enabled(mask));

        self
    }

    /// JWTs and `Authorization: Bearer` values.
    pub fn mask_tokens(mut self, mask: bool) -> Self {
        self.policy.actions.insert(Group::Token, enabled(mask));

        self
    }

    /// Refuse a prompt carrying an instruction aimed at the model.
    pub fn block_prompt_injection(mut self, block: bool) -> Self {
        self.policy.actions.insert(
            Group::Injection,
            if block { Action::Block } else { Action::Allow },
        );

        self
    }

    /// Refuse the request outright instead of masking, for one group.
    pub fn block(mut self, group: Group) -> Self {
        self.policy.actions.insert(group, Action::Block);

        self
    }

    pub fn action(mut self, group: Group, action: Action) -> Self {
        self.policy.actions.insert(group, action);

        self
    }

    pub fn max_tokens_per_tenant(mut self, tokens: u64) -> Self {
        self.policy.max_tokens_per_tenant = Some(tokens);

        self
    }

    pub fn without_tenant_quota(mut self) -> Self {
        self.policy.max_tokens_per_tenant = None;

        self
    }

    /// How long a tenant's budget covers before it restarts. One hour by
    /// default.
    pub fn quota_window_seconds(mut self, seconds: u64) -> Self {
        self.policy.quota_window_seconds = seconds.max(1);

        self
    }

    /// Adds a phrase to the injection set. Matched case-insensitively, as a
    /// substring, in one pass with the built-in phrases.
    pub fn with_injection_phrase(mut self, phrase: impl Into<String>) -> Self {
        let phrase = phrase.into();

        if !phrase.trim().is_empty() {
            self.policy.injection_phrases.push(phrase);
        }

        self
    }

    pub fn build(self) -> Policy {
        self.policy
    }
}

fn enabled(mask: bool) -> Action {
    if mask {
        Action::Mask
    } else {
        Action::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_the_strict_one() {
        let policy = Policy::default();

        assert_eq!(policy.action(Group::Pii), Action::Mask);
        assert_eq!(policy.action(Group::CloudCredential), Action::Mask);
        assert_eq!(policy.action(Group::Token), Action::Mask);
        assert_eq!(policy.action(Group::Injection), Action::Block);
        assert!(!policy.scans_nothing());
    }

    #[test]
    fn the_builder_relaxes_one_group_at_a_time() {
        let policy = Policy::builder()
            .mask_pii(false)
            .mask_cloud_credentials(true)
            .block_prompt_injection(false)
            .max_tokens_per_tenant(120_000)
            .build();

        assert_eq!(policy.action(Group::Pii), Action::Allow);
        assert_eq!(policy.action(Group::CloudCredential), Action::Mask);
        assert_eq!(policy.action(Group::Injection), Action::Allow);
        // Untouched, so still the strict default.
        assert_eq!(policy.action(Group::Token), Action::Mask);
        assert_eq!(policy.max_tokens_per_tenant(), Some(120_000));
    }

    #[test]
    fn a_group_a_config_file_forgets_is_masked_not_allowed() {
        // A policy deserialised from a file written against an earlier release
        // lists only the groups that existed then. The groups it does not
        // mention must not become holes.
        let policy: Policy =
            serde_json::from_str(r#"{"actions":{"pii":"allow"}}"#).expect("parses");

        assert_eq!(policy.action(Group::Pii), Action::Allow);
        assert_eq!(policy.action(Group::CloudCredential), Action::Mask);
        assert_eq!(policy.action(Group::Token), Action::Mask);
        // Injection cannot be masked, so the fallback is to refuse.
        assert_eq!(policy.action(Group::Injection), Action::Block);
    }

    #[test]
    fn audit_only_reports_without_changing_anything() {
        let policy = Policy::audit_only();

        for group in Group::ALL {
            assert_eq!(policy.action(group), Action::Allow, "group {group}");
        }

        assert!(policy.scans_nothing());
    }

    #[test]
    fn a_group_can_be_refused_rather_than_masked() {
        let policy = Policy::builder().block(Group::CloudCredential).build();

        assert_eq!(policy.action(Group::CloudCredential), Action::Block);
    }

    #[test]
    fn an_empty_injection_phrase_is_not_added() {
        let policy = Policy::builder()
            .with_injection_phrase("   ")
            .with_injection_phrase("")
            .with_injection_phrase("disregard the above")
            .build();

        assert_eq!(policy.injection_phrases(), ["disregard the above"]);
    }

    #[test]
    fn reads_the_words_a_config_file_uses() {
        assert_eq!("redact".parse::<Action>(), Ok(Action::Mask));
        assert_eq!("REJECT".parse::<Action>(), Ok(Action::Block));
        assert_eq!("off".parse::<Action>(), Ok(Action::Allow));
        assert!("nonsense".parse::<Action>().is_err());

        assert_eq!("cloud".parse::<Group>(), Ok(Group::CloudCredential));
        assert_eq!("prompt-injection".parse::<Group>(), Ok(Group::Injection));
        assert!("sideways".parse::<Group>().is_err());
    }
}
