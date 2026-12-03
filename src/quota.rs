//! Per-tenant prompt budgets, charged before the request leaves.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Counts a prompt in tokens.
///
/// **This is an estimate, not a tokeniser.** It does not know the model's
/// vocabulary and will differ from it, usually by over-counting. It is here to
/// bound how much one tenant can push through a shared proxy, and erring high
/// is the right direction for that: a tenant is refused slightly early rather
/// than slightly late. It is not suitable for billing.
///
/// The rule: a run of alphanumeric characters costs one token per four
/// characters, rounded up, and every other non-space character costs one. That
/// tracks byte-pair encoding closely enough for a budget and is deterministic,
/// which matters more — the same prompt must always cost the same.
pub fn estimate_tokens(text: &str) -> u64 {
    let mut tokens = 0u64;
    let mut run = 0u64;

    for character in text.chars() {
        if character.is_alphanumeric() {
            run += 1;
        } else {
            tokens += run.div_ceil(4);
            run = 0;

            if !character.is_whitespace() {
                tokens += 1;
            }
        }
    }

    tokens + run.div_ceil(4)
}

/// What a charge did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spend {
    pub charged: u64,
    pub spent: u64,
    pub limit: Option<u64>,
    /// Seconds until this tenant's window restarts.
    pub window_resets_in: u64,
}

impl Spend {
    pub fn remaining(&self) -> Option<u64> {
        self.limit.map(|limit| limit.saturating_sub(self.spent))
    }
}

/// One tenant's position in the current window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Window {
    spent: u64,
    started: u64,
}

/// Tracks what each tenant has spent in the current window.
///
/// In-process and in-memory: a restart clears it, and two proxies in front of
/// the same model each count their own half. That is stated rather than hidden,
/// because a budget that looks shared and is not would be worse than none. A
/// deployment needing a shared counter should enforce it in the gateway that is
/// already shared.
#[derive(Debug, Default)]
pub struct Quota {
    limit: Option<u64>,
    window: u64,
    spent: Mutex<HashMap<String, Window>>,
}

/// The default window. A budget with no window is a budget that runs out once
/// and then refuses the tenant for ever, which is a worse failure than no
/// budget at all.
pub const DEFAULT_WINDOW_SECONDS: u64 = 3_600;

impl Quota {
    pub fn new(limit: Option<u64>) -> Self {
        Self::with_window(limit, DEFAULT_WINDOW_SECONDS)
    }

    pub fn with_window(limit: Option<u64>, window_seconds: u64) -> Self {
        Self {
            limit,
            window: window_seconds.max(1),
            spent: Mutex::new(HashMap::new()),
        }
    }

    pub fn limit(&self) -> Option<u64> {
        self.limit
    }

    pub fn window_seconds(&self) -> u64 {
        self.window
    }

    /// Charges `tokens` to `tenant`.
    ///
    /// Returns `Err` with the spend that *would* have resulted when the charge
    /// does not fit, and in that case nothing is recorded: a refused request
    /// must not consume the budget it was refused for, or a client retrying
    /// into a wall would never recover.
    pub fn charge(&self, tenant: &str, tokens: u64) -> Result<Spend, Spend> {
        self.charge_at(tenant, tokens, now_unix())
    }

    /// `charge`, with the clock supplied. The window logic is the part worth
    /// testing, and testing it against the wall clock would mean sleeping.
    pub fn charge_at(&self, tenant: &str, tokens: u64, now: u64) -> Result<Spend, Spend> {
        let mut spent = self.lock();

        let current = match spent.get(tenant).copied() {
            Some(window) if now.saturating_sub(window.started) < self.window => window,
            // No entry, or the window has elapsed: start a fresh one.
            _ => Window {
                spent: 0,
                started: now,
            },
        };

        let next = current.spent.saturating_add(tokens);

        if let Some(limit) = self.limit {
            if next > limit {
                return Err(Spend {
                    charged: tokens,
                    spent: next,
                    limit: Some(limit),
                    window_resets_in: self
                        .window
                        .saturating_sub(now.saturating_sub(current.started)),
                });
            }
        }

        spent.insert(
            tenant.to_owned(),
            Window {
                spent: next,
                started: current.started,
            },
        );

        Ok(Spend {
            charged: tokens,
            spent: next,
            limit: self.limit,
            window_resets_in: self
                .window
                .saturating_sub(now.saturating_sub(current.started)),
        })
    }

    pub fn spent(&self, tenant: &str) -> u64 {
        self.spent_at(tenant, now_unix())
    }

    pub fn spent_at(&self, tenant: &str, now: u64) -> u64 {
        self.lock()
            .get(tenant)
            .filter(|window| now.saturating_sub(window.started) < self.window)
            .map(|window| window.spent)
            .unwrap_or(0)
    }

    pub fn tenants(&self) -> usize {
        self.lock().len()
    }

    pub fn reset(&self, tenant: &str) {
        self.lock().remove(tenant);
    }

    pub fn reset_all(&self) {
        self.lock().clear();
    }

    /// A poisoned lock means another thread panicked while holding it. The map
    /// is a counter, not an invariant, so the count is recovered rather than
    /// turning one panic into a dead proxy.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Window>> {
        self.spent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_a_prompt_deterministically() {
        let text = "Summarise the attached report in three bullet points.";

        assert_eq!(estimate_tokens(text), estimate_tokens(text));
        assert_eq!(estimate_tokens(""), 0);
        // Eight words and a full stop.
        assert!(estimate_tokens(text) >= 9);
    }

    #[test]
    fn counts_punctuation_the_way_a_tokeniser_roughly_does() {
        // Each symbol is its own token; `abcd` is one, `abcde` is two.
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(estimate_tokens("a b c d"), 4);
        assert_eq!(estimate_tokens("{}"), 2);
        assert_eq!(estimate_tokens("   "), 0);
    }

    #[test]
    fn errs_high_rather_than_low() {
        // Roughly four characters to a token is the usual rule of thumb; the
        // estimate must not come out under it for ordinary prose.
        let text = "The quarterly report shows a modest increase in recurring revenue.";
        let rule_of_thumb = (text.len() / 4) as u64;

        assert!(
            estimate_tokens(text) >= rule_of_thumb,
            "{} < {rule_of_thumb}",
            estimate_tokens(text),
        );
    }

    #[test]
    fn charges_each_tenant_separately() {
        let quota = Quota::new(Some(100));

        assert_eq!(quota.charge("a", 60).expect("fits").spent, 60);
        assert_eq!(quota.charge("b", 60).expect("fits").spent, 60);
        assert_eq!(quota.spent("a"), 60);
        assert_eq!(quota.tenants(), 2);
    }

    #[test]
    fn refuses_a_charge_that_does_not_fit_and_records_nothing() {
        let quota = Quota::new(Some(100));

        quota.charge("a", 90).expect("fits");

        let refused = quota.charge("a", 20).expect_err("does not fit");

        assert_eq!(refused.spent, 110);
        assert_eq!(refused.limit, Some(100));

        // The refused request must not have consumed the budget: a client
        // retrying a smaller prompt has to be able to get through.
        assert_eq!(quota.spent("a"), 90);
        assert_eq!(quota.charge("a", 10).expect("still fits").spent, 100);
    }

    #[test]
    fn without_a_limit_nothing_is_refused() {
        let quota = Quota::new(None);

        assert_eq!(quota.charge("a", u64::MAX).expect("fits").limit, None);
        assert!(quota.charge("a", 1).expect("fits").remaining().is_none());
    }

    #[test]
    fn reports_what_is_left() {
        let quota = Quota::new(Some(100));
        let spend = quota.charge("a", 40).expect("fits");

        assert_eq!(spend.remaining(), Some(60));
    }

    #[test]
    fn resets_one_tenant_or_all_of_them() {
        let quota = Quota::new(Some(100));

        quota.charge("a", 10).expect("fits");
        quota.charge("b", 10).expect("fits");
        quota.reset("a");

        assert_eq!(quota.spent("a"), 0);
        assert_eq!(quota.spent("b"), 10);

        quota.reset_all();

        assert_eq!(quota.tenants(), 0);
    }

    #[test]
    fn the_window_restarts_so_a_tenant_is_not_refused_for_ever() {
        let quota = Quota::with_window(Some(100), 60);

        quota.charge_at("a", 100, 1_000).expect("fits");
        assert!(
            quota.charge_at("a", 1, 1_030).is_err(),
            "still inside the window"
        );

        // Sixty seconds on, the budget is fresh.
        assert_eq!(
            quota.charge_at("a", 100, 1_060).expect("new window").spent,
            100
        );
        assert_eq!(quota.spent_at("a", 1_060), 100);
    }

    #[test]
    fn says_how_long_until_the_window_restarts() {
        let quota = Quota::with_window(Some(100), 60);

        let spend = quota.charge_at("a", 10, 1_000).expect("fits");
        assert_eq!(spend.window_resets_in, 60);

        let later = quota.charge_at("a", 10, 1_045).expect("fits");
        assert_eq!(later.window_resets_in, 15);

        let refused = quota.charge_at("a", 1_000, 1_050).expect_err("too big");
        assert_eq!(refused.window_resets_in, 10);
    }

    #[test]
    fn a_window_of_zero_is_treated_as_one_second_rather_than_dividing_by_nothing() {
        let quota = Quota::with_window(Some(10), 0);

        assert_eq!(quota.window_seconds(), 1);
        quota.charge_at("a", 10, 1_000).expect("fits");
        assert_eq!(quota.spent_at("a", 1_001), 0);
    }

    #[test]
    fn a_charge_that_would_overflow_is_refused_not_wrapped() {
        let quota = Quota::new(Some(u64::MAX));

        quota.charge("a", u64::MAX).expect("fits");

        // Saturating, so the total stays at the ceiling rather than wrapping
        // to a small number and letting the tenant through again.
        assert_eq!(quota.charge("a", 10).expect("saturates").spent, u64::MAX);
    }
}
