//! The NDJSON audit log: one line per inspected request.
//!
//! One line, one JSON object, newline terminated — so it can be tailed, piped
//! into `jq`, or shipped to anything that reads NDJSON without a parser of its
//! own. What it must never contain is the value it redacted; see
//! [`crate::finding::Finding`].

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::finding::{Category, Finding, Group, Severity};
use crate::policy::Action;

/// What happened to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// Nothing was found, or nothing the policy acts on.
    Allowed,
    /// Something was found and replaced; the request went on.
    Masked,
    /// The request was refused.
    Blocked,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allowed => "allowed",
            Decision::Masked => "masked",
            Decision::Blocked => "blocked",
        }
    }
}

impl std::fmt::Display for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One category's contribution to a request, collapsed.
///
/// Collapsed rather than one entry per match: a prompt pasting a log with
/// forty addresses in it should produce one line saying forty, not forty lines.
/// The fingerprints are kept so repeats can still be told apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub category: Category,
    pub group: Group,
    pub severity: Severity,
    pub action: Action,
    pub count: usize,
    /// Distinct fingerprints, in first-seen order, capped so one pasted log
    /// cannot make a single audit line megabytes long.
    pub fingerprints: Vec<String>,
}

/// The cap on fingerprints recorded per category in one line.
const FINGERPRINT_CAP: usize = 16;

/// One audit line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub timestamp: String,
    pub decision: Decision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub estimated_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_spent: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_limit: Option<u64>,
    pub findings: Vec<Summary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

impl Record {
    pub fn new(decision: Decision, estimated_tokens: u64) -> Self {
        Self {
            timestamp: now_rfc3339(),
            decision,
            tenant: None,
            route: None,
            model: None,
            estimated_tokens,
            tokens_spent: None,
            tokens_limit: None,
            findings: Vec::new(),
            reasons: Vec::new(),
        }
    }

    pub fn tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = Some(tenant.into());

        self
    }

    pub fn route(mut self, route: impl Into<String>) -> Self {
        self.route = Some(route.into());

        self
    }

    pub fn model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());

        self
    }

    pub fn spend(mut self, spent: u64, limit: Option<u64>) -> Self {
        self.tokens_spent = Some(spent);
        self.tokens_limit = limit;

        self
    }

    pub fn reasons(mut self, reasons: Vec<String>) -> Self {
        self.reasons = reasons;

        self
    }

    /// Collapses findings by category, in descending severity order.
    pub fn with_findings(mut self, findings: &[Finding], action: impl Fn(Group) -> Action) -> Self {
        let mut by_category: BTreeMap<&'static str, Summary> = BTreeMap::new();

        for finding in findings {
            let entry = by_category
                .entry(finding.category.as_str())
                .or_insert_with(|| Summary {
                    category: finding.category,
                    group: finding.group(),
                    severity: finding.severity(),
                    action: action(finding.group()),
                    count: 0,
                    fingerprints: Vec::new(),
                });

            entry.count += 1;

            if entry.fingerprints.len() < FINGERPRINT_CAP
                && !entry.fingerprints.contains(&finding.fingerprint)
            {
                entry.fingerprints.push(finding.fingerprint.clone());
            }
        }

        let mut summaries: Vec<Summary> = by_category.into_values().collect();

        summaries.sort_by(|left, right| {
            right
                .severity
                .cmp(&left.severity)
                .then_with(|| right.count.cmp(&left.count))
                .then_with(|| left.category.as_str().cmp(right.category.as_str()))
        });

        self.findings = summaries;

        self
    }

    /// The NDJSON line, newline included.
    pub fn line(&self) -> String {
        match serde_json::to_string(self) {
            Ok(json) => format!("{json}\n"),
            // Unreachable for this type, and losing the audit line would be
            // worse than an ugly one, so it degrades rather than panicking.
            Err(error) => format!(
                "{{\"timestamp\":\"{}\",\"decision\":\"{}\",\"audit_error\":\"{error}\"}}\n",
                self.timestamp, self.decision,
            ),
        }
    }
}

/// Where audit lines go.
///
/// A `Mutex` around the writer rather than one file handle per thread: lines
/// must not interleave, and an audit line that is half of two requests is
/// worse than a lock.
pub struct AuditLog {
    target: Mutex<Box<dyn Write + Send>>,
}

impl AuditLog {
    pub fn new(target: Box<dyn Write + Send>) -> Self {
        Self {
            target: Mutex::new(target),
        }
    }

    pub fn to_stdout() -> Self {
        Self::new(Box::new(io::stdout()))
    }

    pub fn to_stderr() -> Self {
        Self::new(Box::new(io::stderr()))
    }

    /// Appends to `path`, creating it.
    pub fn to_file(path: impl AsRef<std::path::Path>) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;

        Ok(Self::new(Box::new(file)))
    }

    /// Writes and flushes one record.
    ///
    /// Flushed per line on purpose: an audit log that loses its tail in a
    /// crash is missing exactly the lines someone will be looking for.
    pub fn write(&self, record: &Record) -> io::Result<()> {
        let line = record.line();
        let mut target = self
            .target
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        target.write_all(line.as_bytes())?;
        target.flush()
    }
}

/// `2026-12-03T01:06:35Z`, from the system clock.
pub fn now_rfc3339() -> String {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0);

    rfc3339(unix)
}

pub fn rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);

    // Howard Hinnant's civil_from_days, exact over the whole Gregorian range.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = if month <= 2 { year + 1 } else { year };

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Detector;
    use crate::policy::Policy;

    fn record(text: &str) -> Record {
        let detector = Detector::new();
        let policy = Policy::default();
        let findings = detector.scan(text);

        Record::new(Decision::Masked, 42)
            .tenant("acme")
            .route("/v1/chat/completions")
            .with_findings(&findings, |group| policy.action(group))
    }

    #[test]
    fn writes_one_json_object_per_line() {
        let line = record("mail ana@example.com").line();

        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);

        let parsed: serde_json::Value = serde_json::from_str(line.trim()).expect("valid JSON");

        assert_eq!(parsed["decision"], "masked");
        assert_eq!(parsed["tenant"], "acme");
        assert_eq!(parsed["route"], "/v1/chat/completions");
        assert_eq!(parsed["estimated_tokens"], 42);
    }

    #[test]
    fn never_writes_the_value_it_redacted() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let line = record(&format!("key {secret} for the audit")).line();

        assert!(
            !line.contains(secret),
            "the audit line holds the secret it redacted: {line}",
        );
        assert!(line.contains("aws_access_key_id"));
    }

    #[test]
    fn collapses_many_matches_of_one_category_into_a_count() {
        let text = "hosts 203.0.113.10 203.0.113.11 203.0.113.12 203.0.113.10";
        let parsed: serde_json::Value =
            serde_json::from_str(record(text).line().trim()).expect("valid JSON");

        let findings = parsed["findings"].as_array().expect("array");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["category"], "ip_address");
        assert_eq!(findings[0]["count"], 4);
        // Three distinct values among the four matches.
        assert_eq!(
            findings[0]["fingerprints"].as_array().expect("array").len(),
            3
        );
    }

    #[test]
    fn caps_the_fingerprints_so_one_pasted_log_cannot_bloat_a_line() {
        let text: String = (0..60)
            .map(|n| format!("203.0.113.{} ", n % 250 + 1))
            .collect();

        let parsed: serde_json::Value =
            serde_json::from_str(record(&text).line().trim()).expect("valid JSON");

        let findings = parsed["findings"].as_array().expect("array");

        assert_eq!(findings[0]["count"], 60);
        assert_eq!(
            findings[0]["fingerprints"].as_array().expect("array").len(),
            FINGERPRINT_CAP,
        );
    }

    #[test]
    fn orders_findings_worst_first() {
        let text = "mail ana@example.com key AKIAIOSFODNN7EXAMPLE host 203.0.113.10";
        let parsed: serde_json::Value =
            serde_json::from_str(record(text).line().trim()).expect("valid JSON");

        let categories: Vec<&str> = parsed["findings"]
            .as_array()
            .expect("array")
            .iter()
            .map(|finding| finding["category"].as_str().expect("string"))
            .collect();

        assert_eq!(categories, ["aws_access_key_id", "email", "ip_address"]);
    }

    #[test]
    fn records_the_action_the_policy_took_for_each_group() {
        let text = "mail ana@example.com key AKIAIOSFODNN7EXAMPLE";
        let detector = Detector::new();
        let policy = Policy::builder().mask_pii(false).build();

        let parsed: serde_json::Value = serde_json::from_str(
            Record::new(Decision::Masked, 1)
                .with_findings(&detector.scan(text), |group| policy.action(group))
                .line()
                .trim(),
        )
        .expect("valid JSON");

        let findings = parsed["findings"].as_array().expect("array");
        let email = findings
            .iter()
            .find(|finding| finding["category"] == "email")
            .expect("email finding");

        assert_eq!(email["action"], "allow");
    }

    #[test]
    fn omits_the_fields_a_request_had_nothing_to_say_about() {
        let line = Record::new(Decision::Allowed, 7).line();

        assert!(!line.contains("tenant"));
        assert!(!line.contains("route"));
        assert!(!line.contains("tokens_limit"));
        assert!(line.contains("\"findings\":[]"));
    }

    #[test]
    fn writes_through_a_sink() {
        #[derive(Clone, Default)]
        struct Sink(std::sync::Arc<Mutex<Vec<u8>>>);

        impl Write for Sink {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                self.0.lock().expect("lock").extend_from_slice(buffer);

                Ok(buffer.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let sink = Sink::default();
        let log = AuditLog::new(Box::new(sink.clone()));

        log.write(&Record::new(Decision::Blocked, 1))
            .expect("writes");
        log.write(&Record::new(Decision::Allowed, 2))
            .expect("writes");

        let written = String::from_utf8(sink.0.lock().expect("lock").clone()).expect("utf8");

        assert_eq!(written.lines().count(), 2);
        assert!(written.lines().all(|line| line.starts_with('{')));
    }

    #[test]
    fn formats_a_timestamp_from_the_epoch() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_764_633_600), "2025-12-02T00:00:00Z");
        assert_eq!(rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
    }
}
