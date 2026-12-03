//! Scanning: the structured patterns and the literal phrases, merged.

pub mod checksum;
pub mod literal;
pub mod pattern;

use crate::finding::Finding;

pub use literal::Phrases;
pub use pattern::Patterns;

/// Holds the compiled automaton and regex set.
///
/// Building one is the expensive part — the regex set and the Aho-Corasick
/// automaton are compiled here — so a [`Guard`](crate::Guard) builds one and
/// keeps it. Scanning is `&self`, so one detector serves every request on
/// every thread.
pub struct Detector {
    patterns: Patterns,
    phrases: Phrases,
}

impl Detector {
    pub fn new() -> Self {
        Self::with_phrases(&[])
    }

    pub fn with_phrases(extra: &[String]) -> Self {
        Self {
            patterns: Patterns::new(),
            phrases: Phrases::new(extra),
        }
    }

    pub fn phrase_count(&self) -> usize {
        self.phrases.len()
    }

    /// Every finding in `text`, ordered by position and never overlapping.
    ///
    /// Overlaps are real and frequent: a JWT inside a `Bearer` header matches
    /// both rules, and an `sk-ant-` key matches the Anthropic rule and the
    /// OpenAI one. [`resolve`] keeps the most serious reading of each region
    /// rather than masking the same span twice.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        let mut findings = self.patterns.scan(text);

        findings.extend(self.phrases.scan(text));

        resolve(findings)
    }
}

impl Default for Detector {
    fn default() -> Self {
        Self::new()
    }
}

/// Reduces a set of possibly overlapping findings to a disjoint set, ordered by
/// position.
///
/// Strongest first: higher severity wins, then the longer match, then the
/// earlier one. Taking the longer match on a tie is what makes `Bearer eyJ…`
/// mask the whole token rather than only the JWT inside it.
pub fn resolve(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort_by(|left, right| {
        right
            .severity()
            .cmp(&left.severity())
            .then_with(|| right.len().cmp(&left.len()))
            .then_with(|| left.start.cmp(&right.start))
            .then_with(|| left.category.as_str().cmp(right.category.as_str()))
    });

    let mut kept: Vec<Finding> = Vec::with_capacity(findings.len());

    for finding in findings {
        if finding.is_empty() {
            continue;
        }

        let overlaps = kept
            .iter()
            .any(|existing| finding.start < existing.end && existing.start < finding.end);

        if !overlaps {
            kept.push(finding);
        }
    }

    kept.sort_by_key(|finding| finding.start);

    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Category;

    #[test]
    fn keeps_the_more_serious_of_two_overlapping_readings() {
        let detector = Detector::new();
        let found = detector
            .scan("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcdefghij");

        // Both the bearer rule and the JWT rule match here. One finding, not
        // two, and it covers the whole token.
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].category, Category::BearerToken);
    }

    #[test]
    fn prefers_the_specific_key_rule_over_the_generic_one() {
        let detector = Detector::new();
        let found = detector.scan("key sk-ant-api03-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789");

        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].category, Category::AnthropicKey);
    }

    #[test]
    fn returns_findings_in_the_order_they_appear() {
        let detector = Detector::new();
        let found = detector
            .scan("Write to ana@example.com about AKIAIOSFODNN7EXAMPLE, host 203.0.113.10.");

        let categories: Vec<Category> = found.iter().map(|finding| finding.category).collect();

        assert_eq!(
            categories,
            [
                Category::Email,
                Category::AwsAccessKeyId,
                Category::IpAddress
            ],
        );

        for pair in found.windows(2) {
            assert!(pair[0].end <= pair[1].start, "findings overlap: {found:#?}");
        }
    }

    #[test]
    fn finds_nothing_in_an_ordinary_prompt() {
        let detector = Detector::new();

        assert!(detector
            .scan("Summarise the attached report in three bullet points.")
            .is_empty());
    }

    #[test]
    fn resolve_drops_an_empty_span() {
        let findings = vec![crate::finding::Finding::new(Category::Email, 5, 5, "")];

        assert!(resolve(findings).is_empty());
    }
}
