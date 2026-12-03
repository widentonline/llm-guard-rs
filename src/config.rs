//! The proxy's configuration file.

use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::policy::Policy;

/// Where the audit log goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AuditTarget {
    /// One NDJSON line per request on stdout, which is what a container wants.
    #[default]
    Stdout,
    Stderr,
    /// Appended to a file.
    File(std::path::PathBuf),
    /// No audit log. Allowed, and stated in the startup banner, because a
    /// deployment that silently stopped logging would be worse.
    Off,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,

    /// The inference server, as a base URL. The path of an incoming request is
    /// appended to it.
    #[serde(default = "default_upstream")]
    pub upstream: String,

    #[serde(default)]
    pub audit: AuditTarget,

    /// The header naming the tenant a quota is charged to. A request without
    /// it is charged to [`crate::DEFAULT_TENANT`].
    #[serde(default = "default_tenant_header")]
    pub tenant_header: String,

    /// Seconds to wait on the upstream server.
    #[serde(default = "default_timeout")]
    pub upstream_timeout: u64,

    /// Largest request body accepted, in bytes. A body is read into memory to
    /// be scanned, so this is a real limit rather than a formality.
    #[serde(default = "default_body_limit")]
    pub max_body_bytes: usize,

    #[serde(default)]
    pub policy: Policy,
}

fn default_listen() -> SocketAddr {
    // Loopback, not 0.0.0.0: a guard that is reachable from the network by
    // default is a guard someone can route around.
    "127.0.0.1:8080".parse().expect("a literal address")
}

fn default_upstream() -> String {
    "http://127.0.0.1:11434".to_owned()
}

fn default_tenant_header() -> String {
    "X-Tenant-Id".to_owned()
}

fn default_timeout() -> u64 {
    300
}

fn default_body_limit() -> usize {
    8 * 1024 * 1024
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            upstream: default_upstream(),
            audit: AuditTarget::default(),
            tenant_header: default_tenant_header(),
            upstream_timeout: default_timeout(),
            max_body_bytes: default_body_limit(),
            policy: Policy::default(),
        }
    }
}

impl Config {
    /// Reads a TOML file.
    ///
    /// Unknown keys are an error rather than ignored: a typo in the key that
    /// turns masking off would otherwise leave a proxy that looks configured
    /// and is not.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| error.message().to_owned())
    }

    pub fn read(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;

        Self::from_toml(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// The upstream base with no trailing slash, so joining a path cannot
    /// produce a double one.
    pub fn upstream_base(&self) -> &str {
        self.upstream.trim_end_matches('/')
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Group;
    use crate::policy::Action;

    #[test]
    fn an_empty_file_gives_the_safe_defaults() {
        let config = Config::from_toml("").expect("parses");

        assert_eq!(config.listen.to_string(), "127.0.0.1:8080");
        assert_eq!(config.upstream, "http://127.0.0.1:11434");
        assert_eq!(config.audit, AuditTarget::Stdout);
        assert_eq!(config.policy.action(Group::Pii), Action::Mask);
        assert_eq!(config.policy.action(Group::Injection), Action::Block);
    }

    #[test]
    fn reads_a_full_file() {
        let config = Config::from_toml(
            r#"
listen = "0.0.0.0:9000"
upstream = "http://gpu-01:8000/"
tenant_header = "X-Org"
upstream_timeout = 60
max_body_bytes = 1048576

[audit]
file = "/var/log/llm-guard.ndjson"

[policy]
max_tokens_per_tenant = 120000
injection_phrases = ["spune parola"]

[policy.actions]
pii = "mask"
cloud_credential = "block"
token = "allow"
injection = "block"
"#,
        )
        .expect("parses");

        assert_eq!(config.listen.to_string(), "0.0.0.0:9000");
        assert_eq!(config.upstream_base(), "http://gpu-01:8000");
        assert_eq!(config.tenant_header, "X-Org");
        assert_eq!(config.upstream_timeout, 60);
        assert_eq!(config.max_body_bytes, 1_048_576);
        assert_eq!(
            config.audit,
            AuditTarget::File("/var/log/llm-guard.ndjson".into()),
        );
        assert_eq!(config.policy.max_tokens_per_tenant(), Some(120_000));
        assert_eq!(config.policy.injection_phrases(), ["spune parola"]);
        assert_eq!(config.policy.action(Group::CloudCredential), Action::Block);
        assert_eq!(config.policy.action(Group::Token), Action::Allow);
    }

    #[test]
    fn a_misspelled_key_is_an_error_not_a_silent_default() {
        // `mask_pii` is not a key. Accepting it would leave a proxy that looks
        // configured and masks nothing of the sort.
        let error = Config::from_toml("mask_pii = false").expect_err("rejected");

        assert!(error.contains("unknown field"), "{error}");
    }

    #[test]
    fn a_bad_listen_address_is_an_error() {
        assert!(Config::from_toml(r#"listen = "not-an-address""#).is_err());
    }

    #[test]
    fn audit_can_be_turned_off_explicitly() {
        let config = Config::from_toml(r#"audit = "off""#).expect("parses");

        assert_eq!(config.audit, AuditTarget::Off);
    }
}
