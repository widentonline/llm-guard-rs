//! The `llm-guard-rs` proxy.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;

use llm_guard_rs::audit::AuditLog;
use llm_guard_rs::config::{AuditTarget, Config};
use llm_guard_rs::proxy::{app, AppState};
use llm_guard_rs::{Guard, Policy};

#[derive(Parser)]
#[command(
    name = "llm-guard-rs",
    version,
    about = "Masks prompts bound for a local model and refuses prompt injection"
)]
struct Cli {
    /// Address to listen on.
    #[arg(long, value_name = "ADDR")]
    listen: Option<SocketAddr>,

    /// The inference server to forward to.
    #[arg(long, value_name = "URL")]
    upstream: Option<String>,

    /// TOML configuration. Flags override what it says.
    #[arg(long, short, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Append the NDJSON audit log here instead of writing it to stdout.
    #[arg(long, value_name = "PATH")]
    audit_log: Option<PathBuf>,

    /// Write no audit log at all.
    #[arg(long, conflicts_with = "audit_log")]
    no_audit: bool,

    /// Report what a strict policy would do, and change nothing. Useful before
    /// turning masking on in front of real traffic.
    #[arg(long)]
    audit_only: bool,

    /// Estimated prompt tokens one tenant may spend per window.
    #[arg(long, value_name = "N")]
    max_tokens_per_tenant: Option<u64>,

    /// Check the configuration and exit without listening.
    #[arg(long)]
    check: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "llm_guard_rs=info".into()),
        )
        // The audit log is the structured output and it goes to stdout; these
        // are operational messages, so they go to stderr and cannot interleave
        // with it.
        .with_writer(std::io::stderr)
        .init();

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("llm-guard-rs: {error}");

            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let mut config = match &cli.config {
        Some(path) => Config::read(path)?,
        None => Config::default(),
    };

    if let Some(listen) = cli.listen {
        config.listen = listen;
    }

    if let Some(upstream) = cli.upstream {
        config.upstream = upstream;
    }

    if let Some(path) = cli.audit_log {
        config.audit = AuditTarget::File(path);
    }

    if cli.no_audit {
        config.audit = AuditTarget::Off;
    }

    if cli.audit_only {
        config.policy = Policy::audit_only();
    }

    if let Some(tokens) = cli.max_tokens_per_tenant {
        config.policy.set_max_tokens_per_tenant(Some(tokens));
    }

    if !config.upstream.starts_with("http://") && !config.upstream.starts_with("https://") {
        return Err(format!(
            "--upstream must be an http or https URL, not {:?}",
            config.upstream
        ));
    }

    let audit = match &config.audit {
        AuditTarget::Stdout => Some(AuditLog::to_stdout()),
        AuditTarget::Stderr => Some(AuditLog::to_stderr()),
        AuditTarget::File(path) => {
            Some(AuditLog::to_file(path).map_err(|error| format!("{}: {error}", path.display()))?)
        }
        AuditTarget::Off => None,
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(config.upstream_timeout))
        .build()
        .map_err(|error| format!("the HTTP client could not be built: {error}"))?;

    let guard = Guard::new(config.policy.clone());

    describe(&config, &guard, audit.is_some());

    if cli.check {
        println!("configuration is valid");

        return Ok(());
    }

    let listen = config.listen;

    let state = Arc::new(AppState {
        guard,
        client,
        config,
        audit,
    });

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("the runtime could not be started: {error}"))?
        .block_on(serve(listen, state))
}

async fn serve(listen: SocketAddr, state: Arc<AppState>) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|error| format!("{listen}: {error}"))?;

    tracing::info!("listening on {listen}");

    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown())
        .await
        .map_err(|error| format!("the server stopped: {error}"))
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;

    tracing::info!("shutting down");
}

/// Prints what the proxy will actually do, every start.
///
/// A guard whose policy has to be inferred from a config file is a guard
/// someone will misread, so the effective policy is stated at startup —
/// including the case where nothing is being masked and nothing is logged.
fn describe(config: &Config, guard: &Guard, auditing: bool) {
    let policy = guard.policy();

    eprintln!("llm-guard-rs {}", env!("CARGO_PKG_VERSION"));
    eprintln!("  upstream   {}", config.upstream_base());
    eprintln!("  listen     {}", config.listen);

    for group in llm_guard_rs::Group::ALL {
        eprintln!("  {:<10} {}", group.as_str(), policy.action(group));
    }

    match policy.max_tokens_per_tenant() {
        Some(limit) => eprintln!(
            "  quota      {limit} estimated tokens per tenant per {}s, from `{}`",
            policy.quota_window_seconds(),
            config.tenant_header,
        ),
        None => eprintln!("  quota      none"),
    }

    if !auditing {
        eprintln!("  audit      off — nothing about these requests will be recorded");
    }

    if policy.scans_nothing() {
        eprintln!("  warning    nothing is masked or blocked; this is audit-only mode");
    }
}
