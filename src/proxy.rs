//! The HTTP proxy: speaks the OpenAI and Ollama request formats, inspects what
//! is bound for the model, and streams the answer back untouched.
//!
//! Masking happens on the way in and only on the way in. The response is
//! forwarded as it arrives, so the first token is not held back waiting for a
//! scan — which is the difference between a guard a team keeps and one they
//! route around.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use serde_json::{json, Value};

use crate::audit::{AuditLog, Decision, Record};
use crate::config::Config;
use crate::{Checked, Guard};

/// Object keys whose string values are text bound for the model.
///
/// A key list rather than a table of paths through each API's schema: both
/// APIs nest this text differently and keep changing where, but they all call
/// it one of these. Everything else in the body — `model`, `role`, `name`,
/// `temperature`, tool identifiers — is left exactly as the client sent it.
pub const TEXT_KEYS: &[&str] = &[
    "content",
    "text",
    "prompt",
    "input",
    "system",
    "suffix",
    "instructions",
    "query",
];

/// Headers that belong to one hop and must not be forwarded.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// Visits every string under a [`TEXT_KEYS`] key, in a deterministic order.
///
/// Used twice per request with the same traversal, once to collect and once to
/// replace, which is what lets the two line up without carrying a path for
/// each string.
fn visit<F: FnMut(&mut String)>(value: &mut Value, visitor: &mut F) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if TEXT_KEYS.contains(&key.as_str()) {
                    visit_text(child, visitor);
                } else {
                    visit(child, visitor);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                visit(item, visitor);
            }
        }
        _ => {}
    }
}

/// A text-bearing value: a string, an array of them, or a structured content
/// part such as `{"type": "text", "text": "…"}`.
fn visit_text<F: FnMut(&mut String)>(value: &mut Value, visitor: &mut F) {
    match value {
        Value::String(text) => visitor(text),
        Value::Array(items) => {
            for item in items {
                visit_text(item, visitor);
            }
        }
        Value::Object(_) => visit(value, visitor),
        _ => {}
    }
}

/// Every piece of model-bound text in a request body.
pub fn texts(body: &Value) -> Vec<String> {
    let mut body = body.clone();
    let mut collected = Vec::new();

    visit(&mut body, &mut |text| collected.push(text.clone()));

    collected
}

/// Writes `replacements` back in the order [`texts`] returned them.
pub fn rewrite(body: &mut Value, replacements: &[String]) {
    let mut index = 0;

    visit(body, &mut |text| {
        if let Some(replacement) = replacements.get(index) {
            *text = replacement.clone();
        }

        index += 1;
    });
}

pub struct AppState {
    pub guard: Guard,
    pub client: reqwest::Client,
    pub config: Config,
    pub audit: Option<AuditLog>,
}

impl AppState {
    fn log(&self, record: Record) {
        if let Some(audit) = &self.audit {
            if let Err(error) = audit.write(&record) {
                // The request is not failed over a log write: losing a line is
                // bad, refusing the traffic is worse. It is reported once, on
                // stderr, where a supervisor will pick it up.
                tracing::error!("the audit log could not be written: {error}");
            }
        }
    }
}

/// The router. `/healthz` is answered here; everything else is forwarded, with
/// the known text fields inspected first.
pub fn app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .fallback(any(forward))
        .with_state(state)
}

async fn health(State(state): State<Arc<AppState>>) -> Response {
    let policy = state.guard.policy();

    axum::Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "upstream": state.config.upstream_base(),
        "injection_phrases": state.guard.policy().injection_phrases().len() + crate::detect::literal::PHRASES.len(),
        "quota": {
            "max_tokens_per_tenant": policy.max_tokens_per_tenant(),
            "window_seconds": policy.quota_window_seconds(),
        },
    }))
    .into_response()
}

async fn forward(State(state): State<Arc<AppState>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");

    let tenant = tenant_of(&parts.headers, &state.config.tenant_header);

    let collected = match axum::body::to_bytes(body, state.config.max_body_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!(
                    "the request body is larger than the configured limit of {} bytes",
                    state.config.max_body_bytes
                ),
                Vec::new(),
            )
        }
    };

    // Only a JSON body carries prompt text. Anything else — a model pull, a
    // multipart upload, a GET — is forwarded as it is, because rewriting a
    // body this version does not understand would be worse than passing it on.
    let inspected = if is_json(&parts.headers) && !collected.is_empty() {
        // A body that is not valid JSON is forwarded untouched rather than
        // refused: this proxy sits in front of endpoints it does not model.
        serde_json::from_slice::<Value>(&collected).ok()
    } else {
        None
    };

    let mut outgoing = collected.to_vec();

    if let Some(mut body) = inspected {
        let originals = texts(&body);

        if !originals.is_empty() {
            let borrowed: Vec<&str> = originals.iter().map(String::as_str).collect();

            let checked = match state.guard.inspect_all(&tenant, &borrowed) {
                Ok(checked) => checked,
                Err(crate::Error::QuotaExceeded {
                    requested,
                    spent,
                    limit,
                    ..
                }) => {
                    state.log(
                        Record::new(Decision::Blocked, requested)
                            .tenant(&tenant)
                            .route(path_and_query)
                            .spend(spent, Some(limit))
                            .reasons(vec!["the tenant's token budget is spent".to_owned()]),
                    );

                    return error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "tokens_exceeded",
                        format!(
                            "this prompt of about {requested} tokens would take {tenant} to \
                             {spent} against a budget of {limit}"
                        ),
                        Vec::new(),
                    );
                }
            };

            let blocked: Vec<String> = checked
                .iter()
                .filter(|one| one.blocked())
                .flat_map(|one| one.reasons().to_vec())
                .collect();

            let findings: Vec<crate::Finding> = checked
                .iter()
                .flat_map(|one| one.findings().to_vec())
                .collect();

            let tokens: u64 = checked.iter().map(Checked::estimated_tokens).sum();

            if !blocked.is_empty() {
                state.log(
                    Record::new(Decision::Blocked, tokens)
                        .tenant(&tenant)
                        .route(path_and_query)
                        .model(model_of(&body))
                        .with_findings(&findings, |group| state.guard.policy().action(group))
                        .reasons(blocked.clone()),
                );

                return error(
                    StatusCode::FORBIDDEN,
                    "prompt_blocked",
                    "the prompt was refused by policy".to_owned(),
                    blocked,
                );
            }

            let sanitised: Vec<String> = checked
                .iter()
                .map(|one| one.sanitised().to_owned())
                .collect();

            let masked = sanitised != originals;

            rewrite(&mut body, &sanitised);

            outgoing = match serde_json::to_vec(&body) {
                Ok(bytes) => bytes,
                // Unreachable: the value came from `from_slice`. Forwarding the
                // original would send the unmasked prompt, so it fails closed.
                Err(error_) => {
                    tracing::error!("a parsed body could not be re-serialised: {error_}");

                    return error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "the request could not be rewritten and was not forwarded".to_owned(),
                        Vec::new(),
                    );
                }
            };

            state.log(
                Record::new(
                    if masked {
                        Decision::Masked
                    } else {
                        Decision::Allowed
                    },
                    tokens,
                )
                .tenant(&tenant)
                .route(path_and_query)
                .model(model_of(&body))
                .with_findings(&findings, |group| state.guard.policy().action(group)),
            );
        }
    }

    send(&state, parts.method, &parts.uri, parts.headers, outgoing).await
}

/// Forwards the request and streams the answer back.
async fn send(
    state: &AppState,
    method: Method,
    uri: &Uri,
    headers: HeaderMap,
    body: Vec<u8>,
) -> Response {
    let target = format!(
        "{}{}",
        state.config.upstream_base(),
        uri.path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/"),
    );

    let mut request = state.client.request(method, &target);

    for (name, value) in headers.iter() {
        if HOP_BY_HOP.contains(&name.as_str()) {
            continue;
        }

        request = request.header(name, value);
    }

    let upstream = match request.body(body).send().await {
        Ok(response) => response,
        Err(reason) => {
            return error(
                StatusCode::BAD_GATEWAY,
                "upstream_unreachable",
                format!("{target}: {reason}"),
                Vec::new(),
            )
        }
    };

    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut response = Response::builder().status(status);

    for (name, value) in upstream.headers().iter() {
        if HOP_BY_HOP.contains(&name.as_str()) {
            continue;
        }

        if let Ok(name) = HeaderName::from_bytes(name.as_ref()) {
            response = response.header(name, value);
        }
    }

    // Streamed rather than buffered: a chat completion with `stream: true`
    // must reach the client token by token, and buffering it here would undo
    // the whole point of a local model.
    let stream = upstream.bytes_stream();

    response
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| {
            error(
                StatusCode::BAD_GATEWAY,
                "upstream_unreachable",
                "the upstream response could not be forwarded".to_owned(),
                Vec::new(),
            )
        })
}

fn tenant_of(headers: &HeaderMap, header_name: &str) -> String {
    headers
        .get(header_name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|tenant| !tenant.is_empty())
        // A header value is attacker-controlled, so it is bounded and stripped
        // of anything that would break an NDJSON line or grow it without end.
        .map(|tenant| {
            tenant
                .chars()
                .filter(|character| {
                    character.is_alphanumeric() || matches!(character, '-' | '_' | '.' | ':' | '@')
                })
                .take(64)
                .collect::<String>()
        })
        .filter(|tenant| !tenant.is_empty())
        .unwrap_or_else(|| crate::DEFAULT_TENANT.to_owned())
}

fn model_of(body: &Value) -> String {
    body.get("model")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .chars()
        .take(128)
        .collect()
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"))
}

/// An error body in the shape both the OpenAI and Ollama clients understand,
/// with the reasons alongside so a caller can show the user why.
fn error(status: StatusCode, kind: &str, message: String, reasons: Vec<String>) -> Response {
    let mut error = json!({
        "message": message,
        "type": kind,
        "code": kind,
    });

    if !reasons.is_empty() {
        error["reasons"] = json!(reasons);
    }

    (
        status,
        axum::Json(json!({ "error": error, "error_message": message })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_text_in_an_openai_chat_request() {
        let body = json!({
            "model": "llama3.1",
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": "You are terse."},
                {"role": "user", "content": "Mail ana@example.com"},
            ],
        });

        let mut found = texts(&body);
        found.sort();

        assert_eq!(found, ["Mail ana@example.com", "You are terse."]);
    }

    #[test]
    fn finds_the_text_in_a_structured_content_array() {
        let body = json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "Look at this"},
                    {"type": "image_url", "image_url": {"url": "https://example.test/a.png"}},
                ],
            }],
        });

        assert_eq!(texts(&body), ["Look at this"]);
    }

    #[test]
    fn finds_the_text_in_an_ollama_generate_request() {
        let body = json!({
            "model": "llama3.1",
            "system": "Be brief.",
            "prompt": "Summarise 203.0.113.10",
            "stream": true,
        });

        let mut found = texts(&body);
        found.sort();

        assert_eq!(found, ["Be brief.", "Summarise 203.0.113.10"]);
    }

    #[test]
    fn finds_the_text_in_an_embeddings_request_with_an_array_input() {
        let body = json!({"model": "nomic", "input": ["first", "second"]});

        assert_eq!(texts(&body), ["first", "second"]);
    }

    #[test]
    fn leaves_everything_that_is_not_prompt_text_alone() {
        let body = json!({
            "model": "llama3.1",
            "messages": [{"role": "user", "content": "hello", "name": "ana"}],
            "tools": [{"type": "function", "function": {"name": "lookup_user"}}],
            "api_key": "sk-should-not-be-collected-aaaaaaaaaaaaaaaaa",
        });

        assert_eq!(texts(&body), ["hello"]);
    }

    #[test]
    fn writes_replacements_back_into_the_same_places() {
        let mut body = json!({
            "messages": [
                {"role": "system", "content": "a"},
                {"role": "user", "content": "b"},
            ],
        });

        let originals = texts(&body);
        let replaced: Vec<String> = originals.iter().map(|text| format!("{text}!")).collect();

        rewrite(&mut body, &replaced);

        assert_eq!(body["messages"][0]["content"], format!("{}!", originals[0]));
        assert_eq!(body["messages"][1]["content"], format!("{}!", originals[1]));
    }

    #[test]
    fn the_traversal_order_is_the_same_both_ways() {
        // The two passes line up by position alone, so a change to the
        // traversal that reorders one and not the other would swap a user's
        // message with a system prompt. One body, visited twice.
        let mut body = json!({
            "zebra": {"content": "last"},
            "alpha": {"content": "first"},
            "messages": [{"content": "middle"}],
        });

        let originals = texts(&body);
        let numbered: Vec<String> = (0..originals.len()).map(|n| n.to_string()).collect();

        rewrite(&mut body, &numbered);

        let after = texts(&body);

        assert_eq!(after, numbered, "the second pass visited a different order");
    }

    #[test]
    fn a_body_with_no_text_fields_is_left_alone() {
        let body = json!({"model": "llama3.1", "keep_alive": "5m"});

        assert!(texts(&body).is_empty());
    }

    #[test]
    fn reads_the_tenant_from_the_configured_header() {
        let mut headers = HeaderMap::new();
        headers.insert("x-tenant-id", "acme-eu".parse().expect("value"));

        assert_eq!(tenant_of(&headers, "X-Tenant-Id"), "acme-eu");
        assert_eq!(
            tenant_of(&HeaderMap::new(), "X-Tenant-Id"),
            crate::DEFAULT_TENANT
        );
    }

    #[test]
    fn a_tenant_header_cannot_inject_into_the_audit_log_or_grow_without_end() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-tenant-id",
            format!("ac\"me {}", "x".repeat(200))
                .parse()
                .expect("value"),
        );

        let tenant = tenant_of(&headers, "X-Tenant-Id");

        assert!(!tenant.contains('"'));
        assert!(!tenant.contains(' '));
        assert_eq!(tenant.len(), 64);
    }

    #[test]
    fn reads_the_model_name_for_the_audit_line() {
        assert_eq!(model_of(&json!({"model": "llama3.1:8b"})), "llama3.1:8b");
        assert_eq!(model_of(&json!({})), "unknown");
    }
}
