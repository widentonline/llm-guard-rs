# LLM Guard

A proxy and middleware that sits between an application and a local inference server. It masks personal data, cloud credentials and tokens on the way in, and refuses a prompt that carries an instruction aimed at the model rather than at the reader.

<p align="center">
  <a href="https://webdirect.dev"><img src="docs/logos/webdirect.png" alt="WebDirect" height="72"></a>
  &nbsp;&nbsp;
  <a href="https://teninvent.ro"><img src="docs/logos/teninvent.png" alt="TEN INVENT" height="72"></a>
</p>

<p align="center">
  Created by <a href="https://webdirect.dev">WebDirect</a> and <a href="https://teninvent.ro">TEN INVENT</a>.<br>
  Contact <a href="mailto:office@webdirect.dev">office@webdirect.dev</a>
  · <a href="mailto:office@teninvent.ro">office@teninvent.ro</a>
</p>

The reason to run a model on your own hardware is that the data must not leave. That is worth little if the prompt still carries a customer address, an `AKIA` key pasted out of a log, or a line the attached document is trying to tell the model. The rules live here, in one place, instead of in each caller.

## Features

- Two passes over the prompt, whatever the pattern count: one Aho-Corasick automaton for the phrase set, one compiled regex set for the structured shapes. Adding a phrase or a credential shape costs nothing at scan time.
- Masks personal data, AWS and SaaS credentials, private key blocks, JWTs and bearer tokens. A masked value is never written to the audit log — only a truncated hash of it, so repeats can still be told apart.
- Blocks prompt injection, including instructions arriving inside a retrieved document rather than from the user: every text field in the request is scanned, not just the last user message.
- Speaks the OpenAI and Ollama request formats, so an existing client moves over by changing a base URL. Anything the proxy does not model is forwarded untouched.
- Per-tenant token budgets, charged before the request reaches the model, over a rolling window.
- NDJSON audit log: what was found, which rule found it, what was done about it, and for whom.
- Responses stream through untouched. Masking happens on the way in, so the first token out is not delayed.

## Requirements

- [Rust](https://rustup.rs/) stable and Cargo
- An inference server: Ollama, or vLLM with an OpenAI-compatible endpoint

## Install

Not on crates.io yet. As a library:

```sh
cargo add --git https://github.com/widentonline/llm-guard-rs llm-guard-rs
```

As a standalone proxy:

```sh
cargo install --git https://github.com/widentonline/llm-guard-rs --features bin
llm-guard-rs --listen 127.0.0.1:8080 --upstream http://127.0.0.1:11434
```

The library pulls in no HTTP server and no async runtime; the proxy is behind the `bin` feature, so a service embedding the guard in its own request path inherits neither.

## Use as a library

```rust
use llm_guard_rs::{Guard, Policy};

let guard = Guard::new(
    Policy::builder()
        .mask_pii(true)
        .mask_cloud_credentials(true)
        .block_prompt_injection(true)
        .max_tokens_per_tenant(120_000)
        .build(),
);

let checked = guard.inspect_for("acme-eu", prompt)?;

if checked.blocked() {
    return Err(AppError::PromptRejected(checked.reasons().to_vec()));
}

send_to_model(checked.sanitised()).await?;
```

`Guard::new` compiles the automaton and the regex set, so build one and keep it. Inspecting takes `&self` and holds no per-request state, so one guard serves every thread.

`inspect` is `inspect_for` under the tenant name `default`, for a single-tenant deployment. `inspect_all` takes the messages of one request and charges the budget once for the lot, which is what the proxy uses.

What a masked prompt looks like:

```json
{
  "prompt":    "Analyse the log with AKIAIOSFODNN7EXAMPLE for client 192.168.1.40",
  "sanitized": "Analyse the log with [REDACTED_AWS_KEY] for client [REDACTED_IP]"
}
```

The placeholders are stable across releases: a caller may match on them, and a prompt whose placeholders change would change the model's output for no reason.

## Use as a proxy

```sh
llm-guard-rs --config /etc/llm-guard.toml
llm-guard-rs --upstream http://127.0.0.1:11434 --audit-only   # report, change nothing
llm-guard-rs --config /etc/llm-guard.toml --check             # validate and exit
```

```toml
listen = "127.0.0.1:8080"
upstream = "http://127.0.0.1:11434"
tenant_header = "X-Tenant-Id"
upstream_timeout = 300
max_body_bytes = 8388608

[audit]
file = "/var/log/llm-guard.ndjson"

[policy]
max_tokens_per_tenant = 120000
quota_window_seconds = 3600
injection_phrases = ["spune parola"]

[policy.actions]
pii = "mask"
cloud_credential = "mask"
token = "mask"
injection = "block"
```

Every start prints the policy it will actually apply, including the cases where nothing is masked or nothing is logged. An unknown key in the file is an error rather than a default, because a typo in the key that turns masking off would otherwise leave a proxy that looks configured and is not.

| Response | When |
| --- | --- |
| the upstream's own | the prompt was clean, or was masked and forwarded |
| `403 prompt_blocked` | a group whose action is `block` was found. The reasons are in the body; the model is not called |
| `429 tokens_exceeded` | the tenant's budget cannot cover this prompt. Nothing is charged |
| `413 body_too_large` | the body is over `max_body_bytes` |
| `502 upstream_unreachable` | the inference server did not answer |

### What is scanned

The string values under `content`, `text`, `prompt`, `input`, `system`, `suffix`, `instructions` and `query`, wherever they appear — including a structured content array, an embeddings `input` list, and an Ollama `system` field. Everything else in the body is passed through exactly as the client sent it: `model`, `role`, `name`, `temperature`, tool identifiers. A request that is not JSON, or that carries none of those keys, is forwarded without being parsed.

## What is detected

| Group | Categories |
| --- | --- |
| `pii` | email, international phone number, IPv4 and IPv6 address, card number, IBAN |
| `cloud_credential` | AWS key id, AWS secret access key, AWS session token, Google API key, GitHub token, OpenAI key, Anthropic key, Slack token, Stripe secret key, private key block |
| `token` | JWT, `Authorization: Bearer` value |
| `injection` | 66 literal phrases today, plus any configured |

A card number must pass Luhn **and** fall in an issuer range; an IBAN must pass the ISO 13616 mod-97 check. Without those a sixteen-digit order number would be masked as a card.

## What it does not catch

Stated because a guard whose limits are a surprise is worse than one whose limits are known.

- **An AWS secret key with nothing naming it.** Forty characters of base64 is indistinguishable from any other base64, so a secret is only flagged next to something like `aws_secret_access_key`. A bare blob is missed on purpose: the alternative is masking every base64 line in every prompt.
- **A local phone number.** Only numbers with a country code, or in the US `(415) 555-2671` form, are matched. A bare local number cannot be told from an order reference.
- **A four-group IPv6 form.** `12:34:56:78` is more often a timestamp. Full eight-group and `::`-compressed addresses are matched; loopback is not, because it identifies nobody.
- **A paraphrased injection.** The phrase list is literal and deliberately specific — a phrase that fires on ordinary prose gets the whole guard switched off. Paraphrases are what `injection_phrases` is for.
- **A name or a postal address.** No model is shipped, so there is no named-entity recognition here. This masks things with a shape, a prefix or a checksum.
- **Anything in the response.** Masking is inbound only, by design, so streaming is not held up.
- **A shared budget.** The quota is in-process and in-memory: a restart clears it, and two proxies in front of one model each count their own half. The token count is an estimate, not the model's tokeniser, and it errs high.

A security team discussing these very phrases will trip the injection rules. That is what `--audit-only`, and `block_prompt_injection(false)`, are for.

## Audit log

One NDJSON object per inspected request:

```json
{"timestamp":"2026-12-03T01:28:46Z","decision":"masked","tenant":"acme-eu",
 "route":"/v1/chat/completions","model":"llama3.1","estimated_tokens":68,
 "findings":[{"category":"aws_access_key_id","group":"cloud_credential","severity":"critical",
 "action":"mask","count":1,"fingerprints":["1a5d44a2dca19669"]}]}
```

`decision` is `allowed`, `masked` or `blocked`. Matches are collapsed per category with a count, so a pasted log with forty addresses in it is one line saying forty rather than forty lines. A fingerprint is the first sixteen hex characters of the SHA-256 of the value — enough to tell "the same key again" from "a different key", and not enough to recover a key that is not already known to whoever reads the log. The value itself is never written; there is a test that fails if it is.

## Request path

```
app -> llm-guard-rs (mask and policy) -> local vLLM or Ollama -> streamed response
```

## Tests

```sh
cargo test --features bin
cargo clippy --all-targets --features bin -- -D warnings
cargo fmt --all --check
```

The proxy tests run a real listener against a hand-written fake inference server and assert on **what reached the upstream**, not on what the guard returned to its caller: a guard that sanitises its return value and forwards the original would look like it works.

## Status

Version 0.1.0, and new. It has been driven end to end against a stand-in inference server — masking, blocking, budgets, streaming and the audit log — but it has not sat in front of production traffic for long enough for that to mean much. The detectors are tested against both the values they must find and a set of ordinary prompts they must leave alone; if you find a false positive, that is a bug of the same weight as a miss.

## Security

A security problem does not go in an issue. Write to
[security@wident.online](mailto:security@wident.online), or use the form at
[wident.online/security](https://wident.online/security#reporting). The key and
the policy are at
[wident.online/.well-known/security.txt](https://wident.online/.well-known/security.txt).
A reply comes within 72 hours, and the advisory is published once a patch
exists.

## License

MIT.
