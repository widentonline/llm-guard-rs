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

- Detection in one pass with Aho-Corasick, so the cost does not grow with the number of configured patterns.
- Masks personal data, AWS and cloud credentials, and bearer tokens. A masked value is never written to the audit log.
- Blocks prompt injection, including instructions arriving inside retrieved documents rather than from the user.
- Speaks the OpenAI and Ollama request formats, so an existing client moves over by changing a base URL.
- Per-tenant token quotas, counted before the request reaches the model.
- NDJSON audit log: what was masked, by which rule, and for whom.
- Responses stream through untouched. Masking happens on the way in, so the first token out is not delayed.

## Requirements

- [Rust](https://rustup.rs/) stable and Cargo
- An inference server: Ollama, or vLLM with an OpenAI-compatible endpoint

## Install

As a library:

```sh
cargo add llm-guard-rs
```

As a standalone proxy:

```sh
cargo install llm-guard-rs --features bin
llm-guard-rs --listen 0.0.0.0:8080 --upstream http://127.0.0.1:11434
```

## Use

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

let checked = guard.inspect(prompt)?;

if checked.blocked() {
    return Err(AppError::PromptRejected(checked.reasons().to_vec()));
}

send_to_model(checked.sanitised()).await?;
```

What a masked prompt looks like:

```json
{
  "prompt":    "Analyse the log with AKIAIOSFODNN7EXAMPLE for client 192.168.1.40",
  "sanitized": "Analyse the log with [REDACTED_AWS_KEY] for client [REDACTED_IP]"
}
```

## Request path

```
app -> llm-guard-rs (mask and policy) -> local vLLM or Ollama -> streamed response
```

## Tests

```sh
cargo test --workspace
cargo clippy -- -D warnings
```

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
