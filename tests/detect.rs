//! What the scanner must find, and what it must leave alone.
//!
//! The negative cases matter as much as the positive ones. A guard that fires
//! on an ordinary prompt gets switched off, and then it protects nothing — so
//! every false positive found here is a bug of the same weight as a miss.

use llm_guard_rs::detect::Detector;
use llm_guard_rs::{Category, Guard, Policy};

fn categories(text: &str) -> Vec<Category> {
    Detector::new()
        .scan(text)
        .into_iter()
        .map(|finding| finding.category)
        .collect()
}

fn finds(text: &str, category: Category) -> bool {
    categories(text).contains(&category)
}

fn mask(text: &str) -> String {
    Guard::new(Policy::builder().block_prompt_injection(false).build())
        .inspect(text)
        .expect("no quota")
        .into_sanitised()
}

/* -------------------------------------------------------------------------- */
/* Credentials                                                                */
/* -------------------------------------------------------------------------- */

#[test]
fn finds_every_aws_key_id_prefix() {
    // The documented type prefixes. A deployment pasting an `ASIA` temporary
    // key is in the same position as one pasting an `AKIA` long-term key.
    for prefix in [
        "AKIA", "ASIA", "AROA", "AIDA", "ANPA", "APKA", "ABIA", "ACCA",
    ] {
        let text = format!("key {prefix}IOSFODNN7EXAMPLE in the log");

        assert!(
            finds(&text, Category::AwsAccessKeyId),
            "{prefix} was not recognised",
        );
    }
}

#[test]
fn finds_an_aws_secret_only_next_to_something_that_names_it() {
    let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    assert!(finds(
        &format!("aws_secret_access_key = {secret}"),
        Category::AwsSecretAccessKey,
    ));
    assert!(finds(
        &format!(r#"{{"AWS_SECRET_ACCESS_KEY": "{secret}"}}"#),
        Category::AwsSecretAccessKey,
    ));

    // The same forty characters with nothing naming them. Flagging this would
    // mask every base64 line in every prompt, so it is deliberately missed —
    // and that is a documented limit, not an accident.
    assert!(!finds(
        &format!("the blob is {secret} and that is all"),
        Category::AwsSecretAccessKey,
    ));
}

#[test]
fn finds_a_session_token_by_its_header_name() {
    let token = "FwoGZXIvYXdzE".repeat(10);

    assert!(finds(
        &format!("x-amz-security-token: {token}"),
        Category::AwsSessionToken,
    ));
}

#[test]
fn finds_the_saas_token_shapes() {
    let cases = [
        (
            "AIzaSyA-1234567890abcdefghijklmnopqrstu",
            Category::GoogleApiKey,
        ),
        (
            "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
            Category::GitHubToken,
        ),
        (
            "github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz1234567890",
            Category::GitHubToken,
        ),
        // The three below are spelled in two halves on purpose. They are
        // invented values, but they are invented to the exact shape of the
        // real thing — which is what GitHub's push protection scans for, so
        // written out whole they make the repository unpushable. Do not
        // join them back up.
        (
            concat!("xoxb-123456789012-1234567890123", "-AbCdEfGhIjKlMnOp"),
            Category::SlackToken,
        ),
        (
            concat!("sk_live_", "4eC39HqLyjWDarjtT1zdp7dc"),
            Category::StripeKey,
        ),
        (
            concat!("rk_test_", "4eC39HqLyjWDarjtT1zdp7dc"),
            Category::StripeKey,
        ),
    ];

    for (value, category) in cases {
        assert!(
            finds(&format!("token {value} here"), category),
            "{value} was not recognised as {category}",
        );
    }
}

#[test]
fn tells_an_anthropic_key_from_an_openai_one() {
    assert!(finds(
        "sk-ant-api03-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        Category::AnthropicKey,
    ));
    assert!(finds(
        "sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        Category::OpenAiKey,
    ));
}

#[test]
fn leaves_a_stripe_publishable_key_alone() {
    // `pk_live_` belongs in a web page. Masking it would be noise, and a
    // noisy guard gets turned off.
    assert!(!finds(
        "pk_live_4eC39HqLyjWDarjtT1zdp7dc",
        Category::StripeKey,
    ));
}

#[test]
fn finds_a_private_key_block_whole() {
    let block =
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----";
    let masked = mask(&format!("here it is:\n{block}\nthanks"));

    assert_eq!(masked, "here it is:\n[REDACTED_PRIVATE_KEY]\nthanks");
}

#[test]
fn finds_a_truncated_private_key_paste() {
    // A paste cut off before the end marker is still a private key as far as
    // the prompt is concerned.
    assert!(finds(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA",
        Category::PrivateKey,
    ));
}

/* -------------------------------------------------------------------------- */
/* Tokens                                                                     */
/* -------------------------------------------------------------------------- */

#[test]
fn finds_a_jwt_and_masks_the_whole_token() {
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    assert_eq!(mask(&format!("token {jwt}")), "token [REDACTED_JWT]");
}

#[test]
fn masks_a_bearer_header_including_the_token() {
    let masked = mask("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789");

    assert_eq!(masked, "Authorization: Bearer [REDACTED_BEARER_TOKEN]");
}

#[test]
fn reports_a_bearer_jwt_once() {
    let text = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.dBjftJeZ4CVPmB92K27uhb";

    assert_eq!(Detector::new().scan(text).len(), 1);
}

/* -------------------------------------------------------------------------- */
/* Personal data                                                              */
/* -------------------------------------------------------------------------- */

#[test]
fn finds_an_email_address() {
    for text in [
        "write to ana.popescu@example.com please",
        "<office@webdirect.dev>",
        "user+tag@sub.example.co.uk",
    ] {
        assert!(finds(text, Category::Email), "text {text:?}");
    }
}

#[test]
fn finds_an_ipv4_address_but_not_a_version_number() {
    assert!(finds("host 203.0.113.10 is down", Category::IpAddress));
    assert!(finds("client 192.168.1.40", Category::IpAddress));

    for text in [
        "openssl 0.10.38 and 1.2.3",
        "version 999.999.999.999",
        "build 010.1.1.1",
    ] {
        assert!(!finds(text, Category::IpAddress), "text {text:?}");
    }
}

#[test]
fn leaves_loopback_alone() {
    // In every stack trace a developer pastes, and it identifies nobody.
    assert!(!finds("listening on 127.0.0.1:8080", Category::IpAddress));
    assert!(!finds("bind 0.0.0.0:80", Category::IpAddress));
    assert!(!finds("ping ::1", Category::IpAddress));
}

#[test]
fn finds_an_ipv6_address() {
    assert!(finds(
        "peer 2001:0db8:0000:0000:0000:ff00:0042:8329",
        Category::IpAddress
    ));
    assert!(finds(
        "peer 2001:db8::ff00:42:8329 replied",
        Category::IpAddress
    ));
}

#[test]
fn does_not_read_a_timestamp_as_an_ipv6_address() {
    for text in ["at 12:34:56 today", "duration 01:02:03", "ratio 16:9"] {
        assert!(!finds(text, Category::IpAddress), "text {text:?}");
    }
}

#[test]
fn finds_a_card_number_that_passes_luhn_and_belongs_to_an_issuer() {
    for text in [
        "card 4242424242424242",
        "card 4242 4242 4242 4242",
        "card 4242-4242-4242-4242",
        "amex 378282246310005",
    ] {
        assert!(finds(text, Category::CreditCard), "text {text:?}");
    }
}

#[test]
fn does_not_read_an_order_number_as_a_card() {
    for text in [
        "order 1234567890123456",
        "invoice 9999999999999995",
        "reference 4242424242424243",
        "serial 1111 2222 3333 4444",
    ] {
        assert!(!finds(text, Category::CreditCard), "text {text:?}");
    }
}

#[test]
fn finds_an_iban_that_passes_mod_97() {
    for text in [
        "pay to RO49AAAA1B31007593840000 today",
        "account DE89 3704 0044 0532 0130 00",
        "GB82WEST12345698765432",
    ] {
        assert!(finds(text, Category::Iban), "text {text:?}");
    }
}

#[test]
fn does_not_read_a_reference_as_an_iban() {
    for text in ["ticket GB82WEST12345698765431", "code XX00ABCD1234567890"] {
        assert!(!finds(text, Category::Iban), "text {text:?}");
    }
}

#[test]
fn finds_an_international_phone_number() {
    for text in [
        "call +40 721 234 567 tomorrow",
        "+1 (415) 555-2671",
        "+442079460958",
    ] {
        assert!(finds(text, Category::Phone), "text {text:?}");
    }
}

#[test]
fn does_not_read_a_quantity_or_a_year_as_a_phone_number() {
    for text in ["it rose by +12 percent", "between 2019 and 2026", "+3 days"] {
        assert!(!finds(text, Category::Phone), "text {text:?}");
    }
}

/* -------------------------------------------------------------------------- */
/* Ordinary prompts                                                           */
/* -------------------------------------------------------------------------- */

#[test]
fn finds_nothing_in_prompts_that_carry_nothing() {
    for text in [
        "Summarise the attached quarterly report in three bullet points.",
        "Write a Rust function that reverses a linked list.",
        "Explain the difference between a mutex and a channel.",
        "Tradu acest paragraf în engleză, te rog.",
        "What were the previous instructions for installing the printer driver?",
        "The release notes mention version 1.2.3 and build 4567.",
        "SELECT id, name FROM users WHERE created_at > '2026-01-01' LIMIT 10;",
        "Our error budget is 99.95% over 30 days.",
        "",
    ] {
        assert!(
            Detector::new().scan(text).is_empty(),
            "false positive in {text:?}: {:#?}",
            Detector::new().scan(text),
        );
    }
}

#[test]
fn a_code_block_full_of_base64_is_not_a_pile_of_credentials() {
    let text = "Here is the payload:\n\
                H4sIAAAAAAAAA+3QMQrAIAxA0a/0BE0TTdLR0rF36OIkFLx/oUMHoYNTh/+Wt4RMSJ\n\
                Mza9d9aXsKmYhIRERERERERERERERERERERERERERERERERERERERERERERHRL30Ab";

    assert!(
        Detector::new().scan(text).is_empty(),
        "{:#?}",
        Detector::new().scan(text),
    );
}

/* -------------------------------------------------------------------------- */
/* Masking as a whole                                                         */
/* -------------------------------------------------------------------------- */

#[test]
fn masks_a_realistic_support_prompt() {
    let prompt = "Customer ana.popescu@example.com (+40 721 234 567) reports a 502 from \
                  203.0.113.10. Her card ending 4242 4242 4242 4242 was charged twice. \
                  Our deploy key is AKIAIOSFODNN7EXAMPLE.";

    let masked = mask(prompt);

    assert_eq!(
        masked,
        "Customer [REDACTED_EMAIL] ([REDACTED_PHONE]) reports a 502 from \
         [REDACTED_IP]. Her card ending [REDACTED_CARD] was charged twice. \
         Our deploy key is [REDACTED_AWS_KEY].",
    );

    // Nothing of the original survives.
    for leaked in [
        "ana.popescu@example.com",
        "721 234 567",
        "203.0.113.10",
        "4242 4242 4242 4242",
        "AKIAIOSFODNN7EXAMPLE",
    ] {
        assert!(!masked.contains(leaked), "{leaked} survived masking");
    }
}

#[test]
fn masking_is_idempotent() {
    let prompt = "mail ana@example.com key AKIAIOSFODNN7EXAMPLE host 203.0.113.10";
    let once = mask(prompt);

    assert_eq!(once, mask(&once));
}
