//! The journal is read by scripts (`jq`, `grep`) and kept for years: its lines are an
//! interface. These tests pin them byte for byte, so that a refactoring of the audit
//! types cannot change what a Nostr decision looks like on disk.

use enclave_remote_signer_core::{AuditRecord, Decision, DenyReason, Profile};

const IDENTITY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const CALLER: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const AT: u64 = 1_791_323_857;

fn record(agent: Option<&str>, method: &str, kind: Option<u16>, decision: Decision) -> AuditRecord {
    AuditRecord {
        at: AT,
        profile: Profile::Nostr,
        identity: Some(IDENTITY.to_string()),
        caller: Some(CALLER.to_string()),
        agent: agent.map(String::from),
        method: method.to_string(),
        kind,
        authority: None,
        decision,
    }
}

const KEYID: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";

/// The record of a request to sign `GET` on `example.com`, from `agent` if any.
fn http_record(agent: Option<&str>, decision: Decision) -> AuditRecord {
    AuditRecord {
        at: AT,
        profile: Profile::WebBotAuth,
        identity: agent.map(|_| KEYID.to_string()),
        caller: None,
        agent: agent.map(String::from),
        method: "GET".to_string(),
        kind: None,
        authority: Some("example.com".to_string()),
        decision,
    }
}

#[test]
fn an_approved_signature_is_one_flat_line() {
    let line = record(Some("my-agent"), "sign_event", Some(1), Decision::Approved).to_json_line();
    assert_eq!(
        line,
        format!(
            r#"{{"agent":"my-agent","at":{AT},"caller":"{CALLER}","decision":"approved","identity":"{IDENTITY}","kind":1,"method":"sign_event","reason":null}}"#
        )
    );
}

#[test]
fn a_refusal_keeps_every_field_and_names_its_reason() {
    let denied = Decision::Denied(DenyReason::Unauthorized);
    let line = record(None, "connect", None, denied).to_json_line();
    assert_eq!(
        line,
        format!(
            r#"{{"agent":null,"at":{AT},"caller":"{CALLER}","decision":"denied","identity":"{IDENTITY}","kind":null,"method":"connect","reason":"unauthorized"}}"#
        )
    );
}

/// A line that is not a Nostr one says so, and names the website: two more fields, and
/// the others where a script already looks for them.
#[test]
fn an_http_signature_names_its_profile_and_its_website() {
    let line = http_record(Some("crawler"), Decision::Approved).to_json_line();
    assert_eq!(
        line,
        format!(
            r#"{{"agent":"crawler","at":{AT},"authority":"example.com","caller":null,"decision":"approved","identity":"{KEYID}","kind":null,"method":"GET","profile":"web-bot-auth","reason":null}}"#
        )
    );
}

#[test]
fn a_refused_http_signature_from_nobody_names_no_key() {
    let denied = Decision::Denied(DenyReason::Unauthorized);
    let line = http_record(None, denied).to_json_line();
    assert_eq!(
        line,
        format!(
            r#"{{"agent":null,"at":{AT},"authority":"example.com","caller":null,"decision":"denied","identity":null,"kind":null,"method":"GET","profile":"web-bot-auth","reason":"unauthorized"}}"#
        )
    );
}

#[test]
fn every_refusal_reason_keeps_its_name() {
    let reasons = [
        (DenyReason::MethodNotAllowed, "method_not_allowed"),
        (DenyReason::KindNotAllowed, "kind_not_allowed"),
        (DenyReason::DomainNotAllowed, "domain_not_allowed"),
        (DenyReason::RateLimited, "rate_limited"),
        (DenyReason::Unauthorized, "unauthorized"),
        (DenyReason::Revoked, "revoked"),
    ];
    for (reason, name) in reasons {
        let line = record(None, "ping", None, Decision::Denied(reason)).to_json_line();
        assert!(line.ends_with(&format!(r#""reason":"{name}"}}"#)), "{line}");
    }
}
