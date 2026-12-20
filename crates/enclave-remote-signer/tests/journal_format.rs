//! The journal is read by scripts (`jq`, `grep`) and kept for years: its lines are an
//! interface. These tests pin them byte for byte, so that a refactoring of the audit
//! types cannot change what a Nostr decision looks like on disk.

use enclave_remote_signer_core::{AuditRecord, Decision, DenyReason};

const IDENTITY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const CALLER: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const AT: u64 = 1_791_323_857;

fn record(agent: Option<&str>, method: &str, kind: Option<u16>, decision: Decision) -> AuditRecord {
    AuditRecord {
        at: AT,
        identity: IDENTITY.to_string(),
        caller: CALLER.to_string(),
        agent: agent.map(String::from),
        method: method.to_string(),
        kind,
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
