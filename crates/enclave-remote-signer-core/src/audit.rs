//! Per-signature audit: the contract.
//!
//! A record carries WHO asked, WHAT method, WHICH kind or WHICH website, and the DECISION —
//! never the content, never the tags, never the path of a URL. Nothing here can leak a
//! message.

use core::fmt;

use crate::profile::Profile;

/// Seconds since the Unix epoch. One clock for every journal line, so records and gap
/// markers can be ordered against each other.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Why a request was refused. Closed set on purpose: an audit line is read by people and
/// scripts, and a free-form reason would drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// The NIP-46 method is not in the policy allowlist.
    MethodNotAllowed,
    /// `sign_event` for a kind the policy does not allow.
    KindNotAllowed,
    /// The HTTP request goes to a domain the agent's policy does not list.
    DomainNotAllowed,
    /// The caller, or the bunker as a whole, exceeded its rate.
    RateLimited,
    /// No valid agent credential.
    Unauthorized,
    /// The credential was revoked after the caller connected.
    Revoked,
}

impl DenyReason {
    /// Stable identifier written to the journal.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MethodNotAllowed => "method_not_allowed",
            Self::KindNotAllowed => "kind_not_allowed",
            Self::DomainNotAllowed => "domain_not_allowed",
            Self::RateLimited => "rate_limited",
            Self::Unauthorized => "unauthorized",
            Self::Revoked => "revoked",
        }
    }
}

/// The outcome of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approved,
    Denied(DenyReason),
}

impl Decision {
    pub fn is_approved(&self) -> bool {
        matches!(self, Self::Approved)
    }
}

/// One line of the journal.
///
/// There is deliberately no field that could hold request content: the absence is
/// structural, not a convention someone could forget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Unix seconds.
    pub at: u64,
    /// The profile the request came through.
    pub profile: Profile,
    /// The custodied key addressed, as its profile names it: for Nostr, the public key in
    /// hex; for Web Bot Auth, the `keyid`. None when the request names no key: an HTTP
    /// request names one through its agent only.
    pub identity: Option<String>,
    /// Who sent the request, named the same way: for Nostr, the NIP-46 client key. An
    /// HTTP request has no such key.
    pub caller: Option<String>,
    /// The agent behind the caller, if any — even a revoked one.
    pub agent: Option<String>,
    /// What was asked, as on the wire: a NIP-46 method name (`sign_event`,
    /// `get_public_key`…), or the method of the HTTP request to sign.
    pub method: String,
    /// Event kind, for `sign_event` only.
    pub kind: Option<u16>,
    /// The website an HTTP request goes to: the host and the port, never the path or the
    /// query.
    pub authority: Option<String>,
    pub decision: Decision,
}

impl AuditRecord {
    /// One JSON object, no trailing newline. Flat on purpose, so `jq` and `grep` work
    /// without knowing the schema.
    pub fn to_json_line(&self) -> String {
        let (decision, reason) = match self.decision {
            Decision::Approved => ("approved", None),
            Decision::Denied(r) => ("denied", Some(r.as_str())),
        };
        let mut line = serde_json::json!({
            "at": self.at,
            "identity": self.identity,
            "caller": self.caller,
            "agent": self.agent,
            "method": self.method,
            "kind": self.kind,
            "decision": decision,
            "reason": reason,
        });
        // A Nostr line keeps the shape it had before there were profiles: the scripts
        // that read the journal were written against it.
        if self.profile != Profile::Nostr {
            line["profile"] = self.profile.as_str().into();
            line["authority"] = self.authority.as_deref().into();
        }
        line.to_string()
    }
}

/// Where audit records go.
///
/// CONTRACT: `record` is called from `NostrConnectSignerActions::approve`, which is
/// synchronous. An implementation MUST NOT block and MUST NOT perform I/O. It returns
/// nothing because the caller could do nothing useful with an error mid-decision: a sink
/// that cannot keep up must account for what it lost itself.
pub trait AuditSink: fmt::Debug + Send + Sync {
    fn record(&self, record: AuditRecord);
}
