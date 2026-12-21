//! The local API: `POST /sign` over a Unix socket, in HTTP and JSON.
//!
//! The socket belongs to its owner alone, and every request still carries the token of
//! an agent: reaching the socket proves nothing.

use std::convert::Infallible;
use std::fs::Permissions;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use enclave_remote_signer_core::{AuditSink, DenyReason};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Bytes};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::json;
use tokio::net::{UnixListener, UnixSocket};
use tokio::task::JoinSet;

use super::service::{Outcome, Service};

const PATH: &str = "/sign";

/// Connections waiting to be accepted, as the operating system's own default.
const BACKLOG: u32 = 1024;

/// A method and a URL: far below this.
const MAX_BODY: usize = 16 * 1024;

/// The body of a request: the HTTP request the agent is about to make.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignBody {
    method: String,
    url: String,
}

/// Listens at `path`, on a socket only its owner can connect to.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) if !meta.file_type().is_socket() => {
            return Err(io::Error::other("not a socket: it is not replaced"));
        }
        Ok(_) if StdUnixStream::connect(path).is_ok() => {
            return Err(io::Error::other("another process listens there"));
        }
        // Left behind by a previous run: nobody listens on it any more.
        Ok(_) => std::fs::remove_file(path)?,
    }

    let socket = UnixSocket::new_stream()?;
    socket.bind(path)?;
    // Owner-only before anyone can connect: a socket accepts nothing until it listens.
    std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
    socket.listen(BACKLOG)
}

/// Answers on `listener` until it is dropped: the connections go with it, and with them
/// the last handles on the journal.
pub async fn serve<S: AuditSink + 'static>(
    listener: UnixListener,
    service: Arc<Service<S>>,
) -> Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let service = Arc::clone(&service);
                connections.spawn(async move {
                    let answer = service_fn(|request| {
                        let service = Arc::clone(&service);
                        async move { Ok::<_, Infallible>(answer(&service, request).await) }
                    });
                    let served = http1::Builder::new().serve_connection(TokioIo::new(stream), answer);
                    if let Err(e) = served.await {
                        tracing::debug!(error = %e, "connection closed on an error");
                    }
                });
            }
            // Finished connections are forgotten as they finish.
            Some(_) = connections.join_next() => {}
        }
    }
}

async fn answer<S, B>(service: &Service<S>, request: Request<B>) -> Response<Full<Bytes>>
where
    S: AuditSink,
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if request.method() != Method::POST || request.uri().path() != PATH {
        return error(StatusCode::NOT_FOUND, "not_found", None);
    }
    let token = bearer(&request).map(String::from);

    let body = match Limited::new(request.into_body(), MAX_BODY).collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => return invalid("the body cannot be read, or is too large"),
    };
    let body: SignBody = match serde_json::from_slice(&body) {
        Ok(body) => body,
        Err(e) => return invalid(&format!("the body is not a request to sign: {e}")),
    };

    match service.sign(token.as_deref(), &body.method, &body.url) {
        Outcome::Signed(signed) => respond(StatusCode::OK, &signed),
        Outcome::Refused(reason) => error(status_of(reason), reason.as_str(), None),
        Outcome::Invalid(why) => invalid(&why),
        Outcome::Failed => error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", None),
    }
}

/// The token of `Authorization: Bearer <token>`.
fn bearer<B>(request: &Request<B>) -> Option<&str> {
    let value = request.headers().get(AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ")
}

/// What HTTP calls each refusal, so that a client needs no table of its own.
fn status_of(reason: DenyReason) -> StatusCode {
    match reason {
        DenyReason::Unauthorized | DenyReason::Revoked => StatusCode::UNAUTHORIZED,
        DenyReason::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        DenyReason::DomainNotAllowed
        | DenyReason::MethodNotAllowed
        | DenyReason::KindNotAllowed => StatusCode::FORBIDDEN,
    }
}

fn invalid(detail: &str) -> Response<Full<Bytes>> {
    error(StatusCode::BAD_REQUEST, "invalid_request", Some(detail))
}

fn error(status: StatusCode, code: &str, detail: Option<&str>) -> Response<Full<Bytes>> {
    match detail {
        Some(detail) => respond(status, &json!({ "error": code, "detail": detail })),
        None => respond(status, &json!({ "error": code })),
    }
}

fn respond(status: StatusCode, body: &impl serde::Serialize) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(body).expect("a body of strings always serializes");
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    let json = http::HeaderValue::from_static("application/json");
    response.headers_mut().insert(CONTENT_TYPE, json);
    response
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::Value;

    use super::super::service::tests::{Recorder, TOKEN, service};
    use super::*;

    const ALLOWED: &str = r#"{ "method": "GET", "url": "https://example.com/a" }"#;

    fn request(
        method: Method,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> Request<Full<Bytes>> {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        request
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap()
    }

    /// The status and the JSON body of the answer to `request`.
    async fn ask(
        service: &Service<Recorder>,
        request: Request<Full<Bytes>>,
    ) -> (StatusCode, Value) {
        let response = answer(service, request).await;
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// The same, for a `POST /sign` of `body`.
    async fn sign(
        service: &Service<Recorder>,
        token: Option<&str>,
        body: &str,
    ) -> (StatusCode, Value) {
        ask(service, request(Method::POST, PATH, token, body)).await
    }

    #[tokio::test]
    async fn a_signed_request_comes_back_with_its_headers_and_its_url() {
        let (service, _) = service();
        let (status, body) = sign(&service, Some(TOKEN), ALLOWED).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["url"], "https://example.com/a");
        let fields: Vec<_> = body.as_object().unwrap().keys().collect();
        assert_eq!(
            fields,
            ["signature", "signature_agent", "signature_input", "url"]
        );
    }

    #[tokio::test]
    async fn each_refusal_has_its_status_and_its_reason() {
        let (service, journal) = service();
        let forbidden = r#"{ "method": "GET", "url": "https://other.example/a" }"#;

        for (token, body, status, reason) in [
            (None, ALLOWED, StatusCode::UNAUTHORIZED, "unauthorized"),
            (
                Some("guess"),
                ALLOWED,
                StatusCode::UNAUTHORIZED,
                "unauthorized",
            ),
            (
                Some(TOKEN),
                forbidden,
                StatusCode::FORBIDDEN,
                "domain_not_allowed",
            ),
        ] {
            let answer = sign(&service, token, body).await;
            assert_eq!(answer, (status, json!({ "error": reason })), "{token:?}");
        }
        assert_eq!(journal.lines().len(), 3);

        // The agent has a hundred requests, and one is spent.
        for _ in 0..99 {
            sign(&service, Some(TOKEN), ALLOWED).await;
        }
        let over = sign(&service, Some(TOKEN), ALLOWED).await;
        let rate_limited = json!({ "error": "rate_limited" });
        assert_eq!(over, (StatusCode::TOO_MANY_REQUESTS, rate_limited));
    }

    #[tokio::test]
    async fn what_is_not_a_request_to_sign_is_refused_without_a_decision() {
        let (service, journal) = service();
        let too_large = format!(
            r#"{{ "method": "GET", "url": "https://example.com/{}" }}"#,
            "a".repeat(MAX_BODY)
        );
        for body in [
            "",
            "not json",
            r#"{ "method": "GET" }"#,
            r#"{ "method": "GET", "url": "https://example.com/", "hash": "abc" }"#,
            r#"{ "method": "GET", "url": "http://example.com/" }"#,
            r#"{ "method": "GET /admin", "url": "https://example.com/" }"#,
            too_large.as_str(),
        ] {
            let (status, answer) = sign(&service, Some(TOKEN), body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(answer["error"], "invalid_request", "{body}");
            assert!(answer["detail"].is_string(), "{body}");
        }
        assert!(journal.lines().is_empty());
    }

    #[tokio::test]
    async fn only_post_sign_is_answered() {
        let (service, journal) = service();
        for (method, path) in [
            (Method::GET, PATH),
            (Method::POST, "/"),
            (Method::POST, "/sign/more"),
        ] {
            let asked = request(method, path, Some(TOKEN), ALLOWED);
            let (status, _) = ask(&service, asked).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
        assert!(journal.lines().is_empty());
    }

    fn socket_path(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wba-socket-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("sign.sock")
    }

    #[tokio::test]
    async fn the_socket_is_its_owners_alone() {
        let path = socket_path("mode");
        let _listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn a_socket_is_replaced_only_once_nobody_listens_on_it() {
        let path = socket_path("stale");
        let listener = bind(&path).unwrap();
        assert!(bind(&path).is_err());

        // What a vault that stopped leaves behind.
        drop(listener);
        assert!(path.exists());
        bind(&path).unwrap();
    }

    #[tokio::test]
    async fn a_file_that_is_not_a_socket_is_left_alone() {
        let path = socket_path("file");
        std::fs::write(&path, "precious").unwrap();
        assert!(bind(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "precious");
    }
}
