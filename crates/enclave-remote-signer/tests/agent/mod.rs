//! An agent of the Web Bot Auth profile, as the vault sees one: an HTTP request on the
//! local socket, with a token and the request it is about to make.

use std::path::Path;

use anyhow::{Context, Result};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::UnixStream;

/// Asks the vault at `socket` to sign `method` on `url`. Returns the status and the JSON
/// body of its answer: the three headers, or why it refused.
pub async fn ask(
    socket: &Path,
    token: Option<&str>,
    method: &str,
    url: &str,
) -> Result<(StatusCode, Value)> {
    let stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("no vault listens at {}", socket.display()))?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(connection);

    let mut request = Request::post("/sign").header("host", "vault");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let body = json!({ "method": method, "url": url }).to_string();
    let request = request.body(Full::new(Bytes::from(body)))?;

    let response = sender.send_request(request).await?;
    let status = response.status();
    let body = response.into_body().collect().await?.to_bytes();
    Ok((status, serde_json::from_slice(&body)?))
}
