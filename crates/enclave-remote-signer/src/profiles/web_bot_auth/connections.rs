//! HTTP over whatever the connections arrive on: the accept loop and the answer the
//! profile's servers share.

use std::convert::Infallible;

use anyhow::Result;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::task::JoinSet;
use tokio_util::net::Listener;

/// Answers every connection to `listener` with `answer`, until it is dropped: the
/// connections go with it, and with them whatever `answer` holds.
pub async fn serve<L, F, Fut>(mut listener: L, answer: F) -> Result<()>
where
    L: Listener,
    L::Io: Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let answer = answer.clone();
                connections.spawn(async move {
                    let answer = service_fn(move |request| {
                        let answer = answer(request);
                        async move { Ok::<_, Infallible>(answer.await) }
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

/// An answer that is all there at once: its status, its media type and its body.
pub fn response(
    status: StatusCode,
    media_type: &'static str,
    body: Vec<u8>,
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    let media_type = HeaderValue::from_static(media_type);
    response.headers_mut().insert(CONTENT_TYPE, media_type);
    response
}
