//! The HTTP server for `/metrics`.

use std::{
    convert::Infallible,
    io::Write as _,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use http_body_util::Full;
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{ACCEPT_ENCODING, ALLOW, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue, VARY},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{net::TcpListener, time};

use crate::exporter::Exporter;

/// Longest life of a connection, so stuck clients cannot pile up.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(35);

/// Serves forever.
pub async fn serve(listener: TcpListener, exporter: Exporter) -> Infallible {
    let exporter = Arc::new(Mutex::new(exporter));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(err) => {
                // For example, out of file descriptors: wait for some to close.
                eprintln!("Error accepting a connection: {err}");
                time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };

        let exporter = Arc::clone(&exporter);
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let response = respond(&request, || {
                    exporter
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .scrape()
                });
                async move { Ok::<_, Infallible>(response) }
            });
            // One request per connection: a kept-alive connection could be
            // closed just as the next scrape is sent, and that data is lost.
            let connection = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service);
            // Errors here are clients that went away.
            let _ = time::timeout(CONNECTION_TIMEOUT, connection).await;
        });
    }
}

/// `scrape` consumes the data, so it is called only for `GET /metrics`.
fn respond<B>(request: &Request<B>, scrape: impl FnOnce() -> String) -> Response<Full<Bytes>> {
    if request.uri().path() != "/metrics" {
        return status(StatusCode::NOT_FOUND, "Not found\n");
    }
    if request.method() != Method::GET {
        let mut response = status(StatusCode::METHOD_NOT_ALLOWED, "Use GET\n");
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET"));
        return response;
    }

    let text = scrape();
    let gzip = accepts_gzip(request.headers());
    let body = if gzip { compress(&text) } else { text.into() };

    let mut response = Response::new(Full::new(body));
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    if gzip {
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    response
}

fn status(code: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(text.as_bytes())));
    *response.status_mut() = code;
    response
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| {
            let (coding, params) = item.split_once(';').unwrap_or((item, ""));
            let quality = params
                .trim()
                .strip_prefix("q=")
                .map_or(Ok(1.0), str::parse::<f32>);
            coding.trim().eq_ignore_ascii_case("gzip") && quality.is_ok_and(|q| q > 0.0)
        })
}

fn compress(text: &str) -> Bytes {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(text.as_bytes())
        .and_then(|()| encoder.finish())
        .expect("writing to a Vec cannot fail")
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, path: &str, encoding: Option<&str>) -> (StatusCode, HeaderMap, bool) {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(encoding) = encoding {
            request = request.header(ACCEPT_ENCODING, encoding);
        }
        let mut scraped = false;
        let response = respond(&request.body(()).unwrap(), || {
            scraped = true;
            "x 1\n".into()
        });
        (response.status(), response.headers().clone(), scraped)
    }

    #[test]
    fn only_get_metrics_consumes_the_data() {
        assert!(matches!(
            request("GET", "/metrics", None),
            (StatusCode::OK, _, true)
        ));
        assert!(matches!(
            request("GET", "/metrics?x=1", None),
            (StatusCode::OK, _, true)
        ));
        assert!(matches!(
            request("GET", "/", None),
            (StatusCode::NOT_FOUND, _, false)
        ));
        for method in ["HEAD", "POST"] {
            let (status, headers, scraped) = request(method, "/metrics", None);
            assert_eq!((status, scraped), (StatusCode::METHOD_NOT_ALLOWED, false));
            assert_eq!(headers[ALLOW], "GET");
        }
    }

    #[test]
    fn compresses_only_when_asked() {
        for (encoding, expected) in [
            (None, false),
            (Some("gzip"), true),
            (Some("deflate, GZIP;q=0.5"), true),
            (Some("gzip;q=0"), false),
            (Some("br"), false),
        ] {
            let (_, headers, _) = request("GET", "/metrics", encoding);
            assert_eq!(
                headers.contains_key(CONTENT_ENCODING),
                expected,
                "{encoding:?}"
            );
        }
    }
}
