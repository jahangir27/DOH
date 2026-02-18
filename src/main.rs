use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use reqwest::Client;
use std::{collections::HashMap, net::SocketAddr, sync::Arc};
use tracing::{info, warn};

#[derive(Clone)]
struct AppState {
    http: Client,
    upstream: String, // e.g. "https://cloudflare-dns.com/dns-query"
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    // Pick an upstream DoH endpoint:
    // Cloudflare: https://cloudflare-dns.com/dns-query
    // Google:     https://dns.google/dns-query
    let state = AppState {
        http: Client::new(),
        upstream: "https://cloudflare-dns.com/dns-query".to_string(),
    };

    let app = Router::new()
        .route("/dns-query", get(doh_get).post(doh_post))
        .with_state(Arc::new(state));

    let addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();
    info!("Personal DoH proxy listening on http://{}/dns-query", addr);

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

// RFC 8484 GET: /dns-query?dns=<base64url-no-pad of DNS message>
async fn doh_get(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let Some(dns_b64) = params.get("dns") else {
        return (StatusCode::BAD_REQUEST, "missing ?dns=").into_response();
    };

    let dns_msg = match URL_SAFE_NO_PAD.decode(dns_b64.as_bytes()) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid base64url in ?dns=").into_response(),
    };

    forward_dns_message(state, dns_msg).await.into_response()
}

// RFC 8484 POST: Content-Type: application/dns-message, body is raw DNS message
async fn doh_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // Optional sanity check:
    if let Some(ct) = headers.get(axum::http::header::CONTENT_TYPE) {
        if ct != "application/dns-message" {
            warn!("unexpected content-type: {:?}", ct);
        }
    }

    forward_dns_message(state, body.to_vec()).await.into_response()
}

async fn forward_dns_message(state: Arc<AppState>, dns_msg: Vec<u8>) -> impl IntoResponse {
    let resp = state
        .http
        .post(&state.upstream)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(dns_msg)
        .send()
        .await;

    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            warn!("upstream request failed: {e}");
            return (StatusCode::BAD_GATEWAY, "upstream request failed").into_response();
        }
    };

    let status = resp.status();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_GATEWAY, "bad upstream response").into_response(),
    };

    if !status.is_success() {
        warn!("upstream returned status {}", status);
        return (StatusCode::BAD_GATEWAY, "upstream error").into_response();
    }

    // Return the DNS message bytes with the proper content-type
    let mut out_headers = HeaderMap::new();
    out_headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/dns-message"),
    );

    (StatusCode::OK, out_headers, bytes).into_response()
}
