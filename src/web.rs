use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

/// 前端静态资源（编译时嵌入二进制）
#[derive(RustEmbed)]
#[folder = "web/"]
struct Assets;

fn mime_for(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json; charset=utf-8",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn serve_asset(path: &str) -> Option<Response> {
    let content = Assets::get(path)?;
    let mut res = Response::new(Body::from(content.data.into_owned()));
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(mime_for(path)));
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Some(res)
}

/// 静态资源处理器：/ → index.html；未匹配的路径若不含扩展名则回退到 index.html
pub async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    // 未匹配的 /api 路径返回 JSON 404，避免被 SPA 回退成 index.html
    if path == "api" || path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({
                "success": false,
                "data": null,
                "error": "接口不存在"
            })),
        )
            .into_response();
    }
    let path = if path.is_empty() { "index.html" } else { path };
    if let Some(res) = serve_asset(path) {
        return res;
    }
    if !path.contains('.') {
        if let Some(res) = serve_asset("index.html") {
            return res;
        }
    }
    (StatusCode::NOT_FOUND, "404 Not Found").into_response()
}
