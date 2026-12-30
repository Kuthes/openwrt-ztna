use axum::http::header;
use axum::response::{Html, IntoResponse, Response};

pub async fn index_html() -> Response {
    Html(include_str!("../ui/index.html")).into_response()
}

pub async fn style_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../ui/style.css"),
    )
        .into_response()
}

pub async fn app_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        include_str!("../ui/app.js"),
    )
        .into_response()
}

pub async fn echarts_js() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_str!("../ui/vendor/echarts.min.js"),
    )
        .into_response()
}

pub async fn cytoscape_js() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_str!("../ui/vendor/cytoscape.min.js"),
    )
        .into_response()
}

fn woff2_resp(bytes: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=604800"),
        ],
        bytes,
    )
        .into_response()
}

pub async fn font_sans_400() -> Response {
    woff2_resp(include_bytes!("../ui/vendor/fonts/ibm-plex-sans-400.woff2"))
}

pub async fn font_sans_600() -> Response {
    woff2_resp(include_bytes!("../ui/vendor/fonts/ibm-plex-sans-600.woff2"))
}

pub async fn font_mono_400() -> Response {
    woff2_resp(include_bytes!("../ui/vendor/fonts/ibm-plex-mono-400.woff2"))
}

pub async fn font_mono_600() -> Response {
    woff2_resp(include_bytes!("../ui/vendor/fonts/ibm-plex-mono-600.woff2"))
}
