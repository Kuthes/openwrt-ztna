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
