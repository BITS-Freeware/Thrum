//! HTTP error responses.

use axum::Json;
use axum::extract::rejection::BytesRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// An error that maps directly to an HTTP response with a JSON body of the
/// form `{"error": "<code>"}`. Error codes are stable strings clients can
/// switch on; they never include secrets or user input.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str) -> Self {
        Self { status, code }
    }

    pub fn bad_request(code: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code)
    }

    pub fn unauthorized(code: &'static str) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code)
    }

    pub fn conflict(code: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, code)
    }

    /// The answer to a session token no live device holds. A request whose
    /// account is deleted while it runs gets it too.
    pub fn signed_out() -> Self {
        Self::unauthorized("invalid_token")
    }

    /// `gone` when `error` says that a row the write refers to does not
    /// exist (any more), and a server error otherwise.
    pub fn if_gone(error: sqlx::Error, gone: Self) -> Self {
        match error.as_database_error() {
            Some(error) if error.is_foreign_key_violation() => gone,
            _ => error.into(),
        }
    }

    pub fn forbidden(code: &'static str) -> Self {
        Self::new(StatusCode::FORBIDDEN, code)
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found")
    }

    pub fn payload_too_large(code: &'static str) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, code)
    }

    /// For a body that could not be read: `code` when it is over the
    /// route's limit, as when the handler finds it too large itself.
    pub fn unread_body(error: BytesRejection, code: &'static str) -> Self {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            Self::payload_too_large(code)
        } else {
            Self::bad_request("bad_body")
        }
    }

    pub fn too_many_requests() -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    }

    pub fn service_unavailable(code: &'static str) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code)
    }

    pub fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.code }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(_: sqlx::Error) -> Self {
        Self::internal()
    }
}

impl From<argon2::password_hash::Error> for ApiError {
    fn from(_: argon2::password_hash::Error) -> Self {
        Self::internal()
    }
}

impl From<crate::blobs::BlobError> for ApiError {
    fn from(error: crate::blobs::BlobError) -> Self {
        match error {
            crate::blobs::BlobError::NotFound => Self::not_found(),
            crate::blobs::BlobError::Io(_)
            | crate::blobs::BlobError::Db(_)
            | crate::blobs::BlobError::S3(_) => Self::internal(),
        }
    }
}
