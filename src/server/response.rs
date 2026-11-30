use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::json;

use crate::error::Result as StoreResult;

/// Standard API response wrapper
#[derive(Debug, Serialize)]
pub struct ApiResponse<T: Serialize> {
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T: Serialize> ApiResponse<T> {
    #[must_use]
    pub fn success(data: T) -> Self {
        Self {
            data: Some(data),
            error: None,
        }
    }

    #[must_use]
    pub fn error(message: impl Into<String>) -> ApiResponse<()> {
        ApiResponse {
            data: None,
            error: Some(message.into()),
        }
    }
}

/// Paginated response for list endpoints
#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T: Serialize> {
    pub data: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

impl<T: Serialize> PaginatedResponse<T> {
    #[must_use]
    pub fn new(data: Vec<T>, next_cursor: Option<String>, has_more: bool) -> Self {
        Self {
            data,
            next_cursor,
            has_more,
        }
    }
}

/// API error that converts to a proper HTTP response
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    /// Sent as the `Retry-After` header (seconds) when set.
    pub retry_after: Option<u64>,
    /// A stable machine-readable reason, sent as `code` next to the message, for the few errors
    /// a client has to act on differently (for example `two_factor_required`).
    pub code: Option<&'static str>,
}

impl ApiError {
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }

    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }

    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }

    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }

    #[must_use]
    pub fn with_code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }

    /// 501: this server is not set up to do that (a feature that needs configuration).
    #[must_use]
    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_IMPLEMENTED,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }

    /// 502: something this request depends on (the mail system) failed.
    #[must_use]
    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }

    /// 503 with a short `Retry-After`: the service is temporarily unable to take the request.
    #[must_use]
    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: message.into(),
            retry_after: Some(1),
            code: None,
        }
    }

    /// Maps a store error to the right HTTP error. Known kinds get their own status; anything
    /// unexpected is logged here (the client only sees the generic `what`).
    #[must_use]
    pub fn from_store(e: crate::error::Error, what: &str) -> Self {
        use crate::error::Error;
        match e {
            Error::AlreadyExists => Self::conflict("Already exists"),
            Error::ForeignKey => Self::conflict("A referenced resource does not exist"),
            Error::NotFound => Self::not_found("Not found"),
            Error::LimitExceeded(msg) => Self::forbidden(format!("Limit reached: {msg}")),
            Error::Busy => Self::service_unavailable("The database is busy, try again shortly"),
            other => {
                tracing::error!("{what}: {other}");
                Self::internal(what)
            }
        }
    }

    /// 429 with a `Retry-After` header; the wait is rounded up to whole seconds (at least 1).
    #[must_use]
    pub fn too_many_requests(message: impl Into<String>, retry_after: std::time::Duration) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: message.into(),
            retry_after: Some(retry_after.as_secs_f64().ceil().max(1.0) as u64),
            code: None,
        }
    }

    #[must_use]
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            message: message.into(),
            retry_after: None,
            code: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "data": null, "error": self.message });
        if let Some(code) = self.code {
            body["code"] = json!(code);
        }
        let mut response = (self.status, Json(body)).into_response();
        if let Some(secs) = self.retry_after {
            if let Ok(value) = secs.to_string().parse() {
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, value);
            }
        }
        response
    }
}

/// Helper to paginate a slice and determine if there are more results
pub fn paginate<T, F>(items: Vec<T>, limit: usize, get_cursor: F) -> (Vec<T>, Option<String>, bool)
where
    F: Fn(&T) -> String,
{
    let has_more = items.len() > limit;
    let items: Vec<T> = items.into_iter().take(limit).collect();
    let next_cursor = if has_more {
        items.last().map(&get_cursor)
    } else {
        None
    };
    (items, next_cursor, has_more)
}

pub const DEFAULT_PAGE_SIZE: i32 = 50;

/// Extension trait for converting store results to API errors with a custom message.
pub trait StoreResultExt<T> {
    fn api_err(self, message: &'static str) -> Result<T, ApiError>;
}

impl<T> StoreResultExt<T> for StoreResult<T> {
    fn api_err(self, message: &'static str) -> Result<T, ApiError> {
        self.map_err(|e| ApiError::from_store(e, message))
    }
}

/// Extension for Option types from store operations.
pub trait StoreOptionExt<T> {
    fn or_not_found(self, message: &'static str) -> Result<T, ApiError>;
}

impl<T> StoreOptionExt<T> for Option<T> {
    fn or_not_found(self, message: &'static str) -> Result<T, ApiError> {
        self.ok_or_else(|| ApiError::not_found(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;

    #[test]
    fn store_errors_map_to_the_right_http_status() {
        let status = |e| ApiError::from_store(e, "ctx").status;
        assert_eq!(status(Error::AlreadyExists), StatusCode::CONFLICT);
        assert_eq!(status(Error::ForeignKey), StatusCode::CONFLICT);
        assert_eq!(status(Error::NotFound), StatusCode::NOT_FOUND);
        assert_eq!(
            status(Error::LimitExceeded("x".into())),
            StatusCode::FORBIDDEN
        );
        assert_eq!(status(Error::Busy), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            status(Error::database(std::io::Error::other("disk on fire"))),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn internal_failures_do_not_leak_details_to_the_client() {
        let e = ApiError::from_store(
            Error::database(std::io::Error::other("secret path /var/db")),
            "Failed to do the thing",
        );
        assert_eq!(e.message, "Failed to do the thing");
        assert!(!e.message.contains("secret"));
    }

    #[test]
    fn busy_and_rate_limit_responses_carry_retry_after() {
        assert_eq!(ApiError::from_store(Error::Busy, "x").retry_after, Some(1));
        let e = ApiError::too_many_requests("slow down", std::time::Duration::from_millis(1200));
        assert_eq!(e.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(e.retry_after, Some(2), "rounded up to whole seconds");
        let e = ApiError::too_many_requests("slow down", std::time::Duration::ZERO);
        assert_eq!(e.retry_after, Some(1), "never zero");
    }
}
