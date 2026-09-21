//! The Authorization header carries the tenant API key, resolved via
//! `storage::authenticate_api_key`. An axum extractor so every handler
//! that needs a tenant just takes `AuthedTenant` as a parameter and gets
//! a 401 for free otherwise.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::api::AppState;
use coderunner_core::TenantId;

pub struct AuthedTenant(pub TenantId);

fn auth_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

impl FromRequestParts<AppState> for AuthedTenant {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| auth_error(StatusCode::UNAUTHORIZED, "missing Authorization header"))?;
        let key = header.strip_prefix("Bearer ").ok_or_else(|| {
            auth_error(
                StatusCode::UNAUTHORIZED,
                "Authorization header must include the API key scheme prefix",
            )
        })?;

        match state.store.authenticate_api_key(key).await {
            Ok(Some(tenant_id)) => {
                if !state.api_rate_limiter.check(tenant_id) {
                    return Err(auth_error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "API rate limit exceeded for this tenant; try again later",
                    ));
                }
                Ok(AuthedTenant(tenant_id))
            }
            Ok(None) => Err(auth_error(
                StatusCode::UNAUTHORIZED,
                "invalid or revoked API key",
            )),
            Err(_) => Err(auth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to check API key",
            )),
        }
    }
}
