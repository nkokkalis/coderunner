//! `Authorization: Bearer <key>` -> tenant, via `storage::authenticate_api_key`.
//! An axum extractor so every handler that needs a tenant just takes
//! `AuthedTenant` as a parameter and gets a 401 for free otherwise.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;

use crate::api::AppState;
use coderunner_core::TenantId;

pub struct AuthedTenant(pub TenantId);

impl FromRequestParts<AppState> for AuthedTenant {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or((StatusCode::UNAUTHORIZED, "missing Authorization header"))?;
        let key = header.strip_prefix("Bearer ").ok_or((
            StatusCode::UNAUTHORIZED,
            "Authorization header must be \"Bearer <key>\"",
        ))?;

        match state.store.authenticate_api_key(key).await {
            Ok(Some(tenant_id)) => Ok(AuthedTenant(tenant_id)),
            Ok(None) => Err((StatusCode::UNAUTHORIZED, "invalid or revoked API key")),
            Err(_) => Err((StatusCode::INTERNAL_SERVER_ERROR, "failed to check API key")),
        }
    }
}
