//! The bearer-token check in front of the MCP endpoint.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{FromFnLayer, Next},
    response::{IntoResponse, Response},
};

use crate::claims::TokenClaims;
use crate::seal::Purpose;
use crate::state::GrantKind;
use crate::{Auth, Authed, LAST_USED_GRANULARITY};

type BearerFuture = Pin<Box<dyn Future<Output = Response> + Send>>;
type BearerFn = fn(State<Auth>, Request, Next) -> BearerFuture;

/// The layer [`Auth::require_bearer`] returns.
pub type RequireBearerLayer = FromFnLayer<BearerFn, Auth, (State<Auth>, Request)>;

pub(crate) fn layer(auth: Auth) -> RequireBearerLayer {
    fn boxed(state: State<Auth>, req: Request, next: Next) -> BearerFuture {
        Box::pin(require_bearer(state, req, next))
    }
    axum::middleware::from_fn_with_state(auth, boxed as BearerFn)
}

fn unauthorized(auth: &Auth, token_sent: bool) -> Response {
    let mut value = String::from("Bearer ");
    if token_sent {
        value.push_str("error=\"invalid_token\", ");
    }
    value.push_str(&format!("resource_metadata=\"{}\"", auth.resource_metadata_url()));
    let mut resp = StatusCode::UNAUTHORIZED.into_response();
    if let Ok(v) = HeaderValue::from_str(&value) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Axum middleware; use it through [`Auth::require_bearer`] or
/// `axum::middleware::from_fn_with_state(auth, require_bearer)`.
pub async fn require_bearer(State(auth): State<Auth>, mut req: Request, next: Next) -> Response {
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let ok = origin.to_str().is_ok_and(|o| auth.inner.bearer_origins.iter().any(|a| a == o));
        if !ok {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        let sent = req.headers().contains_key(header::AUTHORIZATION);
        return unauthorized(&auth, sent);
    };
    let token = value.to_str().ok().and_then(|v| {
        let (scheme, rest) = v.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
    });
    let Some(token) = token else {
        return unauthorized(&auth, true);
    };
    match authenticate(&auth, token).await {
        Some(authed) => {
            req.extensions_mut().insert(authed);
            next.run(req).await
        }
        None => unauthorized(&auth, true),
    }
}

async fn authenticate(auth: &Auth, token: &str) -> Option<Authed> {
    let now = auth.now();
    let (claims, kind) = if let Some(c) = auth.inner.sealer.open::<TokenClaims>(Purpose::Access, token) {
        if c.exp.is_none_or(|exp| now >= exp) {
            return None;
        }
        (c, GrantKind::Oauth)
    } else {
        (auth.inner.sealer.open::<TokenClaims>(Purpose::Static, token)?, GrantKind::Static)
    };
    if auth.revoked_unsaved(&claims.gid) {
        return None;
    }
    let mut store = auth.inner.store.lock().await;
    let grant = store.get_mut(&claims.gid).filter(|g| g.kind == kind)?;
    let save = now >= grant.last_used + LAST_USED_GRANULARITY;
    if save {
        grant.last_used = now;
    }
    drop(store);
    // Last-use times are informational; the request doesn't wait for the disk.
    if save {
        let auth = auth.clone();
        tokio::spawn(async move {
            if let (_, Err(e)) = auth.commit(|_| ()).await {
                tracing::warn!(error = %e, "could not record a grant's last use");
            }
        });
    }
    Some(Authed { grant_id: claims.gid.clone(), credentials: Arc::new(claims.creds.clone()) })
}
