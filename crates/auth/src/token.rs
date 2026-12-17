//! `/token`: authorization-code exchange and refresh-token rotation.

use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::authorize::{param, parse_params, same_resource, valid_pkce_string, Params};
use crate::claims::TokenClaims;
use crate::codes::CodeEntry;
use crate::seal::Purpose;
use crate::state::{GrantKind, RefreshState};
use crate::{random_id, Auth, VaultCredentials, ACCESS_TTL, PREVIOUS_REFRESH_WINDOW, REFRESH_TTL};

fn no_store(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn error(status: StatusCode, code: &str, description: &str) -> Response {
    no_store((status, Json(json!({ "error": code, "error_description": description }))).into_response())
}

fn invalid_grant(description: &str) -> Response {
    error(StatusCode::BAD_REQUEST, "invalid_grant", description)
}

pub(crate) async fn token(State(auth): State<Auth>, body: Bytes) -> Response {
    let Some(p) = parse_params(&body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request", "a parameter was given more than once");
    };
    // A public client may send the field empty; that counts as absent.
    if param(&p, "client_secret").is_some() {
        return error(StatusCode::UNAUTHORIZED, "invalid_client", "this server has only public clients");
    }
    match param(&p, "grant_type") {
        Some("authorization_code") => exchange_code(&auth, &p).await,
        Some("refresh_token") => refresh(&auth, &p).await,
        Some(_) => error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "unsupported grant_type"),
        None => error(StatusCode::BAD_REQUEST, "invalid_request", "grant_type is required"),
    }
}

fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    computed.as_bytes().ct_eq(challenge.as_bytes()).into()
}

async fn exchange_code(auth: &Auth, p: &Params) -> Response {
    let Some(code) = param(p, "code") else {
        return error(StatusCode::BAD_REQUEST, "invalid_request", "code is required");
    };
    let now = auth.now();
    // Held until the code is marked used, so one code yields one grant.
    let mut codes = auth.inner.codes.lock().await;
    let c = match codes.get(now, code) {
        None => return invalid_grant("invalid or expired authorization code"),
        Some(CodeEntry::Used { grant, .. }) => {
            // A second use also revokes what the first produced
            // (RFC 6749 §4.1.2).
            let grant = grant.clone();
            drop(codes);
            tracing::warn!("authorization code reused; revoking the grant it produced");
            auth.revoke_fail_closed(&grant).await;
            return invalid_grant("authorization code already used");
        }
        Some(CodeEntry::Pending(c)) => c,
    };
    if param(p, "client_id") != Some(c.client_id.as_str()) {
        return invalid_grant("client_id does not match the authorization code");
    }
    // OAuth 2.1 lets a PKCE client leave redirect_uri out here; when sent, it
    // must be the one the code was issued for.
    if param(p, "redirect_uri").is_some_and(|r| r != c.redirect_uri) {
        return invalid_grant("redirect_uri does not match the authorization code");
    }
    if let Some(r) = param(p, "resource") {
        if !same_resource(r, &c.resource) {
            return error(StatusCode::BAD_REQUEST, "invalid_target", "unknown resource");
        }
    }
    let Some(verifier) = param(p, "code_verifier").filter(|v| valid_pkce_string(v)) else {
        return invalid_grant("a valid code_verifier is required");
    };
    if !pkce_matches(verifier, &c.challenge) {
        return invalid_grant("code_verifier does not match");
    }
    let creds = c.creds.clone();
    let client_id = c.client_id.clone();
    let scope = c.scope.clone();

    let label = auth.find_client(&client_id).map(|cl| cl.name.clone()).unwrap_or_else(|| client_id.clone());
    let refresh_id = random_id();
    let grant = match auth
        .create_grant(
            GrantKind::Oauth,
            label,
            Some(RefreshState { current: refresh_id.clone(), issued: now, previous: None, replaced_at: None }),
        )
        .await
    {
        Ok(g) => g,
        Err(e) => {
            tracing::error!(error = %e, "could not save a new grant");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "could not save the grant");
        }
    };
    codes.consume(code, grant.clone());
    drop(codes);
    tracing::info!(grant_id = %grant, "exchanged an authorization code");
    token_pair(auth, &grant, &refresh_id, now, &creds, &client_id, scope.as_deref())
}

fn token_pair(
    auth: &Auth,
    grant: &str,
    refresh_id: &str,
    refresh_issued: u64,
    creds: &VaultCredentials,
    client_id: &str,
    scope: Option<&str>,
) -> Response {
    let now = auth.now();
    let access = auth.seal_token(
        Purpose::Access,
        &TokenClaims {
            jti: random_id(),
            gid: grant.into(),
            iat: now,
            exp: Some(now + ACCESS_TTL),
            creds: creds.clone(),
            client_id: Some(client_id.into()),
            scope: scope.map(Into::into),
        },
    );
    let refresh = auth.seal_token(
        Purpose::Refresh,
        &TokenClaims {
            jti: refresh_id.into(),
            gid: grant.into(),
            iat: refresh_issued,
            exp: Some(refresh_issued + REFRESH_TTL),
            creds: creds.clone(),
            client_id: Some(client_id.into()),
            scope: scope.map(Into::into),
        },
    );
    // Consent and the static-token form check the size up front; this is
    // the backstop.
    let (Ok(access), Ok(refresh)) = (access, refresh) else {
        tracing::error!(grant_id = %grant, "tokens for this grant exceed the sealed-size limit");
        return error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "token too large");
    };
    let mut body = json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL,
        "refresh_token": refresh,
    });
    if let Some(s) = scope {
        body["scope"] = json!(s);
    }
    no_store(Json(body).into_response())
}

async fn refresh(auth: &Auth, p: &Params) -> Response {
    let Some(token) = param(p, "refresh_token") else {
        return error(StatusCode::BAD_REQUEST, "invalid_request", "refresh_token is required");
    };
    let Some(t) = auth.inner.sealer.open::<TokenClaims>(Purpose::Refresh, token) else {
        return invalid_grant("invalid refresh token");
    };
    let now = auth.now();
    if t.exp.is_none_or(|exp| now >= exp) {
        return invalid_grant("refresh token expired");
    }
    let client_id = t.client_id.clone().unwrap_or_default();
    if let Some(given) = param(p, "client_id") {
        if given != client_id {
            return invalid_grant("client_id does not match the refresh token");
        }
    }
    if let Some(r) = param(p, "resource") {
        if !same_resource(r, &auth.inner.resource) {
            return error(StatusCode::BAD_REQUEST, "invalid_target", "unknown resource");
        }
    }

    let _refresh = auth.inner.refresh_lock.lock().await;
    let mut store = auth.inner.store.lock().await;
    let Some(grant) = store.get_mut(&t.gid) else {
        return invalid_grant("grant revoked");
    };
    if grant.kind != GrantKind::Oauth {
        return invalid_grant("invalid refresh token");
    }
    let before = (grant.refresh.clone(), grant.last_used);
    let Some(rs) = grant.refresh.as_mut() else {
        return invalid_grant("invalid refresh token");
    };
    let (refresh_id, issued) = if rs.current == t.jti {
        let new_id = random_id();
        rs.previous = Some(std::mem::replace(&mut rs.current, new_id.clone()));
        rs.replaced_at = Some(now);
        rs.issued = now;
        (new_id, now)
    } else if rs.previous.as_deref() == Some(t.jti.as_str()) && rs.replaced_at.is_some_and(|at| now < at + PREVIOUS_REFRESH_WINDOW) {
        // A racing refresher with the token just replaced gets the current
        // refresh token again (same id, so either copy keeps working).
        (rs.current.clone(), rs.issued)
    } else {
        let gid = t.gid.clone();
        drop(store);
        auth.revoke_fail_closed(&gid).await;
        tracing::warn!(grant_id = %gid, "old refresh token reused; grant revoked");
        return invalid_grant("refresh token already used");
    };
    grant.last_used = now;
    let snap = store.snapshot();
    drop(store);
    if let Err(e) = auth.persist(snap).await {
        tracing::error!(error = %e, "could not save a refresh-token rotation; rolling it back");
        // Undo the rotation unless something else changed the grant since,
        // so the presented token stays the current one.
        let mut store = auth.inner.store.lock().await;
        if let Some(g) = store.get_mut(&t.gid) {
            if g.refresh.as_ref().is_some_and(|r| r.current == refresh_id && r.issued == issued) {
                (g.refresh, g.last_used) = before;
            }
        }
        drop(store);
        auth.persist_current().await;
        return error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "could not save the grant");
    }
    token_pair(auth, &t.gid, &refresh_id, issued, &t.creds, &client_id, t.scope.as_deref())
}
