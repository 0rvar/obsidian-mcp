//! `/tokens`: the grant list, revocation and static tokens for headless
//! clients. Also the LAN guard for every LAN-only route.

use std::net::SocketAddr;

use axum::{
    body::Bytes,
    extract::{ConnectInfo, Extension, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::authorize::{credentials_fit, param, parse_params, same_origin_post};
use crate::claims::TokenClaims;
use crate::lan::ClientIp;
use crate::html::{self, escape, format_time};
use crate::seal::Purpose;
use crate::state::GrantKind;
use crate::{random_id, Auth, LoginError, VaultCredentials, MAX_CREDENTIAL_LEN};

pub(crate) async fn lan_guard(State(auth): State<Auth>, mut req: Request, next: Next) -> Response {
    let client = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .and_then(|ConnectInfo(peer)| auth.inner.lan.allowed_client(*peer, req.headers()));
    let Some(client) = client else {
        let mut resp = (StatusCode::FORBIDDEN, "Forbidden\n").into_response();
        html::set_page_headers(resp.headers_mut());
        return resp;
    };
    req.extensions_mut().insert(ClientIp(client));
    next.run(req).await
}

pub(crate) async fn get(State(auth): State<Auth>) -> Response {
    list_page(&auth, None, StatusCode::OK).await
}

/// `notice` is trusted HTML placed above the list.
async fn list_page(auth: &Auth, notice: Option<String>, status: StatusCode) -> Response {
    let grants = auth.inner.store.lock().await.grants().to_vec();
    let mut rows = String::new();
    let revoke_csrf = escape(&auth.csrf("revoke"));
    for g in &grants {
        let kind = match g.kind {
            GrantKind::Oauth => "OAuth",
            GrantKind::Static => "Static",
        };
        rows.push_str(&format!(
            "<tr><td>{label}</td><td>{kind}</td><td>{created}</td><td>{used}</td><td>\
<form method=\"post\" action=\"/tokens/revoke\"><input type=\"hidden\" name=\"csrf\" value=\"{revoke_csrf}\">\
<input type=\"hidden\" name=\"id\" value=\"{id}\"><button type=\"submit\">Revoke</button></form></td></tr>",
            label = if auth.revoked_unsaved(&g.id) {
                format!("{} (revoked; removal not saved yet)", escape(&g.label))
            } else {
                escape(&g.label)
            },
            created = format_time(g.created),
            used = format_time(g.last_used),
            id = escape(&g.id),
        ));
    }
    let list = if grants.is_empty() {
        "<p>No active tokens.</p>".to_string()
    } else {
        format!(
            "<table><tr><th>Label</th><th>Kind</th><th>Created</th><th>Last used</th><th></th></tr>{rows}</table>\
<form method=\"post\" action=\"/tokens/revoke-all\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<button type=\"submit\">Revoke all</button></form>",
            csrf = escape(&auth.csrf("revoke-all")),
        )
    };
    let body = format!(
        "<h1>Vault access</h1>{notice}<h2>Active tokens</h2>{list}\
<h2>New static token</h2>\
<p class=\"note\">For clients that can't sign in through the browser. The token never expires; revoke it here.</p>\
<form method=\"post\" action=\"/tokens/static\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<label for=\"label\">Label</label><input type=\"text\" id=\"label\" name=\"label\" maxlength=\"100\" required>\
<label for=\"username\">CouchDB username</label>\
<input type=\"text\" id=\"username\" name=\"username\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required>\
<label for=\"password\">CouchDB password</label>\
<input type=\"password\" id=\"password\" name=\"password\" autocomplete=\"current-password\" required>\
<label for=\"passphrase\">LiveSync passphrase</label>\
<input type=\"password\" id=\"passphrase\" name=\"passphrase\" autocomplete=\"off\">\
<button class=\"primary\" type=\"submit\">Create token</button></form>",
        notice = notice.unwrap_or_default(),
        csrf = escape(&auth.csrf("mint")),
    );
    html::page(status, "Vault access", &body, &[])
}

fn see_tokens() -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut().insert(header::LOCATION, HeaderValue::from_static("/tokens"));
    html::set_page_headers(resp.headers_mut());
    resp
}

/// The list page with a notice that nothing was revoked, which is true: a
/// revocation that can't be saved is undone in memory too.
async fn save_failed(auth: &Auth) -> Response {
    let notice = "<p class=\"error\">The grant list could not be saved, so nothing was revoked. \
The tokens below still work. Check the server's disk and logs, then try again.</p>"
        .to_string();
    list_page(auth, Some(notice), StatusCode::INTERNAL_SERVER_ERROR).await
}

fn forbidden_form() -> Response {
    html::message(StatusCode::FORBIDDEN, "Forbidden", "This form was sent from another site or has expired.")
}

/// Revoking needs only LAN access and the form, not the vault credentials.
/// That is a decision, not an oversight: revoking is the safe direction, and
/// it has to work when the owner has lost a credential or suspects a token
/// was stolen. Any LAN client can therefore sign Claude out; it can never
/// sign anything in.
pub(crate) async fn revoke(State(auth): State<Auth>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(p) = parse_params(&body) else {
        return html::message(StatusCode::BAD_REQUEST, "Invalid request", "A field was given more than once.");
    };
    if !same_origin_post(&auth, &headers) || !auth.check_csrf("revoke", param(&p, "csrf")) {
        return forbidden_form();
    }
    if let Some(id) = param(&p, "id") {
        if auth.delete_grants(Some(id)).await.is_err() {
            return save_failed(&auth).await;
        }
        tracing::info!(grant_id = %id, "grant revoked");
    }
    see_tokens()
}

/// Same access rule as [`revoke`].
pub(crate) async fn revoke_all(State(auth): State<Auth>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(p) = parse_params(&body) else {
        return html::message(StatusCode::BAD_REQUEST, "Invalid request", "A field was given more than once.");
    };
    if !same_origin_post(&auth, &headers) || !auth.check_csrf("revoke-all", param(&p, "csrf")) {
        return forbidden_form();
    }
    if auth.delete_grants(None).await.is_err() {
        return save_failed(&auth).await;
    }
    tracing::info!("all grants revoked");
    see_tokens()
}

pub(crate) async fn mint(
    State(auth): State<Auth>,
    Extension(ClientIp(client)): Extension<ClientIp>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(p) = parse_params(&body) else {
        return html::message(StatusCode::BAD_REQUEST, "Invalid request", "A field was given more than once.");
    };
    if !same_origin_post(&auth, &headers) || !auth.check_csrf("mint", param(&p, "csrf")) {
        return forbidden_form();
    }
    let error = |msg: &str, status| {
        let notice = format!("<p class=\"error\">{}</p>", escape(msg));
        let auth = auth.clone();
        async move { list_page(&auth, Some(notice), status).await }
    };
    let label: String = param(&p, "label").unwrap_or("").trim().chars().take(100).collect();
    let creds = VaultCredentials {
        username: param(&p, "username").unwrap_or("").to_string(),
        password: param(&p, "password").unwrap_or("").to_string(),
        passphrase: param(&p, "passphrase").map(str::to_string),
    };
    if label.is_empty() || creds.username.is_empty() || creds.password.is_empty() {
        return error("Enter a label, username and password.", StatusCode::BAD_REQUEST).await;
    }
    if !credentials_fit(&auth, &creds, None, None) {
        let msg = format!("The username, password and passphrase must each be at most {MAX_CREDENTIAL_LEN} bytes.");
        return error(&msg, StatusCode::BAD_REQUEST).await;
    }
    match auth.verify_limited(&creds, client).await {
        Ok(()) => {}
        Err(LoginError::Rejected) => {
            tracing::info!("tokens page: vault refused the credentials");
            return error("The vault did not accept these credentials.", StatusCode::UNAUTHORIZED).await;
        }
        Err(LoginError::Busy) => {
            return error("Another sign-in is being checked. Try again in a moment.", StatusCode::SERVICE_UNAVAILABLE).await;
        }
        Err(LoginError::Locked) => {
            return error("Too many failed attempts. Try again in a few minutes.", StatusCode::TOO_MANY_REQUESTS).await;
        }
        Err(LoginError::Unavailable) => {
            return error("The vault could not be reached. Try again shortly.", StatusCode::SERVICE_UNAVAILABLE).await;
        }
    }
    let grant = match auth.create_grant(GrantKind::Static, label.clone(), None).await {
        Ok(g) => g,
        Err(e) => {
            tracing::error!(error = %e, "could not save a static grant");
            return error("The grant list could not be saved, so no token was created.", StatusCode::INTERNAL_SERVER_ERROR).await;
        }
    };
    let token = auth.seal_token(
        Purpose::Static,
        &TokenClaims {
            jti: random_id(),
            gid: grant.clone(),
            iat: auth.now(),
            exp: None,
            creds,
            client_id: None,
            scope: None,
        },
    );
    // credentials_fit checked the size before the grant was created.
    let Ok(token) = token else {
        let _ = auth.delete_grants(Some(&grant)).await;
        return error("The token would be too large; no token was created.", StatusCode::BAD_REQUEST).await;
    };
    tracing::info!(grant_id = %grant, "static token created");
    let notice = format!(
        "<p>Static token <strong>{}</strong> created. Copy it now; it is not shown again.</p>\
<p class=\"token\">{}</p><p class=\"note\">Send it as <code>Authorization: Bearer &lt;token&gt;</code>.</p>",
        escape(&label),
        escape(&token)
    );
    list_page(&auth, Some(notice), StatusCode::OK).await
}
