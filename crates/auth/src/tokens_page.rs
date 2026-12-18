//! `/tokens`: a login with the vault credentials, then for a short session
//! the grant list, revocation, static tokens for headless clients and the
//! server's extra section. Also the LAN guard for every LAN-only route.

use std::net::SocketAddr;
use std::time::Duration;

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
use crate::section::{ItemOutcome, SectionView, Target, MAX_CARRIED_LEN};
use crate::session::{self, Current};
use crate::state::GrantKind;
use crate::{random_id, Auth, LoginError, VaultCredentials, MAX_CREDENTIAL_LEN};

/// How long the page waits for the server's section before showing it
/// without its content.
pub(crate) const SECTION_VIEW_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest action name and item id accepted from a section form.
const MAX_SECTION_ACTION_LEN: usize = 64;
const MAX_SECTION_ITEM_LEN: usize = 8192;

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

/// Every post to `/tokens` carries exactly one `Origin`, one the forms are
/// served from, in either mode. The login field isn't tied to a browser, so
/// without this a client that sends no `Origin` could have a form fetched
/// elsewhere start a session for it.
fn tokens_post_origin(auth: &Auth, headers: &HeaderMap) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let (Some(origin), None) = (origins.next(), origins.next()) else {
        return false;
    };
    let Ok(origin) = origin.to_str() else { return false };
    auth.inner.form_origins.iter().any(|o| o == origin) && same_origin_post(auth, headers)
}

/// The page for a live session, or the login form.
pub(crate) async fn get(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    match auth.session(&headers) {
        Some(cur) => {
            let outcomes = auth.inner.sessions.lock().unwrap_or_else(|e| e.into_inner()).take_outcomes(&cur.key);
            list_page(&auth, &cur, None, outcomes, StatusCode::OK).await
        }
        None => {
            let mut resp = login_page(&auth, None, StatusCode::OK);
            if !session::cookie_ids(&headers).is_empty() {
                resp.headers_mut().insert(header::SET_COOKIE, session::set_cookie(None, auth.inner.secure_cookie));
            }
            resp
        }
    }
}

/// `error` is plain text shown above the form.
fn login_page(auth: &Auth, error: Option<&str>, status: StatusCode) -> Response {
    let notice = error.map(|e| format!("<p class=\"error\">{}</p>", escape(e))).unwrap_or_default();
    let body = format!(
        "<h1>Vault access</h1>{notice}\
<p class=\"note\">Sign in with the vault's login to manage tokens. The session lasts {minutes} minutes.</p>\
<form method=\"post\" action=\"/tokens/login\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<label for=\"username\">CouchDB username</label>\
<input type=\"text\" id=\"username\" name=\"username\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required>\
<label for=\"password\">CouchDB password</label>\
<input type=\"password\" id=\"password\" name=\"password\" autocomplete=\"current-password\" required>\
<label for=\"passphrase\">LiveSync passphrase</label>\
<input type=\"password\" id=\"passphrase\" name=\"passphrase\" autocomplete=\"off\">\
<button class=\"primary\" type=\"submit\">Sign in</button></form>",
        minutes = session::SESSION_TTL / 60,
        csrf = escape(&auth.csrf("login")),
    );
    html::page(status, "Vault access", &body, &[])
}

/// `notice` is trusted HTML placed above the list.
async fn list_page(
    auth: &Auth,
    cur: &Current,
    notice: Option<String>,
    outcomes: Option<Vec<ItemOutcome>>,
    status: StatusCode,
) -> Response {
    let grants = auth.inner.store.lock().await.grants().to_vec();
    let sid = Some(cur.key.as_str());
    let mut rows = String::new();
    let revoke_csrf = escape(&auth.csrf_for("revoke", sid));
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
            csrf = escape(&auth.csrf_for("revoke-all", sid)),
        )
    };
    let section = match &auth.inner.section {
        Some(section) => {
            let view = tokio::time::timeout(SECTION_VIEW_TIMEOUT, section.view(&cur.creds)).await.unwrap_or_else(|_| {
                SectionView {
                    status: vec!["This section did not answer in time. Reload the page in a moment.".into()],
                    ..Default::default()
                }
            });
            if view.login_rejected {
                return login_rejected(auth, cur);
            }
            render_section(auth, cur, &section.title(), &view, outcomes.as_deref())
        }
        None => String::new(),
    };
    let body = format!(
        "<h1>Vault access</h1>{notice}<h2>Active tokens</h2>{list}\
<h2>New static token</h2>\
<p class=\"note\">For clients that can't sign in through the browser. It carries the login you signed in with, \
never expires, and can be revoked here.</p>\
<form method=\"post\" action=\"/tokens/static\">\
<input type=\"hidden\" name=\"csrf\" value=\"{mint_csrf}\">\
<label for=\"label\">Label</label><input type=\"text\" id=\"label\" name=\"label\" maxlength=\"100\" required>\
<button class=\"primary\" type=\"submit\">Create token</button></form>\
{section}\
<form method=\"post\" action=\"/tokens/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{logout_csrf}\">\
<button type=\"submit\">Sign out</button></form>",
        notice = notice.unwrap_or_default(),
        mint_csrf = escape(&auth.csrf_for("mint", sid)),
        logout_csrf = escape(&auth.csrf_for("logout", sid)),
    );
    html::page(status, "Vault access", &body, &[])
}

/// The server's section, every text in it escaped here.
fn render_section(auth: &Auth, cur: &Current, title: &str, view: &SectionView, outcomes: Option<&[ItemOutcome]>) -> String {
    let csrf = escape(&auth.csrf_for("section", Some(&cur.key)));
    let mut out = format!("<h2>{}</h2>", escape(title));
    if let Some(outcomes) = outcomes.filter(|o| !o.is_empty()) {
        out.push_str("<ul>");
        for o in outcomes {
            let class = if o.ok { "" } else { " class=\"error\"" };
            out.push_str(&format!("<li{class}>{}: {}</li>", escape(&o.item), escape(&o.text)));
        }
        out.push_str("</ul>");
    }
    for p in &view.status {
        out.push_str(&format!("<p>{}</p>", escape(p)));
    }
    if !view.items.is_empty() {
        out.push_str("<table><tr>");
        for c in &view.columns {
            out.push_str(&format!("<th>{}</th>", escape(c)));
        }
        out.push_str("<th></th></tr>");
        for item in &view.items {
            out.push_str("<tr>");
            for c in &item.cells {
                out.push_str(&format!("<td>{}</td>", escape(c)));
            }
            out.push_str("<td>");
            match &item.blocked {
                Some(why) => out.push_str(&escape(why)),
                None => {
                    for a in &view.item_actions {
                        out.push_str(&format!(
                            "<form method=\"post\" action=\"/tokens/section\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<input type=\"hidden\" name=\"action\" value=\"{action}\"><input type=\"hidden\" name=\"item\" value=\"{item}\">\
<button type=\"submit\">{label}</button></form>",
                            action = escape(&a.name),
                            item = escape(&item.id),
                            label = escape(&a.label),
                        ));
                    }
                }
            }
            out.push_str("</td></tr>");
        }
        out.push_str("</table>");
    }
    for a in &view.actions {
        let confirm = a
            .confirm
            .as_ref()
            .map(|c| format!("<label><input type=\"checkbox\" name=\"confirm\" value=\"1\" required> {}</label>", escape(c)))
            .unwrap_or_default();
        let carried = a
            .carries
            .as_ref()
            .map(|c| format!("<input type=\"hidden\" name=\"carried\" value=\"{}\">", escape(c)))
            .unwrap_or_default();
        out.push_str(&format!(
            "<form method=\"post\" action=\"/tokens/section\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<input type=\"hidden\" name=\"action\" value=\"{action}\"><input type=\"hidden\" name=\"all\" value=\"1\">\
{carried}{confirm}<button type=\"submit\">{label}</button></form>",
            action = escape(&a.name),
            label = escape(&a.label),
        ));
    }
    out
}

/// Ends a session whose login the vault no longer accepts (its password was
/// changed), so it can't go on minting tokens that would fail.
fn login_rejected(auth: &Auth, cur: &Current) -> Response {
    auth.inner.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&cur.key);
    tracing::info!("tokens page: session ended, the vault refused its login");
    let mut resp = login_page(
        auth,
        Some("The vault no longer accepts the login this session used. Sign in again."),
        StatusCode::UNAUTHORIZED,
    );
    resp.headers_mut().insert(header::SET_COOKIE, session::set_cookie(None, auth.inner.secure_cookie));
    resp
}

fn see_tokens() -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut().insert(header::LOCATION, HeaderValue::from_static("/tokens"));
    html::set_page_headers(resp.headers_mut());
    resp
}

/// The list page with a notice that nothing was revoked, which is true: a
/// revocation that can't be saved is undone in memory too.
async fn save_failed(auth: &Auth, cur: &Current) -> Response {
    let notice = "<p class=\"error\">The grant list could not be saved, so nothing was revoked. \
The tokens below still work. Check the server's disk and logs, then try again.</p>"
        .to_string();
    list_page(auth, cur, Some(notice), None, StatusCode::INTERNAL_SERVER_ERROR).await
}

fn forbidden_form() -> Response {
    html::message(StatusCode::FORBIDDEN, "Forbidden", "This form was sent from another site or has expired.")
}

fn not_signed_in() -> Response {
    html::message(
        StatusCode::FORBIDDEN,
        "Not signed in",
        "This needs a session, and there is none: it has ended or was never started. Open /tokens to sign in again.",
    )
}

fn bad_params() -> Response {
    html::message(StatusCode::BAD_REQUEST, "Invalid request", "A field was given more than once.")
}

/// Every session form: the parameters, the live session, and a form sent
/// from the page itself with a CSRF field bound to that session.
fn session_form(
    auth: &Auth,
    form: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(crate::authorize::Params, Current), Box<Response>> {
    let p = parse_params(body).ok_or_else(|| Box::new(bad_params()))?;
    let cur = auth.session(headers).ok_or_else(|| Box::new(not_signed_in()))?;
    if !tokens_post_origin(auth, headers) || !auth.check_csrf_for(form, Some(&cur.key), param(&p, "csrf")) {
        return Err(Box::new(forbidden_form()));
    }
    Ok((p, cur))
}

/// Checks the vault login under the failed-login limit and starts a session.
pub(crate) async fn login(
    State(auth): State<Auth>,
    Extension(ClientIp(client)): Extension<ClientIp>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(p) = parse_params(&body) else {
        return bad_params();
    };
    if !tokens_post_origin(&auth, &headers) || !auth.check_csrf("login", param(&p, "csrf")) {
        return forbidden_form();
    }
    let creds = VaultCredentials {
        username: param(&p, "username").unwrap_or("").to_string(),
        password: param(&p, "password").unwrap_or("").to_string(),
        passphrase: param(&p, "passphrase").map(str::to_string),
    };
    if creds.username.is_empty() || creds.password.is_empty() {
        return login_page(&auth, Some("Enter the username and password."), StatusCode::BAD_REQUEST);
    }
    // The session's login goes into static tokens, which have to fit.
    if !credentials_fit(&auth, &creds, None, None) {
        let msg = format!("The username, password and passphrase must each be at most {MAX_CREDENTIAL_LEN} bytes.");
        return login_page(&auth, Some(&msg), StatusCode::BAD_REQUEST);
    }
    let (msg, status) = match auth.verify_limited(&creds, client).await {
        Ok(()) => {
            let previous = auth.session(&headers);
            let mut sessions = auth.inner.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(previous) = previous {
                sessions.remove(&previous.key);
            }
            let id = sessions.create(creds, auth.now());
            drop(sessions);
            tracing::info!("tokens page: signed in");
            let mut resp = see_tokens();
            resp.headers_mut().insert(header::SET_COOKIE, session::set_cookie(Some(&id), auth.inner.secure_cookie));
            return resp;
        }
        Err(LoginError::Rejected) => {
            tracing::info!("tokens page: vault refused the credentials");
            ("The vault did not accept these credentials.", StatusCode::UNAUTHORIZED)
        }
        Err(LoginError::Busy) => ("Another sign-in is being checked. Try again in a moment.", StatusCode::SERVICE_UNAVAILABLE),
        Err(LoginError::Locked) => ("Too many failed attempts. Try again in a few minutes.", StatusCode::TOO_MANY_REQUESTS),
        Err(LoginError::Unavailable) => ("The vault could not be reached. Try again shortly.", StatusCode::SERVICE_UNAVAILABLE),
    };
    login_page(&auth, Some(msg), status)
}

/// Ends the session and clears the cookie. Without a live session there is
/// nothing to end, and the cookie is cleared all the same.
pub(crate) async fn logout(State(auth): State<Auth>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(p) = parse_params(&body) else {
        return bad_params();
    };
    if !tokens_post_origin(&auth, &headers) {
        return forbidden_form();
    }
    if let Some(cur) = auth.session(&headers) {
        if !auth.check_csrf_for("logout", Some(&cur.key), param(&p, "csrf")) {
            return forbidden_form();
        }
        auth.inner.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&cur.key);
        tracing::info!("tokens page: signed out");
    }
    let mut resp = see_tokens();
    resp.headers_mut().insert(header::SET_COOKIE, session::set_cookie(None, auth.inner.secure_cookie));
    resp
}

pub(crate) async fn revoke(State(auth): State<Auth>, headers: HeaderMap, body: Bytes) -> Response {
    let (p, cur) = match session_form(&auth, "revoke", &headers, &body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if let Some(id) = param(&p, "id") {
        if auth.delete_grants(Some(id)).await.is_err() {
            return save_failed(&auth, &cur).await;
        }
        tracing::info!(grant_id = %id, "grant revoked");
    }
    see_tokens()
}

pub(crate) async fn revoke_all(State(auth): State<Auth>, headers: HeaderMap, body: Bytes) -> Response {
    let cur = match session_form(&auth, "revoke-all", &headers, &body) {
        Ok((_, cur)) => cur,
        Err(resp) => return *resp,
    };
    if auth.delete_grants(None).await.is_err() {
        return save_failed(&auth, &cur).await;
    }
    tracing::info!("all grants revoked");
    see_tokens()
}

/// A static token sealed with the session's login.
pub(crate) async fn mint(State(auth): State<Auth>, headers: HeaderMap, body: Bytes) -> Response {
    let (p, cur) = match session_form(&auth, "mint", &headers, &body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let error = |msg: &str, status| {
        let notice = format!("<p class=\"error\">{}</p>", escape(msg));
        let auth = auth.clone();
        let cur = cur.clone();
        async move { list_page(&auth, &cur, Some(notice), None, status).await }
    };
    let label: String = param(&p, "label").unwrap_or("").trim().chars().take(100).collect();
    if label.is_empty() {
        return error("Enter a label.", StatusCode::BAD_REQUEST).await;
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
            creds: (*cur.creds).clone(),
            client_id: None,
            scope: None,
        },
    );
    // The login checked the size before the session was created.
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
    list_page(&auth, &cur, Some(notice), None, StatusCode::OK).await
}

/// Runs an action of the server's section; the outcomes are shown once on
/// the page the browser is sent back to.
pub(crate) async fn section_action(State(auth): State<Auth>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(section) = auth.inner.section.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (p, cur) = match session_form(&auth, "section", &headers, &body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let Some(action) = param(&p, "action").filter(|a| a.len() <= MAX_SECTION_ACTION_LEN) else {
        return html::message(StatusCode::BAD_REQUEST, "Invalid request", "No action was given.");
    };
    let carried = param(&p, "carried");
    let target = match (param(&p, "item"), param(&p, "all"), param(&p, "confirm"), carried) {
        (Some(i), None, None, None) if i.len() <= MAX_SECTION_ITEM_LEN => Target::Item(i),
        (None, Some("1"), confirm, _)
            if matches!(confirm, None | Some("1")) && carried.is_none_or(|c| c.len() <= MAX_CARRIED_LEN) =>
        {
            Target::Section { confirmed: confirm.is_some(), carried }
        }
        _ => return html::message(StatusCode::BAD_REQUEST, "Invalid request", "Give one item, or all."),
    };
    let result = section.act(&cur.creds, action, target).await;
    if result.login_rejected {
        return login_rejected(&auth, &cur);
    }
    auth.inner.sessions.lock().unwrap_or_else(|e| e.into_inner()).add_outcomes(&cur.key, result.outcomes);
    see_tokens()
}
