//! `/authorize`: validates the request, asks for the vault credentials and
//! redirects back to the client with an opaque, single-use authorization code.

use std::collections::HashMap;

use axum::{
    body::Bytes,
    extract::{Extension, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use zeroize::Zeroizing;

use crate::claims::AuthRequest;
use crate::codes::Binding;
use crate::lan::ClientIp;
use crate::html::{self, escape};
use crate::seal::Purpose;
use crate::{Auth, LoginError, VaultCredentials, AUTHREQ_TTL, CODE_TTL, MAX_CREDENTIAL_LEN, MAX_SCOPE_LEN, MAX_STATE_LEN};

pub(crate) type Params = HashMap<String, Zeroizing<String>>;

/// Parses `application/x-www-form-urlencoded` data; repeated names are an
/// error (RFC 6749 §3.1).
pub(crate) fn parse_params(data: &[u8]) -> Option<Params> {
    let mut out = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(data) {
        if out.insert(k.into_owned(), Zeroizing::new(v.into_owned())).is_some() {
            return None;
        }
    }
    Some(out)
}

pub(crate) fn param<'a>(p: &'a Params, k: &str) -> Option<&'a str> {
    p.get(k).map(|v| v.as_str()).filter(|v| !v.is_empty())
}

/// Refuses a form post a browser marks as coming from another site. With a
/// separate sign-in origin, the post must carry exactly one `Origin`, equal
/// to it: browsers send no `Sec-Fetch-Site` to a plain-HTTP origin, so the
/// `Origin` header is the only browser-side check there.
pub(crate) fn same_origin_post(auth: &Auth, headers: &HeaderMap) -> bool {
    if let Some(signin) = &auth.inner.signin {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        let (Some(origin), None) = (origins.next(), origins.next()) else {
            return false;
        };
        if origin.as_bytes() != signin.origin.as_bytes() {
            return false;
        }
    }
    if let Some(site) = headers.get("sec-fetch-site") {
        if !matches!(site.as_bytes(), b"same-origin" | b"none") {
            return false;
        }
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let Ok(origin) = origin.to_str() else { return false };
        if !auth.inner.form_origins.iter().any(|o| o == origin) {
            return false;
        }
    }
    true
}

/// RFC 7636 §4.1: 43–128 characters of `[A-Za-z0-9-._~]`. A S256 challenge is
/// exactly 43 base64url characters.
pub(crate) fn valid_pkce_string(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

pub(crate) fn same_resource(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

fn redirect(auth: &Auth, redirect_uri: &str, pairs: &[(&str, &str)], state: Option<&str>) -> Response {
    let Ok(mut url) = url::Url::parse(redirect_uri) else {
        return html::message(StatusCode::BAD_REQUEST, "Invalid redirect", "The redirect URI is not a URL.");
    };
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", &auth.inner.issuer);
    }
    let mut resp = StatusCode::SEE_OTHER.into_response();
    let h = resp.headers_mut();
    match HeaderValue::from_str(url.as_str()) {
        Ok(v) => {
            h.insert(header::LOCATION, v);
        }
        Err(_) => return html::message(StatusCode::BAD_REQUEST, "Invalid redirect", "The redirect URI is not usable."),
    }
    html::set_page_headers(h);
    resp
}

fn redirect_error(auth: &Auth, redirect_uri: &str, error: &str, description: &str, state: Option<&str>) -> Response {
    redirect(auth, redirect_uri, &[("error", error), ("error_description", description)], state)
}

fn origin_of(uri: &str) -> Option<String> {
    url::Url::parse(uri).ok().map(|u| u.origin().ascii_serialization())
}

pub(crate) async fn get(State(auth): State<Auth>, RawQuery(query): RawQuery) -> Response {
    let Some(p) = parse_params(query.as_deref().unwrap_or("").as_bytes()) else {
        return html::message(StatusCode::BAD_REQUEST, "Invalid request", "A parameter was given more than once.");
    };
    let Some(client) = param(&p, "client_id").and_then(|id| auth.find_client(id)) else {
        return html::message(
            StatusCode::BAD_REQUEST,
            "Unknown client",
            "This application is not allowed to sign in to this vault.",
        );
    };
    let Some(redirect_uri) = param(&p, "redirect_uri").filter(|r| client.redirect_uris.iter().any(|u| u == r)) else {
        return html::message(
            StatusCode::BAD_REQUEST,
            "Invalid redirect",
            "The redirect address is not registered for this application.",
        );
    };
    let state = param(&p, "state");
    if state.is_some_and(|s| s.len() > MAX_STATE_LEN) {
        // Not echoed back: the client would get the oversized value again.
        let msg = format!("state is longer than {MAX_STATE_LEN} bytes");
        return redirect_error(&auth, redirect_uri, "invalid_request", &msg, None);
    }
    if param(&p, "scope").is_some_and(|s| s.len() > MAX_SCOPE_LEN) {
        let msg = format!("scope is longer than {MAX_SCOPE_LEN} bytes");
        return redirect_error(&auth, redirect_uri, "invalid_request", &msg, state);
    }
    if param(&p, "response_type") != Some("code") {
        return redirect_error(&auth, redirect_uri, "unsupported_response_type", "response_type must be code", state);
    }
    let Some(challenge) = param(&p, "code_challenge").filter(|c| valid_pkce_string(c) && c.len() == 43) else {
        return redirect_error(&auth, redirect_uri, "invalid_request", "a S256 code_challenge is required", state);
    };
    if param(&p, "code_challenge_method") != Some("S256") {
        return redirect_error(&auth, redirect_uri, "invalid_request", "code_challenge_method must be S256", state);
    }
    let resource = match param(&p, "resource") {
        Some(r) if same_resource(r, &auth.inner.resource) => auth.inner.resource.clone(),
        _ => return redirect_error(&auth, redirect_uri, "invalid_target", "unknown resource", state),
    };
    let req = AuthRequest {
        exp: auth.now() + AUTHREQ_TTL,
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.to_string(),
        challenge: challenge.to_string(),
        resource,
        state: state.map(str::to_string),
        scope: param(&p, "scope").map(str::to_string),
    };
    // Within the state and scope limits this always fits; checked anyway so
    // a form is never shown that couldn't be submitted.
    let Ok(sealed) = auth.inner.sealer.seal(Purpose::AuthRequest, &req) else {
        return redirect_error(&auth, redirect_uri, "invalid_request", "request too large", None);
    };
    consent_page(&auth, &req, &sealed, None, StatusCode::OK)
}

fn consent_page(auth: &Auth, req: &AuthRequest, sealed: &str, error: Option<&str>, status: StatusCode) -> Response {
    let client_name = auth.find_client(&req.client_id).map(|c| c.name.as_str()).unwrap_or("Unknown");
    let redirect_host = url::Url::parse(&req.redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    let error = error.map(|e| format!("<p class=\"error\">{}</p>", escape(e))).unwrap_or_default();
    let body = format!(
        "<h1>Connect {client} to your vault</h1>\
<p><strong>{client}</strong> is asking for access to your Obsidian vault. \
After you approve, you are sent back to <strong>{host}</strong>.</p>\
<p class=\"warning\"><strong>Approve only if you started this yourself in {client} a moment ago. \
Anyone can send you a link to this page.</strong></p>\
<p class=\"note\">Enter the vault's CouchDB login and its end-to-end encryption passphrase. \
They are checked against the vault now and stored only inside the tokens {client} receives.</p>\
{error}\
<form method=\"post\" action=\"/authorize\">\
<input type=\"hidden\" name=\"authreq\" value=\"{sealed}\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<label for=\"username\">CouchDB username</label>\
<input type=\"text\" id=\"username\" name=\"username\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required>\
<label for=\"password\">CouchDB password</label>\
<input type=\"password\" id=\"password\" name=\"password\" autocomplete=\"current-password\" required>\
<label for=\"passphrase\">LiveSync passphrase</label>\
<input type=\"password\" id=\"passphrase\" name=\"passphrase\" autocomplete=\"off\">\
<p class=\"note\">Leave the passphrase empty if the vault is not encrypted.</p>\
<button class=\"primary\" type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>\
<button type=\"submit\" name=\"decision\" value=\"deny\" formnovalidate>Deny</button>\
</form>",
        client = escape(client_name),
        host = escape(&redirect_host),
        sealed = escape(sealed),
        csrf = escape(&auth.csrf("authorize")),
    );
    let targets: Vec<String> = origin_of(&req.redirect_uri).into_iter().collect();
    html::page(status, &format!("Connect {client_name}"), &body, &targets)
}

pub(crate) async fn post(
    State(auth): State<Auth>,
    Extension(ClientIp(client)): Extension<ClientIp>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !same_origin_post(&auth, &headers) {
        return html::message(StatusCode::FORBIDDEN, "Forbidden", "This form was sent from another site.");
    }
    let Some(p) = parse_params(&body) else {
        return html::message(StatusCode::BAD_REQUEST, "Invalid request", "A field was given more than once.");
    };
    if !auth.check_csrf("authorize", param(&p, "csrf")) {
        return html::message(
            StatusCode::BAD_REQUEST,
            "Form expired",
            "This form has expired. Start the connection again from the app.",
        );
    }
    let sealed = param(&p, "authreq").unwrap_or("");
    let Some(req) = auth.inner.sealer.open::<AuthRequest>(Purpose::AuthRequest, sealed) else {
        return html::message(StatusCode::BAD_REQUEST, "Invalid request", "The sign-in request is not valid.");
    };
    if auth.now() >= req.exp {
        return html::message(
            StatusCode::BAD_REQUEST,
            "Request expired",
            "This sign-in request has expired. Start the connection again from the app.",
        );
    }
    // The allowlist may have changed since the form was rendered.
    let allowed = auth
        .find_client(&req.client_id)
        .is_some_and(|c| c.redirect_uris.contains(&req.redirect_uri));
    if !allowed {
        return html::message(
            StatusCode::BAD_REQUEST,
            "Unknown client",
            "This application is not allowed to sign in to this vault.",
        );
    }
    let state = req.state.as_deref();
    match param(&p, "decision") {
        Some("approve") => {}
        Some("deny") => return redirect_error(&auth, &req.redirect_uri, "access_denied", "the user denied access", state),
        _ => return html::message(StatusCode::BAD_REQUEST, "Invalid request", "Choose approve or deny."),
    }
    let creds = VaultCredentials {
        username: param(&p, "username").unwrap_or("").to_string(),
        password: param(&p, "password").unwrap_or("").to_string(),
        passphrase: param(&p, "passphrase").map(str::to_string),
    };
    if creds.username.is_empty() || creds.password.is_empty() {
        return consent_page(&auth, &req, sealed, Some("Enter the username and password."), StatusCode::BAD_REQUEST);
    }
    if !credentials_fit(&auth, &creds, Some(&req.client_id), req.scope.as_deref()) {
        let msg = format!("The username, password and passphrase must each be at most {MAX_CREDENTIAL_LEN} bytes.");
        return consent_page(&auth, &req, sealed, Some(&msg), StatusCode::BAD_REQUEST);
    }
    match auth.verify_limited(&creds, client).await {
        Ok(()) => {}
        Err(LoginError::Rejected) => {
            tracing::info!("consent page: vault refused the credentials");
            return consent_page(
                &auth,
                &req,
                sealed,
                Some("The vault did not accept these credentials."),
                StatusCode::UNAUTHORIZED,
            );
        }
        Err(LoginError::Busy) => {
            return consent_page(
                &auth,
                &req,
                sealed,
                Some("Another sign-in is being checked. Try again in a moment."),
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
        Err(LoginError::Locked) => {
            return consent_page(
                &auth,
                &req,
                sealed,
                Some("Too many failed attempts. Try again in a few minutes."),
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        Err(LoginError::Unavailable) => {
            return consent_page(
                &auth,
                &req,
                sealed,
                Some("The vault could not be reached. Try again shortly."),
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
    }
    let now = auth.now();
    let binding = Binding {
        client_id: req.client_id.clone(),
        redirect_uri: req.redirect_uri.clone(),
        challenge: req.challenge.clone(),
        resource: req.resource.clone(),
    };
    let issued = auth.inner.codes.lock().await.issue(now, now + CODE_TTL, binding, creds, req.scope.clone());
    let Some(code) = issued else {
        tracing::warn!("too many pending authorization codes");
        return consent_page(
            &auth,
            &req,
            sealed,
            Some("Too many sign-ins are in progress. Wait a minute and try again."),
            StatusCode::SERVICE_UNAVAILABLE,
        );
    };
    tracing::info!(client_id = %req.client_id, "issued an authorization code");
    redirect(&auth, &req.redirect_uri, &[("code", &code)], state)
}

/// Each credential within `MAX_CREDENTIAL_LEN`, and the tokens that will
/// carry them within the sealed-size limit.
pub(crate) fn credentials_fit(auth: &Auth, c: &VaultCredentials, client_id: Option<&str>, scope: Option<&str>) -> bool {
    [Some(&c.username), Some(&c.password), c.passphrase.as_ref()]
        .into_iter()
        .flatten()
        .all(|v| v.len() <= MAX_CREDENTIAL_LEN)
        && auth.token_fits(c, client_id, scope)
}
