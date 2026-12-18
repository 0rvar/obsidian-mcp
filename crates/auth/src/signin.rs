//! Serving the sign-in pages on an origin of their own, told apart from the
//! issuer by the request's host name.

use std::net::{Ipv4Addr, Ipv6Addr};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use url::Url;

use crate::{Auth, Error, Result, MAX_SIGNIN_REDIRECT_LEN};

pub(crate) struct SigninHost {
    /// `scheme://host[:port]`, without a trailing slash.
    pub(crate) origin: String,
    /// The sign-in host name, normalised by [`host_name`].
    name: String,
    /// The issuer's host name, normalised the same way.
    public: String,
}

/// Which site a request is for.
#[derive(Debug, PartialEq)]
enum Site {
    Signin,
    Public,
    /// Any other name, such as the loopback address a health probe uses.
    Other,
}

impl SigninHost {
    /// `None` when `origin` is the issuer's own origin.
    pub(crate) fn new(origin: &Url, issuer: &Url) -> Result<Option<Self>> {
        if !matches!(origin.scheme(), "http" | "https") || origin.host_str().is_none() {
            return Err(Error::Config("sign-in origin must be an http(s) URL".into()));
        }
        if origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            return Err(Error::Config("sign-in origin must have no path, query or user".into()));
        }
        if origin.port() == Some(0) {
            return Err(Error::Config("sign-in origin must not have port 0".into()));
        }
        let serialized = origin.origin().ascii_serialization();
        if serialized == issuer.origin().ascii_serialization() {
            return Ok(None);
        }
        let name = origin.host_str().and_then(host_name);
        let public = issuer.host_str().and_then(host_name);
        let (Some(name), Some(public)) = (name, public) else {
            return Err(Error::Config("sign-in origin or issuer has a host name that can't be matched".into()));
        };
        if name == public {
            return Err(Error::Config(
                "sign-in origin must have a host name of its own; requests are told apart by Host".into(),
            ));
        }
        Ok(Some(Self { origin: serialized, name, public }))
    }

    fn site(&self, name: &str) -> Site {
        if name == self.name {
            Site::Signin
        } else if name == self.public {
            Site::Public
        } else {
            Site::Other
        }
    }
}

/// The host name of an authority's host part, in the form names are compared
/// in: lowercase, without one trailing dot, IP literals in their canonical
/// form. `None` when it isn't a plain DNS name or IP literal.
pub(crate) fn host_name(host: &str) -> Option<String> {
    if let Some(inner) = host.strip_prefix('[') {
        let ip: Ipv6Addr = inner.strip_suffix(']')?.parse().ok()?;
        return Some(format!("[{ip}]"));
    }
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')) {
        return None;
    }
    Some(match name.parse::<Ipv4Addr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => name,
    })
}

/// The host name of `host[:port]`. Any port is accepted and dropped; a port
/// that isn't a number up to 65535, user info, or anything else is `None`.
fn authority_name(authority: &str) -> Option<String> {
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(_) => {
            let end = authority.find(']')? + 1;
            let rest = &authority[end..];
            (&authority[..end], if rest.is_empty() { None } else { Some(rest.strip_prefix(':')?) })
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    if let Some(p) = port {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
            return None;
        }
    }
    host_name(host)
}

/// The host name a request is for. `None` (answered 400) when it is missing,
/// malformed, given twice, or named differently by `Host` and the request
/// target.
fn request_name(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (Some(h), None) => Some(authority_name(h.to_str().ok()?)?),
        (None, _) => None,
        (Some(_), Some(_)) => return None,
    };
    let target = match uri.authority() {
        Some(a) => Some(authority_name(a.as_str())?),
        None => None,
    };
    match (host, target) {
        (Some(h), Some(t)) => (h == t).then_some(h),
        (h, t) => h.or(t),
    }
}

fn is_signin_path(path: &str) -> bool {
    ["/authorize", "/tokens"]
        .iter()
        .any(|p| path.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
}

pub(crate) async fn split(State(auth): State<Auth>, req: Request, next: Next) -> Response {
    let Some(signin) = &auth.inner.signin else {
        return next.run(req).await;
    };
    let Some(name) = request_name(req.headers(), req.uri()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let path = req.uri().path();
    let signin_path = is_signin_path(path);
    match signin.site(&name) {
        Site::Signin if signin_path => next.run(req).await,
        Site::Signin => StatusCode::NOT_FOUND.into_response(),
        _ if signin_path => redirect(signin, &req),
        Site::Public => next.run(req).await,
        // deploy.sh and monitoring probe `/healthz` on the listen address.
        Site::Other if path == "/healthz" => next.run(req).await,
        Site::Other => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A GET or HEAD of a sign-in page goes to the same path and query on the
/// sign-in origin; any other method is refused without reading the body.
fn redirect(signin: &SigninHost, req: &Request) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, HeaderValue::from_static("GET, HEAD"))])
            .into_response();
    }
    // Only the path and query come from the request; the origin is the
    // configured one, whatever the request named.
    let rest = req.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or(req.uri().path());
    if rest.len() > MAX_SIGNIN_REDIRECT_LEN {
        return StatusCode::URI_TOO_LONG.into_response();
    }
    let Ok(location) = HeaderValue::from_str(&format!("{}{rest}", signin.origin)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    (
        StatusCode::FOUND,
        [(header::LOCATION, location), (header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_paths() {
        for p in ["/authorize", "/authorize/", "/authorize/x", "/tokens", "/tokens/static"] {
            assert!(is_signin_path(p), "{p}");
        }
        for p in ["/", "/token", "/authorizex", "/tokensx", "/mcp", "/.well-known/oauth-authorization-server"] {
            assert!(!is_signin_path(p), "{p}");
        }
    }

    #[test]
    fn authority_names() {
        for (authority, name) in [
            ("Signin.Home", "signin.home"),
            ("signin.home.", "signin.home"),
            ("signin.home:80", "signin.home"),
            ("signin.home.:0080", "signin.home"),
            ("signin.home:65535", "signin.home"),
            ("127.0.0.1:8790", "127.0.0.1"),
            ("[::1]:8790", "[::1]"),
            ("[0:0::1]", "[::1]"),
            ("[FD00:0::1]:80", "[fd00::1]"),
        ] {
            assert_eq!(authority_name(authority).as_deref(), Some(name), "{authority}");
        }
        for bad in [
            "", ".", ":80", "signin.home:", "signin.home:x", "signin.home:65536", "signin.home:000080",
            "a@signin.home", "a:b:c", "[::1", "[::1]x", "[::1]:", "[nope]", "sign in", "signin..home\u{e9}",
        ] {
            assert_eq!(authority_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn sites() {
        let issuer: Url = "https://obsidian.example.".parse().unwrap();
        let s = SigninHost::new(&"http://Signin.Home".parse().unwrap(), &issuer).unwrap().unwrap();
        assert_eq!(s.origin, "http://signin.home");
        assert_eq!(s.site("signin.home"), Site::Signin);
        assert_eq!(s.site("obsidian.example"), Site::Public);
        assert_eq!(s.site("127.0.0.1"), Site::Other);
        let s = SigninHost::new(&"http://[fd00::1]:8080".parse().unwrap(), &issuer).unwrap().unwrap();
        assert_eq!(s.site(&authority_name("[FD00:0::1]:9").unwrap()), Site::Signin);
    }
}
