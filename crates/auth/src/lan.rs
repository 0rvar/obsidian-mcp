//! Who is asking: the client address behind an optional trusted reverse proxy,
//! and whether that address may use the LAN-only pages.

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;
use ipnet::IpNet;

/// The client address the LAN guard established, in the extensions of every
/// request to a LAN-only route.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClientIp(pub IpAddr);

pub(crate) struct LanPolicy {
    pub allow: Vec<IpNet>,
    pub deny: Vec<IpNet>,
    pub trusted_proxies: Vec<IpNet>,
}

fn contains(nets: &[IpNet], ip: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&ip))
}

impl LanPolicy {
    /// The client's address. With no trusted proxies configured, that is the
    /// socket peer. With some configured, the server runs behind a proxy, and
    /// only requests from it count: the client is its `X-Real-IP` header,
    /// and any other peer gets `None`. Otherwise a proxy whose address
    /// changed to one outside the list, but inside the LAN ranges, would
    /// make every public request look like a LAN client. `None` too when the
    /// proxy didn't send a usable header.
    pub(crate) fn client_ip(&self, peer: SocketAddr, headers: &HeaderMap) -> Option<IpAddr> {
        let peer = peer.ip().to_canonical();
        if self.trusted_proxies.is_empty() {
            return Some(peer);
        }
        if !contains(&self.trusted_proxies, peer) {
            return None;
        }
        let mut values = headers.get_all("x-real-ip").iter();
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        let ip: IpAddr = value.to_str().ok()?.trim().parse().ok()?;
        Some(ip.to_canonical())
    }

    #[cfg(test)]
    pub(crate) fn allows(&self, peer: SocketAddr, headers: &HeaderMap) -> bool {
        self.allowed_client(peer, headers).is_some()
    }

    /// The client address when it may use the LAN-only pages.
    pub(crate) fn allowed_client(&self, peer: SocketAddr, headers: &HeaderMap) -> Option<IpAddr> {
        self.client_ip(peer, headers)
            .filter(|ip| contains(&self.allow, *ip) && !contains(&self.deny, *ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn policy() -> LanPolicy {
        LanPolicy {
            allow: vec!["10.20.0.0/16".parse().unwrap(), "fd00::/8".parse().unwrap()],
            deny: vec!["10.20.20.1/32".parse().unwrap()],
            trusted_proxies: vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()],
        }
    }

    fn hdr(v: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = v {
            h.insert("x-real-ip", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn direct() -> LanPolicy {
        LanPolicy { trusted_proxies: Vec::new(), ..policy() }
    }

    #[test]
    fn direct_mode() {
        let p = direct();
        assert!(p.allows(sa("10.20.20.5:1234"), &hdr(None)));
        assert!(!p.allows(sa("203.0.113.9:1234"), &hdr(None)));
        assert!(!p.allows(sa("10.20.20.1:1234"), &hdr(None)), "gateway is denied");
        // The header means nothing without a trusted proxy.
        assert!(!p.allows(sa("203.0.113.9:1234"), &hdr(Some("10.20.20.5"))));
        assert!(p.allows(sa("10.20.20.5:1"), &hdr(Some("203.0.113.9"))));
        assert!(!p.allows(sa("127.0.0.1:1"), &hdr(Some("10.20.20.5"))));
        // IPv4-mapped IPv6 and IPv6.
        assert!(p.allows(sa("[::ffff:10.20.20.5]:1"), &hdr(None)));
        assert!(!p.allows(sa("[::ffff:10.20.20.1]:1"), &hdr(None)));
        assert!(p.allows(sa("[fd00::5]:1"), &hdr(None)));
    }

    #[test]
    fn proxy_mode() {
        let p = policy();
        // Through the trusted proxy.
        assert!(p.allows(sa("127.0.0.1:1"), &hdr(Some("10.20.20.5"))));
        assert!(p.allows(sa("[::1]:1"), &hdr(Some("10.20.20.5"))));
        assert!(p.allows(sa("127.0.0.1:1"), &hdr(Some("fd00::5"))));
        assert!(!p.allows(sa("127.0.0.1:1"), &hdr(Some("203.0.113.9"))));
        assert!(!p.allows(sa("127.0.0.1:1"), &hdr(Some("10.20.20.1"))));
        assert!(!p.allows(sa("127.0.0.1:1"), &hdr(None)), "missing header");
        assert!(!p.allows(sa("127.0.0.1:1"), &hdr(Some("garbage"))));
        assert!(!p.allows(sa("127.0.0.1:1"), &hdr(Some("10.20.20.5, 10.20.20.6"))));
        // Any other peer is refused, even one with a LAN address: a proxy
        // that moved to an unlisted address fails closed.
        assert!(!p.allows(sa("10.20.20.5:1234"), &hdr(None)));
        assert!(!p.allows(sa("10.20.20.5:1234"), &hdr(Some("10.20.20.6"))));
        assert!(!p.allows(sa("203.0.113.9:1234"), &hdr(Some("10.20.20.5"))));
        // IPv4-mapped IPv6, as peer and as header.
        assert!(p.allows(sa("[::ffff:127.0.0.1]:1"), &hdr(Some("::ffff:10.20.20.5"))));
        assert!(!p.allows(sa("[::ffff:127.0.0.1]:1"), &hdr(Some("::ffff:10.20.20.1"))));
        assert!(!p.allows(sa("[::ffff:127.0.0.1]:1"), &hdr(None)));
        assert!(!p.allows(sa("[::ffff:10.20.20.5]:1"), &hdr(None)));
    }

    #[test]
    fn duplicate_header_rejected() {
        let p = policy();
        let mut h = HeaderMap::new();
        h.append("x-real-ip", HeaderValue::from_static("10.20.20.5"));
        h.append("x-real-ip", HeaderValue::from_static("10.20.20.6"));
        assert!(!p.allows(sa("127.0.0.1:1"), &h));
    }
}
