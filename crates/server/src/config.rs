//! Configuration from the environment, checked once at startup.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ipnet::IpNet;
use obsidian_auth::AuthConfig;
use url::Url;

pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8787";

#[derive(Clone)]
pub struct Config {
    /// The public origin, e.g. `https://obsidian.example.com`: the OAuth issuer.
    pub public_url: Url,
    /// `<public_url>/mcp`, the protected resource.
    pub resource: Url,
    pub listen_addr: SocketAddr,
    pub couchdb_url: String,
    pub couchdb_database: String,
    pub state_dir: PathBuf,
    pub server_key: [u8; 32],
    pub lan_allow: Vec<IpNet>,
    pub lan_deny: Vec<IpNet>,
    pub trusted_proxies: Vec<IpNet>,
    pub log_json: bool,
    /// Whether `edit`, `create` and `append` are offered (`WRITE_TOOLS=on`).
    pub write_tools: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("public_url", &self.public_url.as_str())
            .field("listen_addr", &self.listen_addr)
            .field("couchdb_url", &self.couchdb_url)
            .field("couchdb_database", &self.couchdb_database)
            .field("state_dir", &self.state_dir)
            .field("server_key", &"<redacted>")
            .field("lan_allow", &self.lan_allow)
            .field("lan_deny", &self.lan_deny)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("log_json", &self.log_json)
            .field("write_tools", &self.write_tools)
            .finish()
    }
}

/// Every problem found in the environment, one per line.
#[derive(Debug)]
pub struct ConfigError(pub Vec<String>);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "invalid configuration:")?;
        for p in &self.0 {
            writeln!(f, "  {p}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Reads the configuration through `get`, which returns a variable's
    /// value when it is set.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut errors = Vec::new();
        let mut required = |name: &str| -> Option<String> {
            match get(name) {
                Some(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
                _ => {
                    errors.push(format!("{name} is required"));
                    None
                }
            }
        };
        let public_url = required("PUBLIC_URL");
        let couchdb_url = required("COUCHDB_URL");
        let couchdb_database = required("COUCHDB_DATABASE");
        let state_dir = required("STATE_DIR");
        let key_file = required("SERVER_KEY_FILE");
        let lan_allow = required("LAN_ALLOW");

        let public_url = public_url.and_then(|v| parse_public_url(&v).map_err(|e| errors.push(e)).ok());
        let resource = public_url.as_ref().map(|u| {
            let mut r = u.clone();
            r.set_path("/mcp");
            r
        });
        let couchdb_url = couchdb_url.and_then(|v| parse_couchdb_url(&v).map_err(|e| errors.push(e)).ok());
        let server_key = key_file.and_then(|p| read_key_file(&p).map_err(|e| errors.push(e)).ok());

        let listen_addr = match get("LISTEN_ADDR").filter(|v| !v.trim().is_empty()) {
            None => Some(DEFAULT_LISTEN_ADDR.parse().expect("valid default")),
            Some(v) => v
                .trim()
                .parse::<SocketAddr>()
                .map_err(|_| errors.push(format!("LISTEN_ADDR is not an address and port: {v:?}")))
                .ok(),
        };

        let mut nets = |name: &str, value: Option<String>, need_one: bool| -> Option<Vec<IpNet>> {
            let value = value?;
            match parse_nets(&value) {
                Ok(n) if need_one && n.is_empty() => {
                    errors.push(format!("{name} must list at least one CIDR"));
                    None
                }
                Ok(n) => Some(n),
                Err(e) => {
                    errors.push(format!("{name}: {e}"));
                    None
                }
            }
        };
        let lan_allow = nets("LAN_ALLOW", lan_allow, true);
        let lan_deny = nets("LAN_DENY", Some(get("LAN_DENY").unwrap_or_default()), false);
        // Must be set, possibly empty: left out behind a proxy, every request
        // would carry the proxy's address and could pass as LAN.
        let trusted_proxies = match get("TRUSTED_PROXIES") {
            Some(v) => nets("TRUSTED_PROXIES", Some(v), false),
            None => {
                errors.push("TRUSTED_PROXIES is required (set it empty when nothing sits in front)".into());
                None
            }
        };

        let log_json = match get("LOG_FORMAT").as_deref().map(str::trim) {
            None | Some("") | Some("text") => false,
            Some("json") => true,
            Some(other) => {
                errors.push(format!("LOG_FORMAT must be \"json\" or \"text\", not {other:?}"));
                false
            }
        };
        let write_tools = match get("WRITE_TOOLS").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(other) => {
                errors.push(format!("WRITE_TOOLS must be \"on\" or \"off\", not {other:?}"));
                false
            }
        };

        match (
            public_url,
            resource,
            listen_addr,
            couchdb_url,
            couchdb_database,
            state_dir,
            server_key,
            lan_allow,
            lan_deny,
            trusted_proxies,
        ) {
            (
                Some(public_url),
                Some(resource),
                Some(listen_addr),
                Some(couchdb_url),
                Some(couchdb_database),
                Some(state_dir),
                Some(server_key),
                Some(lan_allow),
                Some(lan_deny),
                Some(trusted_proxies),
            ) if errors.is_empty() => Ok(Self {
                public_url,
                resource,
                listen_addr,
                couchdb_url,
                couchdb_database,
                state_dir: PathBuf::from(state_dir),
                server_key,
                lan_allow,
                lan_deny,
                trusted_proxies,
                log_json,
                write_tools,
            }),
            _ => Err(ConfigError(errors)),
        }
    }

    /// The host name requests to `/mcp` must carry in `Host`.
    pub fn public_host(&self) -> String {
        self.public_url.host_str().unwrap_or_default().to_string()
    }

    pub fn auth_config(&self) -> AuthConfig {
        let mut cfg = AuthConfig::new(
            self.public_url.clone(),
            self.resource.clone(),
            self.server_key,
            self.state_dir.clone(),
        );
        cfg.lan_allow = self.lan_allow.clone();
        cfg.lan_deny = self.lan_deny.clone();
        cfg.trusted_proxies = self.trusted_proxies.clone();
        cfg
    }

    pub fn vault_config(&self) -> obsidian_vault::VaultConfig {
        obsidian_vault::VaultConfig::new(self.couchdb_url.clone(), self.couchdb_database.clone())
    }
}

fn parse_public_url(v: &str) -> Result<Url, String> {
    let u = Url::parse(v).map_err(|e| format!("PUBLIC_URL is not a URL ({e}): {v:?}"))?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err(format!("PUBLIC_URL must be an http(s) origin: {v:?}"));
    }
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() || !u.username().is_empty() || u.password().is_some() {
        return Err(format!("PUBLIC_URL must be an origin without path, query or user, like https://obsidian.example.org: {v:?}"));
    }
    Ok(u)
}

/// The CouchDB server URL. Credentials never belong here: they come from the
/// signed-in user's token.
fn parse_couchdb_url(v: &str) -> Result<String, String> {
    let u = Url::parse(v).map_err(|e| format!("COUCHDB_URL is not a URL ({e})"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("COUCHDB_URL must be http or https".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("COUCHDB_URL must not contain credentials; they come from each user's sign-in".into());
    }
    Ok(v.trim_end_matches('/').to_string())
}

fn read_key_file(path: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("SERVER_KEY_FILE {path:?} cannot be read: {e}"))?;
    let bytes = STANDARD
        .decode(text.trim())
        .map_err(|_| format!("SERVER_KEY_FILE {path:?} is not base64; create one with `obsidian-mcp gen-key`"))?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        format!("SERVER_KEY_FILE {path:?} holds {} bytes, not 32; create one with `obsidian-mcp gen-key`", b.len())
    })
}

/// A comma-separated list of CIDRs; a bare address means just that address.
fn parse_nets(v: &str) -> Result<Vec<IpNet>, String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<std::net::IpAddr>().map(IpNet::from))
                .map_err(|_| format!("not a CIDR: {s:?}"))
        })
        .collect()
}

/// A fresh random server key, base64.
pub fn generate_key() -> String {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).expect("the OS random source works");
    STANDARD.encode(key)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn key_file(contents: &str) -> PathBuf {
        let mut name = [0u8; 8];
        getrandom::fill(&mut name).unwrap();
        let path = std::env::temp_dir().join(format!("obsidian-mcp-key-{}", u64::from_le_bytes(name)));
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| m.get(k).cloned()
    }

    fn complete(key: &std::path::Path) -> Vec<(&'static str, String)> {
        vec![
            ("PUBLIC_URL", "https://obsidian.example.org".into()),
            ("COUCHDB_URL", "http://couch.home:5984/".into()),
            ("COUCHDB_DATABASE", "vault".into()),
            ("STATE_DIR", "/var/lib/obsidian-mcp".into()),
            ("SERVER_KEY_FILE", key.display().to_string()),
            ("LAN_ALLOW", "10.20.0.0/16, 192.168.1.5".into()),
            ("LAN_DENY", "10.20.20.1/32".into()),
            ("TRUSTED_PROXIES", "".into()),
        ]
    }

    fn parse(pairs: &[(&'static str, String)]) -> Result<Config, ConfigError> {
        let borrowed: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        Config::from_lookup(env(&borrowed))
    }

    #[test]
    fn a_complete_environment_parses() {
        let key = key_file(&format!("{}\n", generate_key()));
        let c = parse(&complete(&key)).unwrap();
        assert_eq!(c.resource.as_str(), "https://obsidian.example.org/mcp");
        assert_eq!(c.public_host(), "obsidian.example.org");
        assert_eq!(c.couchdb_url, "http://couch.home:5984");
        assert_eq!(c.listen_addr.to_string(), DEFAULT_LISTEN_ADDR);
        assert_eq!(c.lan_allow.len(), 2);
        assert_eq!(c.lan_allow[1].to_string(), "192.168.1.5/32");
        assert!(c.trusted_proxies.is_empty());
        assert!(!c.log_json);
        assert!(!c.write_tools);
        assert!(!format!("{c:?}").contains(&STANDARD.encode(c.server_key)));
        let a = c.auth_config();
        assert_eq!(a.lan_deny, c.lan_deny);
        assert!(a.trusted_proxies.is_empty());
    }

    #[test]
    fn every_missing_variable_is_reported() {
        let err = Config::from_lookup(|_| None).unwrap_err();
        for name in ["PUBLIC_URL", "COUCHDB_URL", "COUCHDB_DATABASE", "STATE_DIR", "SERVER_KEY_FILE", "LAN_ALLOW"] {
            assert!(err.0.iter().any(|e| e == &format!("{name} is required")), "{name}: {err}");
        }
    }

    #[test]
    fn malformed_values_are_refused() {
        let key = key_file(&generate_key());
        let cases: &[(&str, &str, &str)] = &[
            ("PUBLIC_URL", "https://obsidian.example.org/mcp", "origin"),
            ("PUBLIC_URL", "ftp://x", "origin"),
            ("PUBLIC_URL", "nonsense", "not a URL"),
            ("COUCHDB_URL", "http://admin:pw@couch:5984", "credentials"),
            ("LAN_ALLOW", "10.0.0.0/33", "not a CIDR"),
            ("LAN_ALLOW", " , ", "at least one"),
            ("LAN_DENY", "gateway", "not a CIDR"),
            ("TRUSTED_PROXIES", "10.0.0.0/8,x", "not a CIDR"),
            ("LISTEN_ADDR", "8787", "LISTEN_ADDR"),
            ("LOG_FORMAT", "yaml", "LOG_FORMAT"),
            ("WRITE_TOOLS", "yes", "WRITE_TOOLS"),
        ];
        for (name, value, expect) in cases {
            let mut pairs = complete(&key);
            pairs.retain(|(k, _)| k != name);
            pairs.push((name, value.to_string()));
            let err = parse(&pairs).unwrap_err().to_string();
            assert!(err.contains(expect), "{name}={value}: {err}");
        }
    }

    #[test]
    fn the_key_must_be_32_bytes_of_base64() {
        for (contents, expect) in [
            (STANDARD.encode([1u8; 16]), "16 bytes, not 32"),
            ("not base64!".to_string(), "not base64"),
        ] {
            let key = key_file(&contents);
            let err = parse(&complete(&key)).unwrap_err().to_string();
            assert!(err.contains(expect), "{err}");
        }
        let mut pairs = complete(std::path::Path::new("/nonexistent/key"));
        pairs.push(("LOG_FORMAT", "json".into()));
        let err = parse(&pairs).unwrap_err().to_string();
        assert!(err.contains("cannot be read"), "{err}");
    }

    #[test]
    fn json_logs_and_listen_addr() {
        let key = key_file(&generate_key());
        let mut pairs = complete(&key);
        pairs.push(("LOG_FORMAT", "json".into()));
        pairs.push(("LISTEN_ADDR", "0.0.0.0:9000".into()));
        pairs.push(("WRITE_TOOLS", "on".into()));
        let c = parse(&pairs).unwrap();
        assert!(c.log_json);
        assert!(c.write_tools);
        assert_eq!(c.listen_addr.port(), 9000);
    }
}
