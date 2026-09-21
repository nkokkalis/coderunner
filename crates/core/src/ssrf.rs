//! SSRF policy for the `http.fetch` capability broker: which resolved IPs
//! scripts are allowed to talk to. Pure logic — the broker (server crate,
//! which owns the actual resolver/reqwest client) resolves DNS itself and
//! calls `pick_safe_ip` on the result, then connects to that literal IP so
//! there's no gap between check and connect for DNS-rebinding to exploit.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SsrfError {
    #[error("scheme {0:?} is not allowed; only http/https")]
    SchemeNotAllowed(String),
    #[error("host {0:?} is denied by policy")]
    HostDenied(String),
    #[error("host {0:?} is not on the allowlist")]
    HostNotAllowed(String),
    #[error("no safe IP address among resolved candidates")]
    NoSafeAddress,
}

pub fn validate_scheme(scheme: &str) -> Result<(), SsrfError> {
    match scheme {
        "http" | "https" => Ok(()),
        other => Err(SsrfError::SchemeNotAllowed(other.to_string())),
    }
}

/// Per-tenant host policy. `deny` always wins; if `allow` is `Some`, the
/// host must additionally be on it (default-deny allowlisting).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HostPolicy {
    pub allow: Option<Vec<String>>,
    pub deny: Vec<String>,
}

impl HostPolicy {
    pub fn check_host(&self, host: &str) -> Result<(), SsrfError> {
        let host = host.to_ascii_lowercase();
        if self.deny.iter().any(|d| host_matches(&host, d)) {
            return Err(SsrfError::HostDenied(host));
        }
        if let Some(allow) = &self.allow {
            if !allow.iter().any(|a| host_matches(&host, a)) {
                return Err(SsrfError::HostNotAllowed(host));
            }
        }
        Ok(())
    }
}

/// `pattern` matches `host` exactly, or as a suffix when prefixed with `*.`.
fn host_matches(host: &str, pattern: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
        None => host == pattern,
    }
}

/// True if `ip` must never be connected to from the capability broker:
/// loopback, private, link-local (this is what blocks the cloud metadata
/// endpoint 169.254.169.254), unique-local, multicast, unspecified, and
/// IPv4-mapped/compatible IPv6 wrapping any of the above.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local() // covers 169.254.0.0/16, i.e. cloud metadata
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        // 100.64.0.0/10 carrier-grade NAT, commonly used for cluster-internal ranges
        || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]))
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    // fc00::/7 unique local
    if (ip.segments()[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 link-local
    if (ip.segments()[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_v4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_blocked_v4(v4);
    }
    false
}

/// Choose the first resolved candidate that is safe to connect to.
/// Deliberately does *not* fall back past a blocked entry silently past
/// the caller's back — it just skips blocked candidates and returns the
/// first safe one, or an error if none exist.
pub fn pick_safe_ip(candidates: &[IpAddr]) -> Result<IpAddr, SsrfError> {
    candidates
        .iter()
        .copied()
        .find(|ip| !is_blocked_ip(*ip))
        .ok_or(SsrfError::NoSafeAddress)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_cloud_metadata_ip() {
        assert!(is_blocked_ip("169.254.169.254".parse().unwrap()));
    }

    #[test]
    fn blocks_loopback_v4_and_v6() {
        assert!(is_blocked_ip("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("::1".parse().unwrap()));
    }

    #[test]
    fn blocks_private_ranges() {
        for ip in ["10.0.0.1", "172.16.5.5", "192.168.1.1", "100.64.0.1"] {
            assert!(is_blocked_ip(ip.parse().unwrap()), "{ip} should be blocked");
        }
    }

    #[test]
    fn blocks_unique_local_v6() {
        assert!(is_blocked_ip("fd00::1".parse().unwrap()));
    }

    #[test]
    fn blocks_ipv4_mapped_private() {
        assert!(is_blocked_ip("::ffff:10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn allows_public_addresses() {
        assert!(!is_blocked_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_blocked_ip("2001:4860:4860::8888".parse().unwrap()));
    }

    #[test]
    fn pick_safe_ip_skips_blocked_candidates() {
        let candidates: Vec<IpAddr> = vec![
            "169.254.169.254".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
        ];
        assert_eq!(
            pick_safe_ip(&candidates).unwrap(),
            "8.8.8.8".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn pick_safe_ip_errors_when_all_blocked() {
        let candidates: Vec<IpAddr> =
            vec!["127.0.0.1".parse().unwrap(), "10.0.0.1".parse().unwrap()];
        assert_eq!(pick_safe_ip(&candidates), Err(SsrfError::NoSafeAddress));
    }

    #[test]
    fn scheme_rejects_non_http() {
        assert!(validate_scheme("file").is_err());
        assert!(validate_scheme("gopher").is_err());
        assert!(validate_scheme("http").is_ok());
        assert!(validate_scheme("https").is_ok());
    }

    #[test]
    fn host_policy_deny_wins_over_allow() {
        let policy = HostPolicy {
            allow: Some(vec!["*.example.com".into()]),
            deny: vec!["evil.example.com".into()],
        };
        assert!(policy.check_host("api.example.com").is_ok());
        assert!(policy.check_host("evil.example.com").is_err());
        assert!(policy.check_host("other.com").is_err());
    }

    #[test]
    fn host_policy_default_allows_anything_not_denied() {
        let policy = HostPolicy {
            allow: None,
            deny: vec!["*.internal.corp".into()],
        };
        assert!(policy.check_host("public-api.com").is_ok());
        assert!(policy.check_host("db.internal.corp").is_err());
    }
}
