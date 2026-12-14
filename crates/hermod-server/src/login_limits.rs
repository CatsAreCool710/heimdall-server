//! How often one client address may try to log in or sign up, over the
//! WebSocket, QUIC and the web pages alike.

use std::num::NonZeroU32;

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};

/// Log-in and sign-up attempts allowed per client address.
pub struct Limits {
    forms: DefaultKeyedRateLimiter<String>,
    /// Per IPv6 /48, a site's usual allocation, so one with thousands of
    /// /64s to pick from cannot multiply the limit above.
    sites: DefaultKeyedRateLimiter<String>,
}

impl Default for Limits {
    fn default() -> Self {
        // A burst of 10, then one every 6 seconds.
        let quota = Quota::per_minute(NonZeroU32::new(10).unwrap());
        // A burst of 30, then one every 2 seconds, for a whole site.
        let site = Quota::per_minute(NonZeroU32::new(30).unwrap());
        Limits {
            forms: RateLimiter::keyed(quota),
            sites: RateLimiter::keyed(site),
        }
    }
}

impl Limits {
    /// Counts one attempt from `addr`; false when it is over the limit.
    pub fn allow(&self, addr: &str) -> bool {
        // The narrower limit first: a refusal there uses up nothing else.
        self.forms.check_key(&limit_key(addr)).is_ok()
            && site_key(addr).is_none_or(|site| self.sites.check_key(&site).is_ok())
    }

    /// Forgets addresses that have not tried for a while.
    pub fn tidy(&self) {
        self.forms.retain_recent();
        self.sites.retain_recent();
    }
}

/// The IPv6 /48 an address is in; None for IPv4.
fn site_key(addr: &str) -> Option<String> {
    match addr.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none() => {
            ipnet::Ipv6Net::new(v6, 48)
                .ok()
                .map(|net| net.trunc().to_string())
        }
        _ => None,
    }
}

/// Whose attempts an address counts toward. One IPv6 host usually has a
/// whole /64 to pick addresses from, so those count as one.
pub(crate) fn limit_key(addr: &str) -> String {
    match addr.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => ipnet::Ipv6Net::new(v6, 64)
                .map(|net| net.trunc().to_string())
                .unwrap_or_else(|_| v6.to_string()),
        },
        Ok(ip) => ip.to_string(),
        Err(_) => addr.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ipv6_host_counts_as_its_64() {
        assert_eq!(
            limit_key("2001:db8:1:2:aaaa::1"),
            limit_key("2001:db8:1:2:bbbb::9")
        );
        assert_ne!(limit_key("2001:db8:1:2::1"), limit_key("2001:db8:1:3::1"));
        assert_eq!(limit_key("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(limit_key("192.0.2.7"), "192.0.2.7");
    }

    #[test]
    fn an_ipv6_site_is_limited_as_a_whole() {
        let limits = Limits::default();
        // Each /64 has its own limit, but the /48 runs out first.
        let allowed = (0..100)
            .filter(|i| limits.allow(&format!("2001:db8:1:{i:x}::1")))
            .count();
        assert_eq!(allowed, 30);
        assert!(limits.allow("2001:db8:2::1"), "another site");
        assert!(site_key("192.0.2.7").is_none());
        assert!(site_key("::ffff:192.0.2.7").is_none());
    }
}
