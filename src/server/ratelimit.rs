//! Per-client rate limiting for login attempts, and the client-IP logic it depends on.
//!
//! * [`RateLimiter`] is a sliding-window log: "at most `max` events per `window` per key".
//! * [`client_ip`] decides which address counts as the client. The socket peer is used unless it
//!   is a *trusted proxy*; only then is `X-Forwarded-For` consulted, and it is read from the
//!   right (the entries appended by our own proxies), so a client cannot evade limits by
//!   sending a forged header.
//! * IPv6 clients are limited per /64, because a single subscriber normally controls a whole
//!   /64 and could otherwise rotate addresses for free.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use ipnet::IpNet;

/// A client identity for limiting purposes (IPv4 address or IPv6 /64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientKey {
    V4(Ipv4Addr),
    V6Prefix([u8; 8]),
}

impl ClientKey {
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                // an IPv4-mapped address (::ffff:a.b.c.d) is really an IPv4 client
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self::V4(v4);
                }
                let o = v6.octets();
                Self::V6Prefix([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]])
            }
        }
    }
}

/// Upper bound on tracked clients; beyond this the table is reset (an attacker with that many
/// distinct addresses cannot be limited per address anyway, and memory must stay bounded).
const MAX_TRACKED_KEYS: usize = 100_000;

pub struct RateLimiter {
    max: usize,
    window: Duration,
    hits: Mutex<HashMap<ClientKey, VecDeque<Instant>>>,
}

impl RateLimiter {
    #[must_use]
    pub fn new(max: usize, window: Duration) -> Self {
        Self {
            max,
            window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    fn live(window: Duration, now: Instant, q: &mut VecDeque<Instant>) {
        while q.front().is_some_and(|t| now.duration_since(*t) >= window) {
            q.pop_front();
        }
    }

    /// `Ok` if the key is under its limit, otherwise `Err(time until a slot frees up)`.
    /// Does not record anything.
    pub fn check(&self, key: ClientKey, now: Instant) -> Result<(), Duration> {
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let Some(q) = hits.get_mut(&key) else {
            return Ok(());
        };
        Self::live(self.window, now, q);
        if q.len() >= self.max {
            let oldest = *q.front().expect("non-empty when at the limit");
            return Err(self.window.saturating_sub(now.duration_since(oldest)));
        }
        Ok(())
    }

    /// Records one event for the key (always, even if over the limit).
    pub fn record(&self, key: ClientKey, now: Instant) {
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if hits.len() >= MAX_TRACKED_KEYS && !hits.contains_key(&key) {
            let window = self.window;
            hits.retain(|_, q| {
                Self::live(window, now, q);
                !q.is_empty()
            });
            if hits.len() >= MAX_TRACKED_KEYS {
                hits.clear();
            }
        }
        let q = hits.entry(key).or_default();
        Self::live(self.window, now, q);
        q.push_back(now);
        // never keep more than `max` timestamps per key
        while q.len() > self.max {
            q.pop_front();
        }
    }

    /// Records the event only if the key is under its limit (one atomic step).
    pub fn check_and_record(&self, key: ClientKey, now: Instant) -> Result<(), Duration> {
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if hits.len() >= MAX_TRACKED_KEYS && !hits.contains_key(&key) {
            hits.clear();
        }
        let q = hits.entry(key).or_default();
        Self::live(self.window, now, q);
        if q.len() >= self.max {
            let oldest = *q.front().expect("non-empty when at the limit");
            return Err(self.window.saturating_sub(now.duration_since(oldest)));
        }
        q.push_back(now);
        Ok(())
    }

    /// Drops keys whose events have all expired. Returns how many keys were removed.
    pub fn purge(&self, now: Instant) -> usize {
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let before = hits.len();
        let window = self.window;
        hits.retain(|_, q| {
            Self::live(window, now, q);
            !q.is_empty()
        });
        before - hits.len()
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.hits.lock().unwrap().len()
    }
}

/// The limits applied to password logins.
pub struct LoginLimits {
    /// Every attempt counts (bounds the CPU spent on password hashing per client).
    pub attempts: RateLimiter,
    /// Only failed attempts count (slows password guessing and credential stuffing).
    pub failures: RateLimiter,
}

impl LoginLimits {
    /// Builds the limiters from the configured limits.
    #[must_use]
    pub fn from_limits(limits: &crate::config::Limits) -> Self {
        Self {
            attempts: RateLimiter::new(limits.login_attempts_per_minute, Duration::from_secs(60)),
            failures: RateLimiter::new(
                limits.login_failures_per_window,
                Duration::from_secs(limits.login_failure_window_minutes * 60),
            ),
        }
    }

    pub fn purge(&self, now: Instant) -> usize {
        self.attempts.purge(now) + self.failures.purge(now)
    }
}

/// Limits on the number of requests one client address may make to the API and git.
pub struct RequestLimits {
    /// Requests without credentials (visitors, scrapers).
    pub anonymous: RateLimiter,
    /// All requests, with or without credentials.
    pub total: RateLimiter,
}

impl RequestLimits {
    #[must_use]
    pub fn from_limits(limits: &crate::config::Limits) -> Self {
        let minute = Duration::from_secs(60);
        Self {
            anonymous: RateLimiter::new(limits.anonymous_requests_per_minute, minute),
            total: RateLimiter::new(limits.requests_per_minute, minute),
        }
    }

    pub fn purge(&self, now: Instant) -> usize {
        self.anonymous.purge(now) + self.total.purge(now)
    }
}

/// Limits on creating accounts through sign-up.
pub struct SignupLimits {
    /// Per client address, per hour. Every attempt counts, valid or not, so that the CPU spent on
    /// password hashing and the database writes stay bounded.
    pub per_client: RateLimiter,
    /// The whole server, per day (`None`: no cap).
    pub per_day: Option<RateLimiter>,
}

impl SignupLimits {
    #[must_use]
    pub fn from_limits(limits: &crate::config::Limits) -> Self {
        Self {
            per_client: RateLimiter::new(
                limits.signups_per_hour_per_client,
                Duration::from_secs(3600),
            ),
            per_day: (limits.signups_per_day > 0)
                .then(|| RateLimiter::new(limits.signups_per_day, Duration::from_secs(24 * 3600))),
        }
    }

    pub fn purge(&self, now: Instant) -> usize {
        self.per_client.purge(now) + self.per_day.as_ref().map_or(0, |d| d.purge(now))
    }
}

/// Determines the client address.
///
/// The socket peer is the client unless it is a trusted proxy. For a trusted peer the
/// `X-Forwarded-For` list is read right to left, skipping addresses of trusted proxies; the first
/// address that is not a trusted proxy is the client. A missing or unparsable header falls back
/// to the peer.
#[must_use]
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|net| net.contains(ip));
    let peer_ip = peer.ip();
    if !is_trusted(&peer_ip) {
        return peer_ip;
    }

    let mut candidate = peer_ip;
    for value in headers.get_all("x-forwarded-for") {
        let Ok(text) = value.to_str() else {
            return peer_ip;
        };
        // entries from several header lines are concatenated in order
        let entries: Vec<&str> = text.split(',').map(str::trim).collect();
        for entry in entries.iter().rev() {
            match entry.parse::<IpAddr>() {
                Ok(ip) if is_trusted(&ip) => candidate = ip,
                Ok(ip) => return ip,
                Err(_) => return peer_ip, // garbage: do not guess
            }
        }
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> ClientKey {
        ClientKey::V4(Ipv4Addr::new(10, 0, 0, n))
    }

    fn sock(ip: &str) -> SocketAddr {
        format!("{ip}:1234").parse().unwrap()
    }

    fn headers(xff: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|n| n.parse().unwrap()).collect()
    }

    // ---- limiter ----

    #[test]
    fn allows_up_to_max_then_blocks_with_a_sensible_retry_after() {
        let rl = RateLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        for i in 0..3 {
            assert!(
                rl.check_and_record(key(1), t0 + Duration::from_secs(i))
                    .is_ok()
            );
        }
        let wait = rl
            .check_and_record(key(1), t0 + Duration::from_secs(10))
            .expect_err("4th attempt in the window must be refused");
        // the oldest event (t0) expires at t0+60, so ~50 s from now
        assert!((49..=50).contains(&wait.as_secs()), "{wait:?}");
        assert!(rl.check(key(1), t0 + Duration::from_secs(10)).is_err());
    }

    #[test]
    fn slots_free_up_as_the_window_slides() {
        let rl = RateLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        rl.check_and_record(key(1), t0).unwrap();
        rl.check_and_record(key(1), t0 + Duration::from_secs(30))
            .unwrap();
        assert!(
            rl.check_and_record(key(1), t0 + Duration::from_secs(59))
                .is_err()
        );
        // the first event has expired, the second has not
        assert!(
            rl.check_and_record(key(1), t0 + Duration::from_secs(61))
                .is_ok()
        );
        assert!(
            rl.check_and_record(key(1), t0 + Duration::from_secs(62))
                .is_err()
        );
    }

    #[test]
    fn keys_are_independent() {
        let rl = RateLimiter::new(1, Duration::from_secs(60));
        let t = Instant::now();
        assert!(rl.check_and_record(key(1), t).is_ok());
        assert!(rl.check_and_record(key(1), t).is_err());
        assert!(rl.check_and_record(key(2), t).is_ok());
    }

    #[test]
    fn refused_attempts_do_not_extend_the_block() {
        let rl = RateLimiter::new(1, Duration::from_secs(60));
        let t0 = Instant::now();
        rl.check_and_record(key(1), t0).unwrap();
        for s in 1..50 {
            assert!(
                rl.check_and_record(key(1), t0 + Duration::from_secs(s))
                    .is_err()
            );
        }
        assert!(
            rl.check_and_record(key(1), t0 + Duration::from_secs(61))
                .is_ok()
        );
    }

    #[test]
    fn record_and_check_work_separately_for_failure_counting() {
        let rl = RateLimiter::new(2, Duration::from_secs(900));
        let t = Instant::now();
        assert!(rl.check(key(1), t).is_ok());
        rl.record(key(1), t);
        assert!(rl.check(key(1), t).is_ok());
        rl.record(key(1), t);
        assert!(rl.check(key(1), t).is_err());
        // recording past the limit keeps the memory per key bounded
        for _ in 0..1000 {
            rl.record(key(1), t);
        }
        assert!(rl.hits.lock().unwrap()[&key(1)].len() <= 2);
    }

    #[test]
    fn purge_removes_only_fully_expired_keys() {
        let rl = RateLimiter::new(5, Duration::from_secs(60));
        let t0 = Instant::now();
        rl.record(key(1), t0);
        rl.record(key(2), t0 + Duration::from_secs(50));
        assert_eq!(rl.tracked(), 2);
        assert_eq!(rl.purge(t0 + Duration::from_secs(70)), 1);
        assert_eq!(rl.tracked(), 1);
        assert_eq!(rl.purge(t0 + Duration::from_secs(200)), 1);
        assert_eq!(rl.tracked(), 0);
    }

    #[test]
    fn ipv6_clients_share_a_limit_per_slash_64() {
        let a = ClientKey::from_ip("2001:db8:1:2::1".parse().unwrap());
        let b = ClientKey::from_ip("2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap());
        let other_prefix = ClientKey::from_ip("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(a, b, "same /64 must be one client");
        assert_ne!(a, other_prefix);
        // an IPv4-mapped IPv6 address is treated as the IPv4 client
        assert_eq!(
            ClientKey::from_ip("::ffff:10.0.0.7".parse().unwrap()),
            ClientKey::V4(Ipv4Addr::new(10, 0, 0, 7))
        );
    }

    #[test]
    fn the_table_stays_bounded() {
        let rl = RateLimiter::new(1, Duration::from_secs(3600));
        let t = Instant::now();
        for i in 0..(MAX_TRACKED_KEYS as u32 + 10) {
            rl.record(ClientKey::V4(Ipv4Addr::from(i)), t);
        }
        assert!(rl.tracked() <= MAX_TRACKED_KEYS, "{}", rl.tracked());
    }

    // ---- client_ip ----

    #[test]
    fn without_trusted_proxies_the_socket_peer_is_the_client_whatever_the_header_says() {
        let ip = client_ip(sock("203.0.113.9"), &headers(&["1.2.3.4"]), &[]);
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn an_untrusted_peer_cannot_spoof_via_the_header() {
        let trusted = nets(&["10.0.0.0/8"]);
        let ip = client_ip(sock("203.0.113.9"), &headers(&["1.2.3.4"]), &trusted);
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn a_trusted_proxy_reports_the_client_it_saw() {
        let trusted = nets(&["10.0.0.0/8"]);
        let ip = client_ip(sock("10.0.0.5"), &headers(&["198.51.100.7"]), &trusted);
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn forged_leading_entries_are_ignored_the_rightmost_untrusted_wins() {
        // the client sent "X-Forwarded-For: 9.9.9.9"; our proxy appended the address it saw
        let trusted = nets(&["10.0.0.0/8"]);
        let ip = client_ip(
            sock("10.0.0.5"),
            &headers(&["9.9.9.9, 198.51.100.7"]),
            &trusted,
        );
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn chains_of_trusted_proxies_are_skipped() {
        let trusted = nets(&["10.0.0.0/8"]);
        let ip = client_ip(
            sock("10.0.0.5"),
            &headers(&["198.51.100.7, 10.1.1.1, 10.2.2.2"]),
            &trusted,
        );
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
        // several header lines are one list, in order
        let ip = client_ip(
            sock("10.0.0.5"),
            &headers(&["198.51.100.7", "10.1.1.1"]),
            &trusted,
        );
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn missing_or_garbage_headers_fall_back_to_the_peer() {
        let trusted = nets(&["10.0.0.0/8"]);
        let peer = "10.0.0.5".parse::<IpAddr>().unwrap();
        assert_eq!(client_ip(sock("10.0.0.5"), &headers(&[]), &trusted), peer);
        assert_eq!(
            client_ip(sock("10.0.0.5"), &headers(&["not-an-ip"]), &trusted),
            peer
        );
        assert_eq!(
            client_ip(sock("10.0.0.5"), &headers(&["1.2.3.4, junk"]), &trusted),
            peer
        );
        // only trusted addresses in the list: nothing better than the outermost one
        assert_eq!(
            client_ip(sock("10.0.0.5"), &headers(&["10.9.9.9"]), &trusted),
            "10.9.9.9".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn works_for_ipv6_proxies_and_clients() {
        let trusted = nets(&["fd00::/8"]);
        let ip = client_ip(sock("[fd00::1]"), &headers(&["2001:db8::5"]), &trusted);
        assert_eq!(ip, "2001:db8::5".parse::<IpAddr>().unwrap());
    }
}
