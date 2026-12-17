//! The failed-login limit: per client address, with a global ceiling behind
//! it. Only `VerifyError::Rejected` counts.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use crate::{RATE_GLOBAL_MAX_FAILURES, RATE_LOCKOUT, RATE_MAX_FAILURES, RATE_WINDOW};

/// Most client addresses tracked at once. Past this, the address idle the
/// longest (preferring ones not locked out) is forgotten; the global ceiling
/// still counts its failures.
pub(crate) const MAX_TRACKED_ADDRESSES: usize = 1024;

#[derive(Default)]
struct Slot {
    failures: VecDeque<u64>,
    locked_until: u64,
    last: u64,
}

impl Slot {
    fn locked(&self, now: u64) -> bool {
        now < self.locked_until
    }

    /// Records a failure; true when it started a lockout.
    fn fail(&mut self, now: u64, max: usize) -> bool {
        while self.failures.front().is_some_and(|&t| t + RATE_WINDOW <= now) {
            self.failures.pop_front();
        }
        self.failures.push_back(now);
        self.last = now;
        if self.failures.len() >= max {
            self.locked_until = now + RATE_LOCKOUT;
            self.failures.clear();
            return true;
        }
        false
    }

    fn idle(&self, now: u64) -> bool {
        !self.locked(now) && self.last + RATE_WINDOW <= now
    }
}

#[derive(Default)]
pub(crate) struct Limiter {
    per_address: HashMap<IpAddr, Slot>,
    global: Slot,
}

impl Limiter {
    pub(crate) fn locked(&self, ip: IpAddr, now: u64) -> bool {
        self.global.locked(now) || self.per_address.get(&ip).is_some_and(|s| s.locked(now))
    }

    pub(crate) fn fail(&mut self, ip: IpAddr, now: u64) {
        if self.global.fail(now, RATE_GLOBAL_MAX_FAILURES) {
            tracing::warn!("too many failed vault logins overall; refusing all logins for {RATE_LOCKOUT} s");
        }
        if !self.per_address.contains_key(&ip) && self.per_address.len() >= MAX_TRACKED_ADDRESSES {
            self.per_address.retain(|_, s| !s.idle(now));
            if self.per_address.len() >= MAX_TRACKED_ADDRESSES {
                if let Some(oldest) = self.per_address.iter().min_by_key(|(_, s)| (s.locked(now), s.last)).map(|(ip, _)| *ip) {
                    self.per_address.remove(&oldest);
                }
            }
        }
        if self.per_address.entry(ip).or_default().fail(now, RATE_MAX_FAILURES) {
            tracing::warn!(client = %ip, "too many failed vault logins; refusing this address for {RATE_LOCKOUT} s");
        }
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.per_address.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + n))
    }

    #[test]
    fn per_address_and_global() {
        let mut l = Limiter::default();
        for _ in 0..RATE_MAX_FAILURES {
            l.fail(ip(1), 0);
        }
        assert!(l.locked(ip(1), 0));
        assert!(!l.locked(ip(2), 0));
        assert!(!l.locked(ip(1), RATE_LOCKOUT));
    }

    #[test]
    fn table_is_bounded() {
        let mut l = Limiter::default();
        for n in 0..(MAX_TRACKED_ADDRESSES as u32 + 100) {
            l.fail(ip(n), u64::from(n) * 10_000);
        }
        assert!(l.tracked() <= MAX_TRACKED_ADDRESSES);
        // A locked address is not the one forgotten while idle ones remain.
        let mut l = Limiter::default();
        for _ in 0..RATE_MAX_FAILURES {
            l.fail(ip(0), 0);
        }
        for n in 1..(MAX_TRACKED_ADDRESSES as u32 + 10) {
            l.fail(ip(n), 1);
        }
        assert!(l.tracked() <= MAX_TRACKED_ADDRESSES);
        assert!(l.locked(ip(0), 2));
    }
}
