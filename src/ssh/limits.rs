//! Per-client connection accounting for the SSH server.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::server::ratelimit::ClientKey;

/// Counts the connections each client address currently holds open and refuses more than `max`.
pub struct ConnectionTracker {
    counts: Mutex<HashMap<ClientKey, usize>>,
    max: usize,
}

impl ConnectionTracker {
    #[must_use]
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(HashMap::new()),
            max,
        })
    }

    /// Reserves a slot for `key`, or `None` if it already holds `max` connections.
    /// The slot is released when the returned guard is dropped.
    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, key: ClientKey) -> Option<ConnectionGuard> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let n = counts.entry(key).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(ConnectionGuard {
            tracker: Arc::clone(self),
            key,
        })
    }

    #[cfg(test)]
    fn open(&self, key: ClientKey) -> usize {
        self.counts.lock().unwrap().get(&key).copied().unwrap_or(0)
    }

    #[cfg(test)]
    fn tracked_clients(&self) -> usize {
        self.counts.lock().unwrap().len()
    }
}

pub struct ConnectionGuard {
    tracker: Arc<ConnectionTracker>,
    key: ClientKey,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut counts = self
            .tracker
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(n) = counts.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&self.key); // the table must not grow with every address ever seen
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(n: u8) -> ClientKey {
        ClientKey::V4(Ipv4Addr::new(10, 0, 0, n))
    }

    #[test]
    fn allows_up_to_the_maximum_then_refuses() {
        let t = ConnectionTracker::new(2);
        let a = t.try_acquire(key(1)).expect("1st");
        let b = t.try_acquire(key(1)).expect("2nd");
        assert!(t.try_acquire(key(1)).is_none(), "3rd must be refused");
        assert_eq!(t.open(key(1)), 2);
        drop((a, b));
    }

    #[test]
    fn releasing_a_connection_frees_a_slot_and_the_table_empties() {
        let t = ConnectionTracker::new(1);
        let a = t.try_acquire(key(1)).unwrap();
        assert!(t.try_acquire(key(1)).is_none());
        drop(a);
        assert_eq!(t.open(key(1)), 0);
        assert_eq!(
            t.tracked_clients(),
            0,
            "idle clients must not stay in the table"
        );
        let b = t.try_acquire(key(1)).expect("slot is free again");
        drop(b);
    }

    #[test]
    fn clients_are_independent() {
        let t = ConnectionTracker::new(1);
        let _a = t.try_acquire(key(1)).unwrap();
        assert!(t.try_acquire(key(1)).is_none());
        assert!(
            t.try_acquire(key(2)).is_some(),
            "another address is not affected"
        );
    }

    #[test]
    fn a_panicking_holder_still_releases_its_slot() {
        let t = ConnectionTracker::new(1);
        let t2 = Arc::clone(&t);
        let r = std::thread::spawn(move || {
            let _guard = t2.try_acquire(key(1)).unwrap();
            panic!("boom");
        })
        .join();
        assert!(r.is_err());
        assert!(t.try_acquire(key(1)).is_some());
    }
}
