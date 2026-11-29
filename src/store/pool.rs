//! A tiny blocking connection pool for SQLite.
//!
//! In WAL mode many connections can read at the same time while SQLite itself serializes
//! writers, so the pool is simply "N identical connections, take one, give it back". Checking
//! out blocks (on a condvar) while all connections are in use; the store calls it from
//! `blocking()` so that never stalls an async worker.

use std::ops::{Deref, DerefMut};
use std::sync::{Condvar, Mutex};

use rusqlite::Connection;

pub struct Pool {
    idle: Mutex<Vec<Connection>>,
    returned: Condvar,
    size: usize,
}

impl Pool {
    /// Builds a pool from already configured connections (must not be empty).
    pub fn new(connections: Vec<Connection>) -> Self {
        assert!(
            !connections.is_empty(),
            "a pool needs at least one connection"
        );
        Self {
            size: connections.len(),
            idle: Mutex::new(connections),
            returned: Condvar::new(),
        }
    }

    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Takes a connection, waiting until one is free.
    pub fn get(&self) -> PooledConn<'_> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(conn) = idle.pop() {
                return PooledConn {
                    pool: self,
                    conn: Some(conn),
                };
            }
            idle = self.returned.wait(idle).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// A checked-out connection; goes back to the pool when dropped.
pub struct PooledConn<'a> {
    pool: &'a Pool,
    conn: Option<Connection>,
}

impl Deref for PooledConn<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.conn.as_ref().expect("connection present until drop")
    }
}

impl DerefMut for PooledConn<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("connection present until drop")
    }
}

impl Drop for PooledConn<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let mut idle = self.pool.idle.lock().unwrap_or_else(|e| e.into_inner());
            idle.push(conn);
            drop(idle);
            self.pool.returned.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    fn pool(n: usize) -> Pool {
        Pool::new(
            (0..n)
                .map(|_| Connection::open_in_memory().unwrap())
                .collect(),
        )
    }

    #[test]
    fn hands_out_up_to_size_connections_and_takes_them_back() {
        let p = pool(2);
        assert_eq!(p.size(), 2);
        let a = p.get();
        let b = p.get();
        drop(a);
        let c = p.get(); // the returned one
        drop(b);
        drop(c);
        assert_eq!(p.idle.lock().unwrap().len(), 2);
    }

    #[test]
    fn get_blocks_until_a_connection_is_returned() {
        let p = Arc::new(pool(1));
        let held = p.get();

        let waited = Arc::new(AtomicUsize::new(0));
        let handle = {
            let (p, waited) = (Arc::clone(&p), Arc::clone(&waited));
            std::thread::spawn(move || {
                let started = Instant::now();
                let _c = p.get(); // must wait for `held`
                waited.store(started.elapsed().as_millis() as usize, Ordering::SeqCst);
            })
        };

        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            waited.load(Ordering::SeqCst),
            0,
            "get() returned while the pool was empty"
        );
        drop(held);
        handle.join().unwrap();
        assert!(
            waited.load(Ordering::SeqCst) >= 150,
            "get() did not wait for the connection"
        );
    }

    #[test]
    fn a_panic_while_holding_a_connection_does_not_lose_it() {
        let p = Arc::new(pool(1));
        let p2 = Arc::clone(&p);
        let r = std::thread::spawn(move || {
            let _c = p2.get();
            panic!("boom");
        })
        .join();
        assert!(r.is_err());
        let _again = p.get(); // would hang forever if the connection had been leaked
    }
}
