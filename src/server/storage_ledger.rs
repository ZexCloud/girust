//! Keeps concurrent writes from overshooting a namespace's storage limit.
//!
//! The limit is compared with the sizes recorded in the database, but a push or an LFS upload
//! only shows up there once it has finished. Two requests that both start while there is room
//! would therefore both be let in. Two mechanisms close that gap, for a namespace that has a
//! limit (namespaces without one are never touched):
//!
//! * **LFS uploads** know their size up front (`Content-Length`, verified while streaming), so
//!   the bytes are *reserved* before the body is read and released after the object record is
//!   written. Reserving and checking happen under one lock.
//! * **Git pushes** do not know their size until they have finished, so pushes to the same
//!   limited namespace take turns: [`StorageLedger::lock_push`] is held from the limit check
//!   until the new repository size has been recorded, so the next push sees it.
//!
//! This is in-process state. It is correct for the single server process girust runs as; several
//! processes sharing one database would need the same thing done in the database.
//!
//! What remains: a single push can still overshoot by its own size (the limit is checked before
//! it starts; the next push is refused), and a push and an LFS upload running at the same time
//! only see each other once one has been recorded.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::store::Store;

#[derive(Default)]
pub struct StorageLedger {
    /// Bytes reserved by in-flight LFS uploads, per namespace id.
    reserved: Mutex<HashMap<String, i64>>,
    /// Serialises "read usage, compare, reserve" so two reservations cannot both see the room.
    gate: AsyncMutex<()>,
    /// One lock per limited namespace, for pushes.
    pushes: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

/// Bytes held for an in-flight upload; released when dropped.
pub struct Reservation {
    ledger: Arc<StorageLedger>,
    namespace_id: String,
    bytes: i64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut map = self
            .ledger
            .reserved
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(v) = map.get_mut(&self.namespace_id) {
            *v -= self.bytes;
            if *v <= 0 {
                map.remove(&self.namespace_id);
            }
        }
    }
}

/// Held for the duration of a push to a limited namespace.
pub struct PushGuard(#[allow(dead_code)] Option<OwnedMutexGuard<()>>);

pub enum ReserveError {
    /// The object does not fit in what is left of the limit.
    Full,
    /// Usage could not be read.
    Lookup(crate::error::Error),
}

impl StorageLedger {
    /// Bytes currently reserved in a namespace.
    pub fn reserved(&self, namespace_id: &str) -> i64 {
        let map = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
        map.get(namespace_id).copied().unwrap_or(0)
    }

    /// Reserves `size` bytes if they fit under `limit`.
    ///
    /// The reservation is read *before* usage. A concurrent upload releases only after its
    /// record is written, so every upload is counted at least once (possibly twice, briefly, which
    /// is harmless) and never zero times.
    pub async fn reserve(
        self: &Arc<Self>,
        store: &dyn Store,
        namespace_id: &str,
        limit: i64,
        size: i64,
    ) -> Result<Reservation, ReserveError> {
        let _gate = self.gate.lock().await;
        let reserved = self.reserved(namespace_id);
        let used = store
            .namespace_storage_used(namespace_id)
            .await
            .map_err(ReserveError::Lookup)?;
        if used.saturating_add(reserved).saturating_add(size) > limit {
            return Err(ReserveError::Full);
        }
        let mut map = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(namespace_id.to_string()).or_insert(0) += size;
        Ok(Reservation {
            ledger: Arc::clone(self),
            namespace_id: namespace_id.to_string(),
            bytes: size,
        })
    }

    /// Waits for this namespace's turn to push. A namespace without a limit is never serialised.
    pub async fn lock_push(&self, namespace_id: &str, has_limit: bool) -> PushGuard {
        if !has_limit {
            return PushGuard(None);
        }
        let lock = {
            let mut map = self.pushes.lock().unwrap_or_else(|e| e.into_inner());
            // forget locks nobody holds or waits on, so the map cannot grow without bound
            map.retain(|_, l| Arc::strong_count(l) > 1);
            Arc::clone(
                map.entry(namespace_id.to_string())
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            )
        };
        PushGuard(Some(lock.lock_owned().await))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn pushes_to_one_namespace_take_turns_but_others_do_not_wait() {
        let l = Arc::new(StorageLedger::default());
        let first = l.lock_push("ns", true).await;
        // the same namespace has to wait...
        let l2 = Arc::clone(&l);
        let second = tokio::spawn(async move { l2.lock_push("ns", true).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "must wait for the first push");
        // ...a different one and an unlimited one do not
        let _other = tokio::time::timeout(Duration::from_millis(200), l.lock_push("other", true))
            .await
            .expect("another namespace is independent");
        let _unlimited = tokio::time::timeout(Duration::from_millis(200), l.lock_push("ns", false))
            .await
            .expect("unlimited namespaces are never serialised");
        drop(first);
        tokio::time::timeout(Duration::from_secs(2), second)
            .await
            .expect("released")
            .unwrap();
    }

    #[test]
    fn reservations_add_up_and_release_on_drop() {
        let l = Arc::new(StorageLedger::default());
        let mk = |n: i64| Reservation {
            ledger: Arc::clone(&l),
            namespace_id: "ns".into(),
            bytes: n,
        };
        {
            let mut m = l.reserved.lock().unwrap();
            *m.entry("ns".into()).or_insert(0) += 30;
        }
        let a = mk(10);
        let b = mk(20);
        assert_eq!(l.reserved("ns"), 30);
        drop(a);
        assert_eq!(l.reserved("ns"), 20);
        drop(b);
        assert_eq!(l.reserved("ns"), 0);
        assert!(l.reserved.lock().unwrap().is_empty());
    }
}
