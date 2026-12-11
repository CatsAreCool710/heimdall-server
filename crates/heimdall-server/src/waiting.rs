//! What waits a few minutes between two requests, such as a login between
//! its steps or a passkey ceremony, under a random id. Bounded, so a flood
//! of half-done ones cannot fill memory, and swept as it is used.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

pub struct Waiting<T> {
    /// How long each waits.
    ttl: Duration,
    /// Most at once.
    most: usize,
    inner: Mutex<Inner<T>>,
}

struct Inner<T> {
    items: HashMap<String, (Instant, T)>,
    swept: Instant,
}

impl<T> Waiting<T> {
    pub fn new(ttl: Duration, most: usize) -> Self {
        Waiting {
            ttl,
            most,
            inner: Mutex::new(Inner {
                items: HashMap::new(),
                swept: Instant::now(),
            }),
        }
    }

    /// Keeps `item` under a new random id; `None` if too many wait.
    pub fn put(&self, item: T) -> Option<String> {
        let id = crate::db::new_secret();
        self.put_as(&id, item).then_some(id)
    }

    /// Keeps `item` under a key of the caller's own (such as one per
    /// connection), replacing any there. False if too many wait.
    pub fn put_as(&self, key: &str, item: T) -> bool {
        let mut inner = self.inner.lock();
        // Swept now and then, and when full.
        if inner.swept.elapsed() >= self.ttl || inner.items.len() >= self.most {
            let ttl = self.ttl;
            inner.items.retain(|_, (at, _)| at.elapsed() < ttl);
            inner.swept = Instant::now();
        }
        if inner.items.len() >= self.most && !inner.items.contains_key(key) {
            return false;
        }
        inner.items.insert(key.to_string(), (Instant::now(), item));
        true
    }

    /// Takes what waits under `id`, if it has not expired.
    pub fn take(&self, id: &str) -> Option<T> {
        let (at, item) = self.inner.lock().items.remove(id)?;
        (at.elapsed() < self.ttl).then_some(item)
    }

    /// Looks at what waits under `id`, if it has not expired.
    pub fn peek<R>(&self, id: &str, look: impl FnOnce(&T) -> R) -> Option<R> {
        let inner = self.inner.lock();
        let (at, item) = inner.items.get(id)?;
        (at.elapsed() < self.ttl).then(|| look(item))
    }

    /// Forgets what has expired.
    pub fn tidy(&self) {
        let mut inner = self.inner.lock();
        let ttl = self.ttl;
        inner.items.retain(|_, (at, _)| at.elapsed() < ttl);
        inner.swept = Instant::now();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().items.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_are_taken_once_and_bounded() {
        let waiting = Waiting::new(Duration::from_secs(60), 2);
        let a = waiting.put("a").unwrap();
        assert_eq!(waiting.peek(&a, |s| s.len()), Some(1));
        let b = waiting.put("b").unwrap();
        assert!(waiting.put("c").is_none(), "full");
        assert!(waiting.put_as(&b, "b again"), "replacing is not adding");
        assert_eq!(waiting.take(&a), Some("a"));
        assert_eq!(waiting.take(&a), None, "only once");
        assert_eq!(waiting.take("made up"), None);
        assert!(waiting.put("c").is_some());
    }

    #[test]
    fn expired_items_are_swept() {
        let waiting = Waiting::new(Duration::ZERO, 10);
        let a = waiting.put(1).unwrap();
        assert_eq!(waiting.take(&a), None, "expired");
        waiting.put(2);
        waiting.put(3);
        // Each put swept what had expired.
        assert_eq!(waiting.len(), 1);
        waiting.tidy();
        assert_eq!(waiting.len(), 0);
    }
}
