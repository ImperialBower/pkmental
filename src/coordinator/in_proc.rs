//! In-process coordinator: one shared append-only log, per-reader cursors.

use std::cell::RefCell;
use std::rc::Rc;

use super::Coordinator;
use crate::event::{GENESIS, Hash, SignedEvent};

/// Errors from the in-process coordinator.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InProcError {
    /// The event's `prev_hash` did not match the current head — a broken chain.
    #[error("event does not chain onto the current head")]
    BrokenChain,
}

/// One shared, totally-ordered, hash-linked log with per-reader cursors.
///
/// Every node holds an `InProcCoordinator` over the *same* underlying log
/// (created via [`subscribe`](InProcCoordinator::subscribe)); each keeps its own
/// read cursor, so all nodes replay the identical ordered sequence — the
/// in-process stand-in for a broadcast relay.
///
/// # Examples
/// ```
/// use pkmental::{Binding, Coordinator, InProcCoordinator};
/// use pkmental::event::SignedEvent;
/// use ed25519_dalek::SigningKey;
///
/// let mut writer = InProcCoordinator::new();
/// let mut reader = writer.subscribe();
///
/// let key = SigningKey::from_bytes(&[7u8; 32]);
/// let hand = Binding::new(7, 1);
/// let e = SignedEvent::create(0, writer.head(), 0, &hand, b"hi".to_vec(), &key);
/// writer.publish(e).unwrap();
///
/// assert_eq!(reader.next_event().unwrap().unwrap().seq, 0);
/// assert!(reader.next_event().unwrap().is_none());
/// ```
#[derive(Clone)]
pub struct InProcCoordinator {
    log: Rc<RefCell<Vec<SignedEvent>>>,
    cursor: usize,
}

impl InProcCoordinator {
    /// Create a fresh log with this node as its first reader.
    ///
    /// # Examples
    /// ```
    /// use pkmental::{Coordinator, InProcCoordinator};
    ///
    /// let node = InProcCoordinator::new();
    /// assert!(node.is_empty());
    /// assert_eq!(node.head(), pkmental::event::GENESIS);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            log: Rc::new(RefCell::new(Vec::new())),
            cursor: 0,
        }
    }

    /// Attach another node to the *same* log, with its own cursor at the start.
    ///
    /// Every subscriber replays the whole log from the beginning, which is what
    /// makes each peer's state a deterministic fold over the same events.
    ///
    /// # Examples
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use pkmental::{Binding, Coordinator, InProcCoordinator, SignedEvent};
    ///
    /// let mut writer = InProcCoordinator::new();
    /// let key = SigningKey::from_bytes(&[3u8; 32]);
    /// let hand = Binding::new(7, 1);
    /// writer
    ///     .publish(SignedEvent::create(0, writer.head(), 0, &hand, b"x".to_vec(), &key))
    ///     .unwrap();
    ///
    /// // A late joiner still sees the event already in the log.
    /// let mut late = writer.subscribe();
    /// assert_eq!(late.next_event().unwrap().unwrap().seq, 0);
    /// ```
    #[must_use]
    pub fn subscribe(&self) -> Self {
        Self {
            log: Rc::clone(&self.log),
            cursor: 0,
        }
    }

    /// Total number of events in the shared log.
    ///
    /// This counts the *whole* log, not the events this node has replayed.
    ///
    /// # Examples
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use pkmental::{Binding, Coordinator, InProcCoordinator, SignedEvent};
    ///
    /// let mut node = InProcCoordinator::new();
    /// assert_eq!(node.len(), 0);
    ///
    /// let key = SigningKey::from_bytes(&[3u8; 32]);
    /// let hand = Binding::new(7, 1);
    /// node.publish(SignedEvent::create(0, node.head(), 0, &hand, b"x".to_vec(), &key))
    ///     .unwrap();
    /// assert_eq!(node.len(), 1);
    /// ```
    #[must_use]
    pub fn len(&self) -> usize {
        self.log.borrow().len()
    }

    /// Whether the shared log is empty.
    ///
    /// # Examples
    /// ```
    /// use pkmental::InProcCoordinator;
    ///
    /// assert!(InProcCoordinator::new().is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.log.borrow().is_empty()
    }
}

impl Default for InProcCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl Coordinator for InProcCoordinator {
    type Error = InProcError;

    fn publish(&mut self, event: SignedEvent) -> Result<(), Self::Error> {
        if event.prev_hash != self.head() {
            return Err(InProcError::BrokenChain);
        }
        self.log.borrow_mut().push(event);
        Ok(())
    }

    fn next_event(&mut self) -> Result<Option<SignedEvent>, Self::Error> {
        let log = self.log.borrow();
        if self.cursor < log.len() {
            let ev = log[self.cursor].clone();
            self.cursor += 1;
            Ok(Some(ev))
        } else {
            Ok(None)
        }
    }

    fn head(&self) -> Hash {
        self.log
            .borrow()
            .last()
            .map_or(GENESIS, SignedEvent::chain_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn hand() -> crate::Binding {
        crate::Binding::new(7, 1)
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn broken_chain_is_rejected() {
        let mut c = InProcCoordinator::new();
        let bad = SignedEvent::create(0, [9u8; 32], 0, &hand(), b"x".to_vec(), &key(1));
        assert_eq!(c.publish(bad), Err(InProcError::BrokenChain));
    }

    #[test]
    fn readers_replay_in_order() {
        let mut writer = InProcCoordinator::new();
        let mut reader = writer.subscribe();

        let e0 = SignedEvent::create(0, writer.head(), 0, &hand(), b"a".to_vec(), &key(1));
        writer.publish(e0).unwrap();
        let e1 = SignedEvent::create(1, writer.head(), 1, &hand(), b"b".to_vec(), &key(2));
        writer.publish(e1).unwrap();

        let g0 = reader.next_event().unwrap().unwrap();
        let g1 = reader.next_event().unwrap().unwrap();
        assert_eq!(g0.seq, 0);
        assert_eq!(g1.seq, 1);
        assert_ne!(g0.prev_hash, g1.prev_hash);
        assert!(reader.next_event().unwrap().is_none());
        assert_eq!(writer.len(), 2);
    }
}
