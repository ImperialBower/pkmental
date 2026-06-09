//! The transport + ordering seam: append-and-replay over a signed, hash-linked
//! log.
//!
//! [`Coordinator`] is the *only* thing that differs across deployment topologies
//! (in-process, relay, mesh, state channel, chain) — each is one impl. The
//! reference [`InProcCoordinator`] is topology #1: one shared append-only log
//! with per-reader cursors, exactly the "broadcast channel" Barnett–Smart
//! assumes, with no network.
//!
//! The trait is synchronous here because the in-process impl needs no I/O; a
//! networked impl (relay/mesh/chain) would mirror it with `async fn`.

mod in_proc;

pub use in_proc::InProcCoordinator;

use crate::event::{Hash, SignedEvent};

/// Append-and-replay over a totally-ordered, hash-linked log. Every peer reads
/// the same ordered sequence and folds it into byte-identical state.
pub trait Coordinator {
    /// Transport error type.
    type Error;

    /// Append a signed event to the shared log. Implementations should reject an
    /// event whose `prev_hash` does not match the current [`head`](Self::head).
    ///
    /// # Errors
    /// Returns [`Self::Error`] if the event cannot be appended (e.g. broken chain).
    fn publish(&mut self, event: SignedEvent) -> Result<(), Self::Error>;

    /// The next event in canonical order for this reader, or `None` if caught up.
    ///
    /// # Errors
    /// Returns [`Self::Error`] on a transport failure.
    fn next_event(&mut self) -> Result<Option<SignedEvent>, Self::Error>;

    /// Hash of the current log head, for chaining the next event's `prev_hash`.
    fn head(&self) -> Hash;
}
