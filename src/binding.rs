//! The context every proof and every envelope is nailed to.
//!
//! A zero-knowledge proof convinces you of a *statement*. It does not, by
//! itself, tell you **which game** the statement belongs to. Two hands at the
//! same table use the same curve, the same generator and often the same key
//! shares, so a reveal token minted in hand 1 is arithmetically valid in hand 2
//! as well — unless the hand is hashed into the challenge.
//!
//! [`Binding`] carries the `(table_id, hand_id)` pair, and the `*_ctx` helpers
//! turn it (plus whatever else is local to one proof — a seat, a deck slot, a
//! shuffle round) into the domain-separated prefix that goes into the
//! Fiat–Shamir transcript **before** any curve point. Change any one field and
//! the challenge changes, so the proof stops verifying.
//!
//! ```text
//! ctx = version ‖ len(domain) ‖ domain ‖ table_id ‖ hand_id ‖ <local fields>
//! ```
//!
//! The domain is length-prefixed so no two domains can be confused by
//! concatenation, and every integer is fixed-width little-endian so the bytes
//! are identical on every platform.

use crate::event::Seat;

/// The wire/transcript version. Bumped only on a breaking format change; it is
/// the first byte of every context, so a v1 proof can never verify as v2.
pub const PROTOCOL_VERSION: u8 = 1;

/// The context for a mask/remask re-encryption proof. Mask proofs already bind
/// their own input and output ciphertexts, which are hand-specific, so they
/// carry a fixed domain rather than a [`Binding`].
pub(crate) const MASK_CTX: &[u8] = b"pkmental/v1/mask";

/// The `(table, hand)` pair that every proof and envelope in one hand is bound
/// to.
///
/// Construct one per hand and pass it to every `CardCrypto` call and every
/// [`SignedEvent`](crate::SignedEvent). Two hands must never share one.
///
/// # Examples
/// ```
/// use pkmental::Binding;
///
/// let hand = Binding::new(7, 42);
/// assert_eq!(hand.table_id, 7);
/// assert_eq!(hand.hand_id, 42);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Binding {
    /// Which table this hand is played at.
    pub table_id: u64,
    /// Which hand at that table. Must not repeat within a table.
    pub hand_id: u64,
}

impl Binding {
    /// Bind to one hand at one table.
    ///
    /// # Examples
    /// ```
    /// use pkmental::Binding;
    ///
    /// let a = Binding::new(1, 1);
    /// let b = Binding::new(1, 2);
    /// assert_ne!(a, b);
    /// ```
    #[must_use]
    pub const fn new(table_id: u64, hand_id: u64) -> Self {
        Self { table_id, hand_id }
    }

    /// `version ‖ len(domain) ‖ domain ‖ table_id ‖ hand_id`.
    fn base(self, domain: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(domain.len() + 29);
        bytes.push(PROTOCOL_VERSION);
        bytes.extend_from_slice(&(domain.len() as u64).to_le_bytes());
        bytes.extend_from_slice(domain);
        bytes.extend_from_slice(&self.table_id.to_le_bytes());
        bytes.extend_from_slice(&self.hand_id.to_le_bytes());
        bytes
    }

    /// Context for a key-share proof of knowledge, bound to its author's seat.
    pub(crate) fn key_ctx(self, seat: Seat) -> Vec<u8> {
        let mut bytes = self.base(b"key-share");
        bytes.push(seat);
        bytes
    }

    /// Context for a reveal token, bound to the deck slot and the author's seat.
    fn reveal_ctx(self, slot: u32, seat: Seat) -> Vec<u8> {
        let mut bytes = self.base(b"reveal-token");
        bytes.extend_from_slice(&slot.to_le_bytes());
        bytes.push(seat);
        bytes
    }

    /// Context for a shuffle proof, bound to its position in the shuffle order.
    pub(crate) fn shuffle_ctx(self, round: u32) -> Vec<u8> {
        let mut bytes = self.base(b"shuffle");
        bytes.extend_from_slice(&round.to_le_bytes());
        bytes
    }
}

/// Exactly what one reveal token is for: which card, in which hand, opened by
/// whom.
///
/// The three travel together everywhere, so they are one value rather than
/// three parameters. Change any field and the token stops verifying.
///
/// # Examples
/// ```
/// use pkmental::{Binding, RevealCtx};
///
/// let hole_card = RevealCtx::new(Binding::new(7, 1), 3, 0);
/// // The same slot opened by a different seat is a different context.
/// assert_ne!(hole_card, RevealCtx::new(Binding::new(7, 1), 3, 1));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RevealCtx {
    /// The hand this token belongs to.
    pub bind: Binding,
    /// Which deck slot it opens.
    pub slot: u32,
    /// Which seat authored it.
    pub seat: Seat,
}

impl RevealCtx {
    /// Name one card in one hand, opened by one seat.
    ///
    /// # Examples
    /// ```
    /// use pkmental::{Binding, RevealCtx};
    ///
    /// let ctx = RevealCtx::new(Binding::new(7, 1), 0, 2);
    /// assert_eq!(ctx.slot, 0);
    /// assert_eq!(ctx.seat, 2);
    /// ```
    #[must_use]
    pub const fn new(bind: Binding, slot: u32, seat: Seat) -> Self {
        Self { bind, slot, seat }
    }

    /// The transcript bytes this context contributes.
    pub(crate) fn bytes(self) -> Vec<u8> {
        self.bind.reveal_ctx(self.slot, self.seat)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_context_starts_with_the_protocol_version() {
        let bind = Binding::new(1, 2);
        assert_eq!(bind.key_ctx(0)[0], PROTOCOL_VERSION);
        assert_eq!(bind.reveal_ctx(0, 0)[0], PROTOCOL_VERSION);
        assert_eq!(bind.shuffle_ctx(0)[0], PROTOCOL_VERSION);
    }

    #[test]
    fn different_domains_never_collide() {
        let bind = Binding::new(1, 2);
        assert_ne!(bind.key_ctx(0), bind.shuffle_ctx(0));
        assert_ne!(bind.reveal_ctx(0, 0), bind.shuffle_ctx(0));
        assert_ne!(bind.key_ctx(0), bind.reveal_ctx(0, 0));
    }

    #[test]
    fn changing_any_field_changes_the_context() {
        let bind = Binding::new(1, 2);
        assert_ne!(bind.reveal_ctx(0, 0), Binding::new(2, 2).reveal_ctx(0, 0));
        assert_ne!(bind.reveal_ctx(0, 0), Binding::new(1, 3).reveal_ctx(0, 0));
        assert_ne!(bind.reveal_ctx(0, 0), bind.reveal_ctx(1, 0));
        assert_ne!(bind.reveal_ctx(0, 0), bind.reveal_ctx(0, 1));
        assert_ne!(bind.shuffle_ctx(0), bind.shuffle_ctx(1));
        assert_ne!(bind.key_ctx(0), bind.key_ctx(1));
    }

    #[test]
    fn reveal_ctx_bytes_match_the_fields_it_carries() {
        let bind = Binding::new(1, 2);
        assert_eq!(RevealCtx::new(bind, 3, 4).bytes(), bind.reveal_ctx(3, 4));
    }

    #[test]
    fn the_length_prefix_stops_domain_confusion() {
        // Without the length prefix, ("ab", table 0) and ("a", table b…) could
        // produce the same byte string. The prefix makes the split unambiguous.
        let bind = Binding::new(0, 0);
        assert_ne!(bind.base(b"ab"), bind.base(b"a"));
        assert_eq!(bind.base(b"ab")[1..9], 2u64.to_le_bytes());
    }
}
