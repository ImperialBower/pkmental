//! A mock [`CardCrypto`] backend: cards in the clear, but with faithful
//! *l*-out-of-*l* padlock accounting.
//!
//! No curve arithmetic — a masked card is just a [`Card`] plus a set of seat
//! "padlocks". `mask` puts one padlock per seat on the card; each
//! `reveal_token` removes its author's padlock; `decode` only succeeds once the
//! set is empty. That reproduces the threshold property — a hole card stays
//! locked with only the *other* seats' tokens and unlocks only when its owner
//! adds theirs — so the game loop can be wired and tested before any real
//! crypto exists, and the real [`ElGamalCrypto`](super::ElGamalCrypto) swaps in
//! with no engine changes.

use std::collections::BTreeSet;

use pkcore::card::Card;
use rand::RngCore;

use super::{CardCrypto, MpError};
use crate::binding::{Binding, RevealCtx};
use crate::event::Seat;

/// A mock masked card: a plaintext [`Card`] behind a set of seat padlocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainMasked {
    /// The underlying card (visible in this mock; opaque in real crypto).
    pub card: Card,
    /// Seats whose padlocks still lock the card. Empty ⇒ fully revealed.
    pub padlocks: BTreeSet<Seat>,
}

/// A mock reveal token: just the seat removing its padlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlainToken {
    /// The seat contributing this partial unmask.
    pub seat: Seat,
}

/// A [`PlainToken`] that has been checked against its author's seat.
///
/// The field is private and there is no public constructor, exactly as in the
/// real backend — so the mock enforces the same "verify before you unmask"
/// discipline and a test written against it ports unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlainVerifiedToken {
    seat: Seat,
}

/// The mock backend. Stateless: the caller names the seat on `keygen`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlaintextCrypto;

impl PlaintextCrypto {
    /// Construct the mock backend.
    ///
    /// # Examples
    /// ```
    /// use pkmental::{Binding, CardCrypto, PlaintextCrypto};
    ///
    /// let crypto = PlaintextCrypto::new();
    /// let hand = Binding::new(1, 1);
    /// let mut rng = ark_std::test_rng();
    ///
    /// let (sk, pk, proof) = crypto.keygen(&hand, 3, &mut rng);
    /// assert_eq!((sk, pk), (3, 3));
    /// assert!(crypto.verify_key(&pk, &hand, 3, &proof).is_ok());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl CardCrypto for PlaintextCrypto {
    type SecretKey = Seat;
    type PublicKey = Seat;
    type AggregateKey = BTreeSet<Seat>;
    type MaskedCard = PlainMasked;
    type RevealToken = PlainToken;
    type VerifiedToken = PlainVerifiedToken;
    type KeyProof = ();
    type MaskProof = ();
    type ShuffleProof = ();

    fn keygen(&self, _bind: &Binding, seat: Seat, _rng: &mut impl RngCore) -> (Seat, Seat, ()) {
        (seat, seat, ())
    }

    fn verify_key(
        &self,
        pk: &Seat,
        _bind: &Binding,
        seat: Seat,
        _proof: &(),
    ) -> Result<(), MpError> {
        if *pk == seat {
            Ok(())
        } else {
            Err(MpError::BadProof("key share seat mismatch"))
        }
    }

    fn aggregate(&self, pks: &[Seat]) -> BTreeSet<Seat> {
        pks.iter().copied().collect()
    }

    fn encode(&self, card: Card) -> PlainMasked {
        PlainMasked {
            card,
            padlocks: BTreeSet::new(),
        }
    }

    fn decode(&self, m: &PlainMasked) -> Result<Card, MpError> {
        if m.padlocks.is_empty() {
            Ok(m.card)
        } else {
            Err(MpError::StillMasked)
        }
    }

    fn mask(
        &self,
        agg: &BTreeSet<Seat>,
        m: &PlainMasked,
        _rng: &mut impl RngCore,
    ) -> (PlainMasked, ()) {
        (
            PlainMasked {
                card: m.card,
                padlocks: agg.clone(),
            },
            (),
        )
    }

    fn remask(
        &self,
        _agg: &BTreeSet<Seat>,
        c: &PlainMasked,
        _rng: &mut impl RngCore,
    ) -> (PlainMasked, ()) {
        (c.clone(), ())
    }

    fn verify_mask(
        &self,
        _agg: &BTreeSet<Seat>,
        _input: &PlainMasked,
        _output: &PlainMasked,
        _proof: &(),
    ) -> Result<(), MpError> {
        Ok(())
    }

    fn shuffle(
        &self,
        _agg: &BTreeSet<Seat>,
        deck: &[PlainMasked],
        _bind: &Binding,
        _round: u32,
        rng: &mut impl RngCore,
    ) -> (Vec<PlainMasked>, ()) {
        let mut out = deck.to_vec();
        for i in (1..out.len()).rev() {
            // `_ % (i + 1)` is < i + 1 <= out.len() <= usize::MAX, so the cast
            // back to usize is exact.
            #[allow(clippy::cast_possible_truncation)]
            let j = (rng.next_u64() % (i as u64 + 1)) as usize;
            out.swap(i, j);
        }
        (out, ())
    }

    fn verify_shuffle(
        &self,
        _agg: &BTreeSet<Seat>,
        _input: &[PlainMasked],
        _output: &[PlainMasked],
        _bind: &Binding,
        _round: u32,
        _proof: &(),
    ) -> Result<(), MpError> {
        Ok(())
    }

    fn reveal_token(
        &self,
        sk: &Seat,
        _pk: &Seat,
        _c: &PlainMasked,
        _ctx: &RevealCtx,
        _rng: &mut impl RngCore,
    ) -> PlainToken {
        PlainToken { seat: *sk }
    }

    fn verify_reveal_token(
        &self,
        pk: &Seat,
        _c: &PlainMasked,
        ctx: &RevealCtx,
        t: &PlainToken,
    ) -> Result<PlainVerifiedToken, MpError> {
        if *pk == t.seat && t.seat == ctx.seat {
            Ok(PlainVerifiedToken { seat: t.seat })
        } else {
            Err(MpError::BadProof("reveal token seat mismatch"))
        }
    }

    fn unmask(
        &self,
        c: &PlainMasked,
        tokens: &[PlainVerifiedToken],
    ) -> Result<PlainMasked, MpError> {
        let mut padlocks = c.padlocks.clone();
        for t in tokens {
            padlocks.remove(&t.seat);
        }
        Ok(PlainMasked {
            card: c.card,
            padlocks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hand() -> Binding {
        Binding::new(1, 1)
    }

    #[test]
    fn keygen_uses_the_seat_the_caller_names() {
        let crypto = PlaintextCrypto::new();
        let mut rng = ark_std::test_rng();
        let (sk, pk, ()) = crypto.keygen(&hand(), 4, &mut rng);
        assert_eq!((sk, pk), (4, 4));
    }

    #[test]
    fn key_share_claimed_by_the_wrong_seat_is_rejected() {
        let crypto = PlaintextCrypto::new();
        let mut rng = ark_std::test_rng();
        let (_sk, pk, ()) = crypto.keygen(&hand(), 0, &mut rng);
        assert_eq!(
            crypto.verify_key(&pk, &hand(), 1, &()),
            Err(MpError::BadProof("key share seat mismatch"))
        );
    }

    #[test]
    fn hole_card_needs_owner_token() {
        let crypto = PlaintextCrypto::new();
        let mut rng = ark_std::test_rng();
        let bind = hand();
        let (s0, p0, ()) = crypto.keygen(&bind, 0, &mut rng);
        let (s1, p1, ()) = crypto.keygen(&bind, 1, &mut rng);
        let agg = crypto.aggregate(&[p0, p1]);
        let card = pkcore::deck::DECK_ARRAY[3];
        let (masked, ()) = crypto.mask(&agg, &crypto.encode(card), &mut rng);
        assert_eq!(masked.padlocks.len(), 2);

        // Only the other seat's token: still locked.
        let ctx1 = RevealCtx::new(bind, 3, 1);
        let other = crypto.reveal_token(&s1, &p1, &masked, &ctx1, &mut rng);
        let other = crypto
            .verify_reveal_token(&p1, &masked, &ctx1, &other)
            .unwrap();
        let partial = crypto.unmask(&masked, &[other]).unwrap();
        assert_eq!(crypto.decode(&partial), Err(MpError::StillMasked));

        // Owner adds theirs: unlocked.
        let ctx0 = RevealCtx::new(bind, 3, 0);
        let own = crypto.reveal_token(&s0, &p0, &masked, &ctx0, &mut rng);
        let own = crypto
            .verify_reveal_token(&p0, &masked, &ctx0, &own)
            .unwrap();
        let full = crypto.unmask(&masked, &[other, own]).unwrap();
        assert_eq!(crypto.decode(&full), Ok(card));
    }

    #[test]
    fn a_token_presented_under_the_wrong_seat_never_verifies() {
        let crypto = PlaintextCrypto::new();
        let mut rng = ark_std::test_rng();
        let bind = hand();
        let (s0, p0, ()) = crypto.keygen(&bind, 0, &mut rng);
        let (_s1, p1, ()) = crypto.keygen(&bind, 1, &mut rng);
        let agg = crypto.aggregate(&[p0, p1]);
        let card = pkcore::deck::DECK_ARRAY[3];
        let (masked, ()) = crypto.mask(&agg, &crypto.encode(card), &mut rng);

        let token = crypto.reveal_token(&s0, &p0, &masked, &RevealCtx::new(bind, 0, 0), &mut rng);
        assert!(
            crypto
                .verify_reveal_token(&p1, &masked, &RevealCtx::new(bind, 0, 1), &token)
                .is_err()
        );
    }
}
