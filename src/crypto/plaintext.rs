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

use std::cell::Cell;
use std::collections::BTreeSet;

use pkcore::card::Card;
use rand::RngCore;

use super::{CardCrypto, MpError};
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

/// The mock backend. Hands out sequential seat ids on `keygen`.
#[derive(Debug, Default)]
pub struct PlaintextCrypto {
    next_seat: Cell<Seat>,
}

impl PlaintextCrypto {
    /// Construct the mock backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_seat: Cell::new(0),
        }
    }
}

impl CardCrypto for PlaintextCrypto {
    type SecretKey = Seat;
    type PublicKey = Seat;
    type AggregateKey = BTreeSet<Seat>;
    type MaskedCard = PlainMasked;
    type RevealToken = PlainToken;
    type KeyProof = ();
    type MaskProof = ();
    type ShuffleProof = ();

    fn keygen(&self, _rng: &mut impl RngCore) -> (Seat, Seat, ()) {
        let seat = self.next_seat.get();
        self.next_seat.set(seat + 1);
        (seat, seat, ())
    }

    fn verify_key(&self, _pk: &Seat, _proof: &()) -> Result<(), MpError> {
        Ok(())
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
        _proof: &(),
    ) -> Result<(), MpError> {
        Ok(())
    }

    fn reveal_token(
        &self,
        sk: &Seat,
        _pk: &Seat,
        _c: &PlainMasked,
        _rng: &mut impl RngCore,
    ) -> PlainToken {
        PlainToken { seat: *sk }
    }

    fn verify_reveal_token(
        &self,
        pk: &Seat,
        _c: &PlainMasked,
        t: &PlainToken,
    ) -> Result<(), MpError> {
        if *pk == t.seat {
            Ok(())
        } else {
            Err(MpError::BadProof("reveal token seat mismatch"))
        }
    }

    fn unmask(&self, c: &PlainMasked, tokens: &[PlainToken]) -> Result<PlainMasked, MpError> {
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

    #[test]
    fn keygen_hands_out_sequential_seats() {
        let crypto = PlaintextCrypto::new();
        let mut rng = ark_std::test_rng();
        let (s0, _, ()) = crypto.keygen(&mut rng);
        let (s1, _, ()) = crypto.keygen(&mut rng);
        assert_eq!((s0, s1), (0, 1));
    }

    #[test]
    fn hole_card_needs_owner_token() {
        let crypto = PlaintextCrypto::new();
        let mut rng = ark_std::test_rng();
        let (s0, p0, ()) = crypto.keygen(&mut rng);
        let (s1, p1, ()) = crypto.keygen(&mut rng);
        let agg = crypto.aggregate(&[p0, p1]);
        let card = pkcore::deck::DECK_ARRAY[3];
        let (masked, ()) = crypto.mask(&agg, &crypto.encode(card), &mut rng);
        assert_eq!(masked.padlocks.len(), 2);

        // Only the other seat's token: still locked.
        let other = crypto.reveal_token(&s1, &p1, &masked, &mut rng);
        let partial = crypto.unmask(&masked, &[other]).unwrap();
        assert_eq!(crypto.decode(&partial), Err(MpError::StillMasked));

        // Owner adds theirs: unlocked.
        let own = crypto.reveal_token(&s0, &p0, &masked, &mut rng);
        let full = crypto.unmask(&masked, &[other, own]).unwrap();
        assert_eq!(crypto.decode(&full), Ok(card));
    }
}
