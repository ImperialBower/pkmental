//! The fixed bijection between `pkcore`'s 52 [`Card`]s and 52 distinct
//! group elements of the Pallas curve.
//!
//! Barnett–Smart maps the deck to 52 fixed, public, distinct group elements
//! `m_1 … m_52`. `pkcore` already pins a canonical 52-card ordering in
//! [`DECK_ARRAY`], so we reuse it directly: the card at index `i` (0-based) of
//! `DECK_ARRAY` encodes to `m = G · (i + 1)`, where `G` is the Pallas generator.
//! Using `i + 1` (never `0`) keeps every encoding a non-identity point.
//!
//! `encode` is then trivial scalar multiplication, and `decode` is a lookup into
//! a precomputed `point → Card` table — exactly the "invert the lookup table"
//! step at the end of the deal/reveal flow.

use std::collections::HashMap;
use std::sync::OnceLock;

use ark_ec::PrimeGroup;
use ark_pallas::{Fr, Projective};
use ark_serialize::CanonicalSerialize;
use pkcore::card::Card;
use pkcore::deck::DECK_ARRAY;

/// Compressed serialization of a point, used as a hashable map key.
fn point_key(p: &Projective) -> Vec<u8> {
    let mut bytes = Vec::new();
    // Serializing a Pallas point into a Vec cannot fail.
    #[allow(clippy::expect_used)]
    p.serialize_compressed(&mut bytes)
        .expect("Pallas point serialization is infallible");
    bytes
}

/// The plaintext group element for the card at `DECK_ARRAY` index `i` (`0..52`).
fn point_for_index(i: usize) -> Projective {
    Projective::generator() * Fr::from((i as u64) + 1)
}

/// `point compressed bytes → Card`, built once from `DECK_ARRAY`.
fn decode_table() -> &'static HashMap<Vec<u8>, Card> {
    static TABLE: OnceLock<HashMap<Vec<u8>, Card>> = OnceLock::new();
    TABLE.get_or_init(|| {
        DECK_ARRAY
            .iter()
            .enumerate()
            .map(|(i, &card)| (point_key(&point_for_index(i)), card))
            .collect()
    })
}

/// `Card → DECK_ARRAY index`, built once.
fn index_table() -> &'static HashMap<Card, usize> {
    static TABLE: OnceLock<HashMap<Card, usize>> = OnceLock::new();
    TABLE.get_or_init(|| {
        DECK_ARRAY
            .iter()
            .enumerate()
            .map(|(i, &card)| (card, i))
            .collect()
    })
}

/// Encode a [`Card`] to its fixed plaintext group element.
///
/// # Examples
/// ```
/// use pkmental::encode::{encode_point, decode_point};
/// use pkcore::deck::DECK_ARRAY;
///
/// let card = DECK_ARRAY[7];
/// let point = encode_point(card);
/// assert_eq!(decode_point(&point), Some(card));
/// ```
///
/// # Panics
/// Never in practice: every [`Card`] has an entry in [`DECK_ARRAY`].
pub fn encode_point(card: Card) -> Projective {
    // Every Card has an entry in DECK_ARRAY, so the lookup cannot miss.
    #[allow(clippy::expect_used)]
    let i = index_table()
        .get(&card)
        .copied()
        .expect("every Card is in DECK_ARRAY");
    point_for_index(i)
}

/// Recover the [`Card`] for a plaintext group element, or `None` if the point is
/// not one of the 52 card encodings.
///
/// # Examples
/// ```
/// use pkmental::encode::{encode_point, decode_point};
/// use ark_ec::PrimeGroup;
/// use ark_pallas::Projective;
///
/// // The identity is not a card encoding.
/// assert_eq!(decode_point(&Projective::default()), None);
/// ```
#[must_use]
pub fn decode_point(point: &Projective) -> Option<Card> {
    decode_table().get(&point_key(point)).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_52_cards_round_trip() {
        for &card in DECK_ARRAY.iter() {
            let point = encode_point(card);
            assert_eq!(decode_point(&point), Some(card));
        }
    }

    #[test]
    fn all_52_encodings_are_distinct() {
        let mut keys: Vec<Vec<u8>> = DECK_ARRAY
            .iter()
            .map(|&c| point_key(&encode_point(c)))
            .collect();
        keys.sort();
        keys.dedup();
        assert_eq!(
            keys.len(),
            52,
            "all 52 card encodings must be distinct points"
        );
    }

    #[test]
    fn identity_is_not_a_card() {
        assert_eq!(decode_point(&Projective::default()), None);
    }
}
