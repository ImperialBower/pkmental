//! Cross-context replay tests.
//!
//! Every proof and every envelope in `pkmental` must be nailed to the exact
//! `(table, hand, …)` it was made for. A reveal token minted for hand 1 must be
//! worthless in hand 2 even though the ciphertext, the keys and the curve are
//! identical. These tests are the ones that fail the moment a binding is
//! dropped from a Fiat–Shamir transcript.
//!
//! Each test deliberately replays a proof into a context that differs in
//! *exactly one* field, and keeps every other input byte-identical — so the
//! only thing that can make it fail is the binding itself.

use ed25519_dalek::SigningKey;
use pkcore::deck::DECK_ARRAY;
use pkmental::crypto::{AggregateKey, PublicKey, SecretKey};
use pkmental::{Binding, CardCrypto, ElGamalCrypto, MpError, RevealCtx, SignedEvent};

const TABLE: u64 = 7;
const HAND: u64 = 42;

fn hand() -> Binding {
    Binding::new(TABLE, HAND)
}

/// Two seats, keyed and aggregated inside `bind`.
fn seats(bind: &Binding) -> (ElGamalCrypto, Vec<SecretKey>, Vec<PublicKey>, AggregateKey) {
    let mut rng = ark_std::test_rng();
    let crypto = ElGamalCrypto::new();
    let mut sks = Vec::new();
    let mut pks = Vec::new();
    for seat in 0..2u8 {
        let (sk, pk, proof) = crypto.keygen(bind, seat, &mut rng);
        crypto.verify_key(&pk, bind, seat, &proof).unwrap();
        sks.push(sk);
        pks.push(pk);
    }
    let agg = crypto.aggregate(&pks);
    (crypto, sks, pks, agg)
}

// ---------------------------------------------------------------- key shares

#[test]
fn key_share_proof_bound_to_a_hand_fails_in_another_hand() {
    let mut rng = ark_std::test_rng();
    let crypto = ElGamalCrypto::new();
    let (_sk, pk, proof) = crypto.keygen(&hand(), 0, &mut rng);

    let other_hand = Binding::new(TABLE, HAND + 1);
    assert_eq!(
        crypto.verify_key(&pk, &other_hand, 0, &proof),
        Err(MpError::BadProof("key ownership"))
    );
}

#[test]
fn key_share_proof_bound_to_a_seat_fails_at_another_seat() {
    let mut rng = ark_std::test_rng();
    let crypto = ElGamalCrypto::new();
    let (_sk, pk, proof) = crypto.keygen(&hand(), 0, &mut rng);

    // Same key, same hand, same proof — only the claimed seat moves.
    assert_eq!(
        crypto.verify_key(&pk, &hand(), 1, &proof),
        Err(MpError::BadProof("key ownership"))
    );
}

// -------------------------------------------------------------- reveal tokens

#[test]
fn reveal_token_bound_to_a_hand_fails_in_another_hand() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, sks, pks, agg) = seats(&bind);
    let (card, _) = crypto.mask(&agg, &crypto.encode(DECK_ARRAY[9]), &mut rng);

    let token = crypto.reveal_token(
        &sks[0],
        &pks[0],
        &card,
        &RevealCtx::new(bind, 3, 0),
        &mut rng,
    );

    let other_hand = Binding::new(TABLE, HAND + 1);
    assert_eq!(
        crypto
            .verify_reveal_token(&pks[0], &card, &RevealCtx::new(other_hand, 3, 0), &token)
            .err(),
        Some(MpError::BadProof("reveal token"))
    );
}

#[test]
fn reveal_token_bound_to_a_table_fails_at_another_table() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, sks, pks, agg) = seats(&bind);
    let (card, _) = crypto.mask(&agg, &crypto.encode(DECK_ARRAY[9]), &mut rng);

    let token = crypto.reveal_token(
        &sks[0],
        &pks[0],
        &card,
        &RevealCtx::new(bind, 3, 0),
        &mut rng,
    );

    let other_table = Binding::new(TABLE + 1, HAND);
    assert_eq!(
        crypto
            .verify_reveal_token(&pks[0], &card, &RevealCtx::new(other_table, 3, 0), &token)
            .err(),
        Some(MpError::BadProof("reveal token"))
    );
}

#[test]
fn reveal_token_bound_to_a_slot_fails_at_another_slot() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, sks, pks, agg) = seats(&bind);
    let (card, _) = crypto.mask(&agg, &crypto.encode(DECK_ARRAY[9]), &mut rng);

    let token = crypto.reveal_token(
        &sks[0],
        &pks[0],
        &card,
        &RevealCtx::new(bind, 3, 0),
        &mut rng,
    );

    // Same ciphertext, same key, same hand — only the slot moves. Without the
    // slot in the transcript this replay would succeed.
    assert_eq!(
        crypto
            .verify_reveal_token(&pks[0], &card, &RevealCtx::new(bind, 4, 0), &token)
            .err(),
        Some(MpError::BadProof("reveal token"))
    );
}

#[test]
fn reveal_token_bound_to_a_seat_fails_at_another_seat() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, sks, pks, agg) = seats(&bind);
    let (card, _) = crypto.mask(&agg, &crypto.encode(DECK_ARRAY[9]), &mut rng);

    let token = crypto.reveal_token(
        &sks[0],
        &pks[0],
        &card,
        &RevealCtx::new(bind, 3, 0),
        &mut rng,
    );

    // Verified against seat 0's *own* key, so only the seat index differs.
    assert_eq!(
        crypto
            .verify_reveal_token(&pks[0], &card, &RevealCtx::new(bind, 3, 1), &token)
            .err(),
        Some(MpError::BadProof("reveal token"))
    );
}

// ------------------------------------------------------------ verified tokens

#[test]
fn a_forged_token_never_becomes_a_verified_token() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, sks, pks, agg) = seats(&bind);
    let (card, _) = crypto.mask(&agg, &crypto.encode(DECK_ARRAY[9]), &mut rng);

    // Seat 1 submits seat 0's token as if it were their own.
    let stolen = crypto.reveal_token(
        &sks[0],
        &pks[0],
        &card,
        &RevealCtx::new(bind, 0, 0),
        &mut rng,
    );

    // `unmask` takes only `VerifiedToken`s, and the only way to mint one is
    // this call — which refuses. So the forged token cannot reach `unmask`.
    assert!(
        crypto
            .verify_reveal_token(&pks[1], &card, &RevealCtx::new(bind, 0, 1), &stolen)
            .is_err()
    );
}

#[test]
fn correctly_bound_tokens_still_open_the_card() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, sks, pks, agg) = seats(&bind);
    let plain = DECK_ARRAY[9];
    let (card, _) = crypto.mask(&agg, &crypto.encode(plain), &mut rng);

    let mut verified = Vec::new();
    for seat in 0..2usize {
        let ctx = RevealCtx::new(bind, 3, u8::try_from(seat).unwrap());
        let token = crypto.reveal_token(&sks[seat], &pks[seat], &card, &ctx, &mut rng);
        verified.push(
            crypto
                .verify_reveal_token(&pks[seat], &card, &ctx, &token)
                .unwrap(),
        );
    }

    let opened = crypto.unmask(&card, &verified).unwrap();
    assert_eq!(crypto.decode(&opened), Ok(plain));
}

// ------------------------------------------------------------ shuffle proofs

/// A four-card deck keeps the 40-round cut-and-choose proof cheap in debug
/// builds; the transcript is length-driven, so it binds exactly as 52 would.
fn short_deck(
    crypto: ElGamalCrypto,
    agg: &AggregateKey,
    rng: &mut impl rand::RngCore,
) -> Vec<pkmental::crypto::MaskedCard> {
    DECK_ARRAY[..4]
        .iter()
        .map(|&c| crypto.mask(agg, &crypto.encode(c), rng).0)
        .collect()
}

#[test]
fn shuffle_proof_bound_to_a_round_fails_in_another_round() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, _, _, agg) = seats(&bind);
    let deck = short_deck(crypto, &agg, &mut rng);

    let (shuffled, proof) = crypto.shuffle(&agg, &deck, &bind, 0, &mut rng);

    // The wrong round yields different challenge bits, so the round the
    // verifier opens is not the one the prover answered.
    assert_eq!(
        crypto.verify_shuffle(&agg, &deck, &shuffled, &bind, 1, &proof),
        Err(MpError::BadProof("shuffle linkage"))
    );
}

#[test]
fn shuffle_proof_bound_to_a_hand_fails_in_another_hand() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, _, _, agg) = seats(&bind);
    let deck = short_deck(crypto, &agg, &mut rng);

    let (shuffled, proof) = crypto.shuffle(&agg, &deck, &bind, 0, &mut rng);

    let other_hand = Binding::new(TABLE, HAND + 1);
    assert_eq!(
        crypto.verify_shuffle(&agg, &deck, &shuffled, &other_hand, 0, &proof),
        Err(MpError::BadProof("shuffle linkage"))
    );
}

#[test]
fn correctly_bound_shuffle_still_verifies() {
    let mut rng = ark_std::test_rng();
    let bind = hand();
    let (crypto, _, _, agg) = seats(&bind);
    let deck = short_deck(crypto, &agg, &mut rng);

    let (shuffled, proof) = crypto.shuffle(&agg, &deck, &bind, 0, &mut rng);

    assert!(
        crypto
            .verify_shuffle(&agg, &deck, &shuffled, &bind, 0, &proof)
            .is_ok()
    );
}

// ------------------------------------------------------------ signed envelope

#[test]
fn signed_event_bound_to_a_hand_fails_verification_in_another_hand() {
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let event = SignedEvent::create(
        0,
        pkmental::event::GENESIS,
        0,
        &hand(),
        b"payload".to_vec(),
        &key,
    );
    assert!(event.verify(&hand(), &key.verifying_key()));

    let other_hand = Binding::new(TABLE, HAND + 1);
    assert!(!event.verify(&other_hand, &key.verifying_key()));
}

#[test]
fn signed_event_bound_to_a_table_fails_verification_at_another_table() {
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let event = SignedEvent::create(
        0,
        pkmental::event::GENESIS,
        0,
        &hand(),
        b"payload".to_vec(),
        &key,
    );

    let other_table = Binding::new(TABLE + 1, HAND);
    assert!(!event.verify(&other_table, &key.verifying_key()));
}
