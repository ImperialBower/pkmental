//! End-to-end two-seat round over the **real** `ElGamal` backend: set up keys,
//! mask and verifiably shuffle the deck, deal hole cards via staged unmask,
//! reveal the board, and confirm the *l*-out-of-*l* threshold (one seat alone
//! cannot read another's card).
//!
//! This is the spike's `two_seat_deal_and_reveal`, promoted from the mock to
//! genuine threshold `ElGamal` with Schnorr / Chaum–Pedersen proofs and a sound
//! cut-and-choose verifiable shuffle.

use pkcore::card::Card;
use pkcore::deck::DECK_ARRAY;
use pkmental::crypto::{MaskedCard, VerifiedToken};
use pkmental::{Binding, CardCrypto, ElGamalCrypto, MpError, RevealCtx, RevealTarget};

const N: usize = 2; // heads-up

/// Every proof in this round belongs to this one hand at this one table.
const HAND: Binding = Binding::new(7, 1);

/// Build a fully masked, verifiably shuffled deck under the aggregate key.
/// Every shuffle proof is checked, exactly as every peer would.
fn masked_shuffled_deck(
    crypto: ElGamalCrypto,
    agg: &<ElGamalCrypto as CardCrypto>::AggregateKey,
    rng: &mut impl rand::RngCore,
) -> Vec<MaskedCard> {
    // Step 1: encode + mask all 52 cards.
    let mut deck: Vec<MaskedCard> = DECK_ARRAY
        .iter()
        .map(|&c| crypto.mask(agg, &crypto.encode(c), rng).0)
        .collect();
    // Step 2: each seat shuffles in turn; every peer verifies each proof.
    // `round` is the shuffle's position in that order, so seat 1 cannot replay
    // seat 0's proof.
    for round in 0..N {
        let round = u32::try_from(round).expect("N fits a u32");
        let (next, proof) = crypto.shuffle(agg, &deck, &HAND, round, rng);
        crypto
            .verify_shuffle(agg, &deck, &next, &HAND, round, &proof)
            .expect("shuffle verifies");
        deck = next;
    }
    deck
}

/// Reveal the card at `slot` to `target`, returning the recovered plaintext.
/// Every seat *except* the recipient publishes a token; the recipient finishes.
fn reveal(
    crypto: ElGamalCrypto,
    deck: &[MaskedCard],
    sks: &[<ElGamalCrypto as CardCrypto>::SecretKey],
    pks: &[<ElGamalCrypto as CardCrypto>::PublicKey],
    slot: usize,
    target: RevealTarget,
    rng: &mut impl rand::RngCore,
) -> Card {
    let card = &deck[slot];
    let slot_id = u32::try_from(slot).expect("a deck slot fits a u32");

    let contributors: Vec<usize> = match target {
        RevealTarget::ToAll => (0..N).collect(),
        RevealTarget::ToSeat(j) => (0..N).filter(|&s| s != j as usize).collect(),
    };

    // Only *verified* tokens reach `unmask` — the type system sees to it.
    let mut tokens: Vec<VerifiedToken> = Vec::new();
    for &s in &contributors {
        let seat = u8::try_from(s).expect("a seat index fits a u8");
        let ctx = RevealCtx::new(HAND, slot_id, seat);
        let t = crypto.reveal_token(&sks[s], &pks[s], card, &ctx, rng);
        tokens.push(
            crypto
                .verify_reveal_token(&pks[s], card, &ctx, &t)
                .expect("token verifies"),
        );
    }

    if let RevealTarget::ToSeat(j) = target {
        // Threshold check: with only the other seats' tokens the card is still
        // locked — nobody but the recipient can read it yet.
        let partial = crypto.unmask(card, &tokens).expect("partial unmask");
        assert_eq!(crypto.decode(&partial), Err(MpError::StillMasked));
        // Recipient adds their own token and finishes privately.
        let ctx = RevealCtx::new(HAND, slot_id, j);
        let own = crypto.reveal_token(&sks[j as usize], &pks[j as usize], card, &ctx, rng);
        tokens.push(
            crypto
                .verify_reveal_token(&pks[j as usize], card, &ctx, &own)
                .expect("own token verifies"),
        );
    }

    let full = crypto.unmask(card, &tokens).expect("full unmask");
    crypto.decode(&full).expect("decode")
}

#[test]
fn two_seat_deal_and_reveal() {
    let mut rng = ark_std::test_rng();
    let crypto = ElGamalCrypto::new();

    // Step 0: keys + aggregate, each key proof verified.
    let mut sks = Vec::new();
    let mut pks = Vec::new();
    for seat in 0..N {
        let seat = u8::try_from(seat).expect("a seat index fits a u8");
        let (sk, pk, proof) = crypto.keygen(&HAND, seat, &mut rng);
        crypto
            .verify_key(&pk, &HAND, seat, &proof)
            .expect("key verifies");
        sks.push(sk);
        pks.push(pk);
    }
    let agg = crypto.aggregate(&pks);

    // Steps 1–2: masked, verifiably shuffled deck.
    let deck = masked_shuffled_deck(crypto, &agg, &mut rng);
    assert_eq!(deck.len(), 52);

    // Slot layout (heads-up): alternate hole cards, then burn+board.
    let seat0_hole = [0usize, 2];
    let seat1_hole = [1usize, 3];
    let board = [5usize, 6, 7, 8, 9]; // flop(5,6,7) turn(8) river(9); slot 4 burned

    // Step 4: deal hole cards (reveal-to-one).
    let h0: Vec<Card> = seat0_hole
        .iter()
        .map(|&s| {
            reveal(
                crypto,
                &deck,
                &sks,
                &pks,
                s,
                RevealTarget::ToSeat(0),
                &mut rng,
            )
        })
        .collect();
    let h1: Vec<Card> = seat1_hole
        .iter()
        .map(|&s| {
            reveal(
                crypto,
                &deck,
                &sks,
                &pks,
                s,
                RevealTarget::ToSeat(1),
                &mut rng,
            )
        })
        .collect();

    // Steps 5–6: reveal the board (reveal-to-all).
    let community: Vec<Card> = board
        .iter()
        .map(|&s| reveal(crypto, &deck, &sks, &pks, s, RevealTarget::ToAll, &mut rng))
        .collect();

    // Each player learned exactly two distinct hole cards.
    assert_eq!(h0.len(), 2);
    assert_ne!(h0[0], h0[1]);
    assert_eq!(h1.len(), 2);
    assert_ne!(h1[0], h1[1]);
    assert_eq!(community.len(), 5);

    // Deck integrity: all dealt + board cards are distinct.
    let mut all: Vec<Card> = Vec::new();
    all.extend(&h0);
    all.extend(&h1);
    all.extend(&community);
    let mut sorted = all.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len(), "no card revealed twice");

    println!("seat0 hole: {} {}", h0[0], h0[1]);
    println!("seat1 hole: {} {}", h1[0], h1[1]);
    print!("board:");
    for c in &community {
        print!(" {c}");
    }
    println!();
}
