//! EPIC-79 Phase 1 exit criterion: the **card-crypto layer and the coordination
//! layer compose**.
//!
//! `tests/round.rs` proves the cryptography works when every value is handed
//! between seats as a local variable. `tests/coordinator.rs` proves the log
//! orders, chains and authenticates opaque bytes. Neither shows the two halves
//! working *together*, which is the whole point of the seam.
//!
//! This test closes that gap. Two nodes share one [`InProcCoordinator`] and
//! exchange **nothing** except signed bytes on that log: no shared aggregate
//! key, no shared deck, no tokens passed in memory. Everything a node knows
//! about its peer it decoded from an event it replayed and verified itself.
//! Each node independently folds the log into state and the test asserts the
//! two states are identical — the replicated-state-machine property the EPIC
//! describes as *"state is the deterministic fold over a verifiable log."*

use std::collections::BTreeMap;

use ed25519_dalek::{SigningKey, VerifyingKey};
use pkcore::card::Card;
use pkcore::deck::DECK_ARRAY;
use rand::RngCore;

use pkmental::crypto::{AggregateKey, MaskedCard, PublicKey, RevealToken, SecretKey};
use pkmental::event::{GENESIS, Hash};
use pkmental::{
    CardCrypto, Coordinator, ElGamalCrypto, EventPayload, InProcCoordinator, MpError, RevealTarget,
    Seat, SignedEvent,
};

/// Seats at the table. Heads-up.
const N: usize = 2;
/// Deck slot dealt to seat 0 as a hole card (revealed to one).
const HOLE_SLOT: usize = 0;
/// Deck slot turned face up on the board (revealed to all).
const BOARD_SLOT: usize = 5;

/// The concrete payload type: real `ElGamal` crypto, unit engine action.
type Payload = EventPayload<ElGamalCrypto>;

/// One peer.
///
/// Holds only its **own** secrets plus a cursor on the shared log. Every other
/// field is folded out of events it replayed and verified — never handed to it.
struct Node {
    seat: Seat,
    signing: SigningKey,
    sk: SecretKey,
    pk: PublicKey,
    key_proof: pkmental::crypto::SchnorrKeyProof,
    crypto: ElGamalCrypto,
    coord: InProcCoordinator,
    /// Seat to `Ed25519` identity. Known at table creation, like a seat list.
    directory: BTreeMap<Seat, VerifyingKey>,

    // ---- state folded from the log ----
    /// Chain head as this node last verified it.
    head: Hash,
    shares: BTreeMap<Seat, PublicKey>,
    agg: Option<AggregateKey>,
    deck: Vec<MaskedCard>,
    /// `(slot, seat)` to that seat's published reveal token for that slot.
    tokens: BTreeMap<(usize, Seat), RevealToken>,
    /// Engine-bound actions this node replayed, in log order.
    actions: Vec<()>,
}

impl Node {
    fn new(
        seat: Seat,
        signing: SigningKey,
        coord: InProcCoordinator,
        directory: BTreeMap<Seat, VerifyingKey>,
        rng: &mut impl RngCore,
    ) -> Self {
        let crypto = ElGamalCrypto::new();
        let (sk, pk, key_proof) = crypto.keygen(rng);
        Self {
            seat,
            signing,
            sk,
            pk,
            key_proof,
            crypto,
            coord,
            directory,
            head: GENESIS,
            shares: BTreeMap::new(),
            agg: None,
            deck: Vec::new(),
            tokens: BTreeMap::new(),
            actions: Vec::new(),
        }
    }

    /// Serialize, sign, and append a payload to the shared log.
    fn publish(&mut self, payload: &Payload) {
        let bytes = payload.to_bytes();
        let seq = u64::try_from(self.coord.len()).expect("log length fits a u64");
        let event = SignedEvent::create(seq, self.coord.head(), self.seat, bytes, &self.signing);
        self.coord.publish(event).expect("event chains onto head");
    }

    /// Drain every event this node has not yet seen, verifying the envelope and
    /// the cryptography before folding it into state.
    fn replay(&mut self) {
        while let Some(event) = self.coord.next_event().expect("in-proc log cannot fail") {
            // --- envelope: chain linkage, then author signature ---
            assert_eq!(
                event.prev_hash, self.head,
                "seat {}: event {} must chain onto the head this node verified",
                self.seat, event.seq
            );
            let vk = self
                .directory
                .get(&event.author)
                .expect("event author is a known seat");
            assert!(
                event.verify(vk),
                "seat {}: signature of event {} must verify",
                self.seat,
                event.seq
            );
            self.head = event.chain_hash();

            // --- payload: decode, then verify proofs at the node boundary ---
            let payload = Payload::from_bytes(&event.payload).expect("payload decodes");
            self.apply(event.author, payload);
        }
    }

    /// Verify one decoded payload and fold it into state.
    fn apply(&mut self, author: Seat, payload: Payload) {
        match payload {
            EventPayload::KeyShare { seat, pk, proof } => {
                assert_eq!(seat, author, "a seat may only publish its own key share");
                self.crypto
                    .verify_key(&pk, &proof)
                    .expect("Schnorr key proof verifies");
                self.shares.insert(seat, pk);
            }
            EventPayload::DeckInit { deck } => {
                // Step 1 is deterministic and public: every peer can recompute
                // it from DECK_ARRAY, so a published DeckInit is checked, not
                // trusted.
                assert_eq!(
                    deck,
                    Self::trivial_deck(self.crypto),
                    "DeckInit must equal the canonical 52-card encoding"
                );
                self.deck = deck;
            }
            EventPayload::Shuffle { seat, deck, proof } => {
                assert_eq!(seat, author, "a seat may only publish its own shuffle");
                let agg = self
                    .agg
                    .expect("aggregate key established before shuffling");
                self.crypto
                    .verify_shuffle(&agg, &self.deck, &deck, &proof)
                    .expect("shuffle proof verifies against the previous deck");
                self.deck = deck;
            }
            EventPayload::Reveal {
                seat, slot, token, ..
            } => {
                assert_eq!(seat, author, "a seat may only publish its own token");
                let pk = self.shares[&seat];
                self.crypto
                    .verify_reveal_token(&pk, &self.deck[slot], &token)
                    .expect("Chaum-Pedersen reveal token verifies");
                self.tokens.insert((slot, seat), token);
            }
            EventPayload::Action(action) => self.actions.push(action),
        }
    }

    /// Step 1's deck: 52 trivial encryptions, identical for every peer.
    fn trivial_deck(crypto: ElGamalCrypto) -> Vec<MaskedCard> {
        DECK_ARRAY.iter().map(|&card| crypto.encode(card)).collect()
    }

    fn publish_key_share(&mut self) {
        let payload = EventPayload::KeyShare {
            seat: self.seat,
            pk: self.pk,
            proof: self.key_proof.clone(),
        };
        self.publish(&payload);
    }

    fn publish_deck_init(&mut self) {
        let payload = EventPayload::DeckInit {
            deck: Self::trivial_deck(self.crypto),
        };
        self.publish(&payload);
    }

    fn publish_shuffle(&mut self, rng: &mut impl RngCore) {
        let agg = self.agg.expect("aggregate key established");
        let (deck, proof) = self.crypto.shuffle(&agg, &self.deck, rng);
        let payload = EventPayload::Shuffle {
            seat: self.seat,
            deck,
            proof,
        };
        self.publish(&payload);
    }

    fn publish_reveal(&mut self, slot: usize, target: RevealTarget, rng: &mut impl RngCore) {
        let token = self
            .crypto
            .reveal_token(&self.sk, &self.pk, &self.deck[slot], rng);
        let payload = EventPayload::Reveal {
            seat: self.seat,
            slot,
            target,
            token,
        };
        self.publish(&payload);
    }

    /// Fold every key share this node replayed into the aggregate key.
    ///
    /// `BTreeMap` iteration is seat-ordered, so every peer sums in the same
    /// order and derives a byte-identical key.
    fn aggregate(&mut self) {
        assert_eq!(self.shares.len(), N, "every seat published a key share");
        let pks: Vec<PublicKey> = self.shares.values().copied().collect();
        self.agg = Some(self.crypto.aggregate(&pks));
    }

    /// Try to open `slot` with every token this node can legitimately hold: the
    /// ones it replayed from the log, plus its own if it has not published one.
    ///
    /// This is the honest test of secrecy — a node can only ever use its own
    /// secret share and whatever its peers chose to publish.
    fn open(&self, slot: usize, rng: &mut impl RngCore) -> Result<Card, MpError> {
        let mut tokens: Vec<RevealToken> = self
            .tokens
            .iter()
            .filter(|((token_slot, _), _)| *token_slot == slot)
            .map(|(_, token)| token.clone())
            .collect();
        if !self.tokens.contains_key(&(slot, self.seat)) {
            tokens.push(
                self.crypto
                    .reveal_token(&self.sk, &self.pk, &self.deck[slot], rng),
            );
        }
        let opened = self.crypto.unmask(&self.deck[slot], &tokens)?;
        self.crypto.decode(&opened)
    }
}

/// Build `N` nodes over one shared log, with a seat-to-key directory.
fn table(rng: &mut impl RngCore) -> Vec<Node> {
    let signing: Vec<SigningKey> = (0..N)
        .map(|i| SigningKey::from_bytes(&[u8::try_from(i).expect("seat fits a u8") + 10; 32]))
        .collect();
    let directory: BTreeMap<Seat, VerifyingKey> = signing
        .iter()
        .enumerate()
        .map(|(i, key)| {
            (
                u8::try_from(i).expect("seat fits a u8"),
                key.verifying_key(),
            )
        })
        .collect();

    let log = InProcCoordinator::new();
    signing
        .into_iter()
        .enumerate()
        .map(|(i, key)| {
            Node::new(
                u8::try_from(i).expect("seat fits a u8"),
                key,
                log.subscribe(),
                directory.clone(),
                rng,
            )
        })
        .collect()
}

/// Every node drains and verifies the log.
fn replay_all(nodes: &mut [Node]) {
    for node in nodes.iter_mut() {
        node.replay();
    }
}

#[test]
fn two_nodes_deal_and_reveal_through_the_signed_log() {
    let mut rng = ark_std::test_rng();
    let mut nodes = table(&mut rng);

    // --- Step 0: key setup. Each seat publishes its share; each peer verifies
    // the Schnorr proof and folds the aggregate key itself. ---
    for node in &mut nodes {
        node.publish_key_share();
    }
    replay_all(&mut nodes);
    for node in &mut nodes {
        node.aggregate();
    }
    assert_eq!(
        nodes[0].agg, nodes[1].agg,
        "both peers independently derived the same aggregate key"
    );

    // --- Step 1: deck init. Deterministic, so each peer checks it. ---
    nodes[0].publish_deck_init();
    replay_all(&mut nodes);
    assert_eq!(nodes[0].deck, nodes[1].deck);
    assert_eq!(nodes[0].deck.len(), 52);

    // --- Step 2: round-robin verifiable shuffle. Each peer verifies every
    // shuffle proof before advancing its own deck. ---
    for seat in 0..N {
        nodes[seat].publish_shuffle(&mut rng);
        replay_all(&mut nodes);
    }
    assert_eq!(
        nodes[0].deck, nodes[1].deck,
        "both peers folded the log into a byte-identical shuffled deck"
    );

    // A betting action rides the same chain, interleaved with the crypto.
    nodes[0].publish(&EventPayload::Action(()));
    replay_all(&mut nodes);
    assert_eq!(
        nodes[1].actions.len(),
        1,
        "engine action replayed by the peer"
    );

    // --- Step 4: hole card for seat 0. Only seat 1 publishes a token. ---
    nodes[1].publish_reveal(HOLE_SLOT, RevealTarget::ToSeat(0), &mut rng);
    replay_all(&mut nodes);

    let hole = nodes[0]
        .open(HOLE_SLOT, &mut rng)
        .expect("seat 0 completes the unmask with its own share");

    // Seat 1 published its own token, so it has nothing left to add: seat 0's
    // share is missing and the card stays locked. This is the threshold
    // property, asserted across a real transport rather than in-memory.
    assert_eq!(
        nodes[1].open(HOLE_SLOT, &mut rng),
        Err(MpError::StillMasked),
        "seat 1 cannot read seat 0's hole card"
    );

    // --- Step 5: community card. Every seat publishes a token. ---
    for seat in 0..N {
        nodes[seat].publish_reveal(BOARD_SLOT, RevealTarget::ToAll, &mut rng);
        replay_all(&mut nodes);
    }
    let board_seen_by_0 = nodes[0].open(BOARD_SLOT, &mut rng).expect("board opens");
    let board_seen_by_1 = nodes[1].open(BOARD_SLOT, &mut rng).expect("board opens");
    assert_eq!(
        board_seen_by_0, board_seen_by_1,
        "both peers decode the same community card"
    );

    // Deck integrity across the two revealed slots.
    assert_ne!(hole, board_seen_by_0, "distinct slots yield distinct cards");

    // Both peers ended on the same chain head: same log, same state.
    assert_eq!(nodes[0].head, nodes[1].head);
}

#[test]
fn a_tampered_crypto_payload_is_caught_on_replay() {
    let mut rng = ark_std::test_rng();
    let mut nodes = table(&mut rng);

    nodes[0].publish_key_share();

    // An attacker flips one byte of the serialized key share sitting in the log.
    let mut event = nodes[1]
        .coord
        .next_event()
        .expect("in-proc log cannot fail")
        .expect("one event published");
    event.payload[1] ^= 0x01;

    let vk = nodes[1].directory[&0];
    assert!(
        !event.verify(&vk),
        "a flipped payload byte breaks the author's signature"
    );
}

#[test]
fn trailing_bytes_after_a_payload_are_rejected() {
    let mut rng = ark_std::test_rng();
    let crypto = ElGamalCrypto::new();
    let (_sk, pk, proof) = crypto.keygen(&mut rng);

    let payload: Payload = EventPayload::KeyShare { seat: 0, pk, proof };
    let mut bytes = payload.to_bytes();
    bytes.push(0xFF);

    assert!(
        Payload::from_bytes(&bytes).is_err(),
        "a peer must not be able to append data the author never signed for"
    );
}
