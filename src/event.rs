//! The signed, hash-linked event log: the tamper-evident envelope every peer
//! signs and chains, plus the typed protocol-message schema it carries.
//!
//! Two layers:
//!
//! - [`EventPayload`] — the *typed* protocol message (key share, shuffle,
//!   reveal, betting action), parameterized over the [`CardCrypto`] scheme `C`
//!   and the engine action type `A`. This is what the application builds and
//!   what the node verifies with `C::verify_*` before handing plaintext to the
//!   engine.
//! - [`SignedEvent`] — the *byte-level* envelope the [`Coordinator`] totally
//!   orders. It signs
//!   `SHA-256(version ‖ table_id ‖ hand_id ‖ seq ‖ prev_hash ‖ author ‖ payload)`
//!   with the author's Ed25519 key and chains each event onto the hash of the
//!   previous one, so the log cannot be reordered, dropped, or spliced — and,
//!   because the [`Binding`] is inside the digest, an event cannot be lifted out
//!   of its hand and replayed into another one.
//!
//! [`Coordinator`]: crate::Coordinator

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::binding::{Binding, PROTOCOL_VERSION};
use crate::crypto::CardCrypto;
use crate::wire::{Wire, WireError};

/// A seat index at the table.
pub type Seat = u8;

/// A 32-byte hash (SHA-256), used for the chain link and the genesis head.
pub type Hash = [u8; 32];

/// The all-zero genesis head that the first event chains onto.
pub const GENESIS: Hash = [0u8; 32];

/// Who a card is being revealed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevealTarget {
    /// A community card: every seat contributes a token (full unmask).
    ToAll,
    /// A hole card: every seat *except* the recipient contributes.
    ToSeat(Seat),
}

/// A typed protocol message. `C` fixes the crypto scheme; `A` is the engine's
/// betting/dealer action type (e.g. `pkcore`'s `TableAction`).
///
/// The crypto-bearing variants are verified at the node boundary
/// (`C::verify_key`, `C::verify_shuffle`, `C::verify_reveal_token`) before the
/// engine ever sees a plaintext card.
pub enum EventPayload<C: CardCrypto, A = ()> {
    /// Step 0: a player's public key share with its proof of knowledge.
    KeyShare {
        /// Author seat.
        seat: Seat,
        /// The public key share `h_i`.
        pk: C::PublicKey,
        /// Proof the author knows the secret behind `pk`.
        proof: C::KeyProof,
    },
    /// Step 1: the initial masked deck (52 trivial encryptions).
    DeckInit {
        /// The masked deck.
        deck: Vec<C::MaskedCard>,
    },
    /// Step 2: one player's shuffle-and-remask of the deck, with its proof.
    Shuffle {
        /// Author seat.
        seat: Seat,
        /// The permuted, re-masked deck.
        deck: Vec<C::MaskedCard>,
        /// Proof the deck is a valid shuffle of the previous one.
        proof: C::ShuffleProof,
    },
    /// Steps 4–6: one reveal token for one deck slot.
    Reveal {
        /// Author seat.
        seat: Seat,
        /// The deck slot being revealed.
        slot: u32,
        /// Who the card is being revealed to.
        target: RevealTarget,
        /// The author's partial unmask + proof.
        token: C::RevealToken,
    },
    /// A betting / dealer action handed straight to the pure engine.
    Action(A),
}

/// The signed, hash-linked envelope the coordinator orders.
///
/// The envelope carries the [`Binding`] it was created under, and
/// [`verify`](SignedEvent::verify) demands the binding the caller expects. An
/// event from another table or another hand therefore fails verification even
/// though its signature is perfectly good.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEvent {
    /// Envelope format version. Always [`PROTOCOL_VERSION`] on creation.
    pub version: u8,
    /// The table this event belongs to.
    pub table_id: u64,
    /// The hand at that table this event belongs to.
    pub hand_id: u64,
    /// Monotonic sequence number within the hand.
    pub seq: u64,
    /// Hash of the previous event (or [`GENESIS`] for the first).
    pub prev_hash: Hash,
    /// The author's seat.
    pub author: Seat,
    /// The serialized [`EventPayload`] this envelope carries.
    pub payload: Vec<u8>,
    /// The author's Ed25519 signature over the envelope digest.
    pub sig: Signature,
}

impl SignedEvent {
    /// The digest that is signed and that feeds the chain: covers everything
    /// except the signature itself, the binding included.
    fn signing_digest(
        version: u8,
        bind: &Binding,
        seq: u64,
        prev_hash: &Hash,
        author: Seat,
        payload: &[u8],
    ) -> Hash {
        let mut h = Sha256::new();
        h.update([version]);
        h.update(bind.table_id.to_le_bytes());
        h.update(bind.hand_id.to_le_bytes());
        h.update(seq.to_le_bytes());
        h.update(prev_hash);
        h.update([author]);
        h.update((payload.len() as u64).to_le_bytes());
        h.update(payload);
        h.finalize().into()
    }

    /// This event's own binding.
    #[must_use]
    fn binding(&self) -> Binding {
        Binding::new(self.table_id, self.hand_id)
    }

    /// Sign and create an event chained onto `prev_hash`, bound to `bind`.
    ///
    /// # Examples
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use pkmental::{Binding, SignedEvent};
    /// use pkmental::event::GENESIS;
    ///
    /// let key = SigningKey::from_bytes(&[1u8; 32]);
    /// let hand = Binding::new(7, 1);
    ///
    /// let event = SignedEvent::create(0, GENESIS, 0, &hand, b"shuffle".to_vec(), &key);
    /// assert!(event.verify(&hand, &key.verifying_key()));
    /// ```
    #[must_use]
    pub fn create(
        seq: u64,
        prev_hash: Hash,
        author: Seat,
        bind: &Binding,
        payload: Vec<u8>,
        key: &SigningKey,
    ) -> Self {
        let digest =
            Self::signing_digest(PROTOCOL_VERSION, bind, seq, &prev_hash, author, &payload);
        let sig = key.sign(&digest);
        Self {
            version: PROTOCOL_VERSION,
            table_id: bind.table_id,
            hand_id: bind.hand_id,
            seq,
            prev_hash,
            author,
            payload,
            sig,
        }
    }

    /// Verify the author's signature *and* that the event belongs to the hand
    /// the caller is playing.
    ///
    /// Returns `false` if the version is unknown, the binding is not `expected`,
    /// or the signature does not check out.
    ///
    /// # Examples
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use pkmental::{Binding, SignedEvent};
    /// use pkmental::event::GENESIS;
    ///
    /// let key = SigningKey::from_bytes(&[1u8; 32]);
    /// let hand = Binding::new(7, 1);
    /// let event = SignedEvent::create(0, GENESIS, 0, &hand, b"bet".to_vec(), &key);
    ///
    /// assert!(event.verify(&hand, &key.verifying_key()));
    /// // The very same event is worthless in the next hand.
    /// assert!(!event.verify(&Binding::new(7, 2), &key.verifying_key()));
    /// ```
    #[must_use]
    pub fn verify(&self, expected: &Binding, vk: &VerifyingKey) -> bool {
        if self.version != PROTOCOL_VERSION || self.binding() != *expected {
            return false;
        }
        let digest = Self::signing_digest(
            self.version,
            expected,
            self.seq,
            &self.prev_hash,
            self.author,
            &self.payload,
        );
        vk.verify(&digest, &self.sig).is_ok()
    }

    /// The hash the *next* event chains onto: binds in the signature, so any
    /// tampering anywhere in the log breaks the chain.
    ///
    /// # Examples
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use pkmental::{Binding, SignedEvent};
    /// use pkmental::event::GENESIS;
    ///
    /// let key = SigningKey::from_bytes(&[1u8; 32]);
    /// let hand = Binding::new(7, 1);
    ///
    /// let first = SignedEvent::create(0, GENESIS, 0, &hand, b"a".to_vec(), &key);
    /// let second = SignedEvent::create(1, first.chain_hash(), 0, &hand, b"b".to_vec(), &key);
    /// assert_eq!(second.prev_hash, first.chain_hash());
    /// ```
    #[must_use]
    pub fn chain_hash(&self) -> Hash {
        let mut h = Sha256::new();
        h.update(Self::signing_digest(
            self.version,
            &self.binding(),
            self.seq,
            &self.prev_hash,
            self.author,
            &self.payload,
        ));
        h.update(self.sig.to_bytes());
        h.finalize().into()
    }
}

/// Payload tag bytes. Stable across versions: never renumber, only append.
const TAG_KEY_SHARE: u8 = 0;
const TAG_DECK_INIT: u8 = 1;
const TAG_SHUFFLE: u8 = 2;
const TAG_REVEAL: u8 = 3;
const TAG_ACTION: u8 = 4;

const TARGET_TO_ALL: u8 = 0;
const TARGET_TO_SEAT: u8 = 1;

impl Wire for RevealTarget {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::ToAll => TARGET_TO_ALL.write(out),
            Self::ToSeat(seat) => {
                TARGET_TO_SEAT.write(out);
                seat.write(out);
            }
        }
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        match u8::read(input)? {
            TARGET_TO_ALL => Ok(Self::ToAll),
            TARGET_TO_SEAT => Ok(Self::ToSeat(Seat::read(input)?)),
            tag => Err(WireError::UnknownTag {
                kind: "RevealTarget",
                tag,
            }),
        }
    }
}

impl<C, A> Wire for EventPayload<C, A>
where
    C: CardCrypto,
    C::PublicKey: Wire,
    C::KeyProof: Wire,
    C::MaskedCard: Wire,
    C::ShuffleProof: Wire,
    C::RevealToken: Wire,
    A: Wire,
{
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::KeyShare { seat, pk, proof } => {
                TAG_KEY_SHARE.write(out);
                seat.write(out);
                pk.write(out);
                proof.write(out);
            }
            Self::DeckInit { deck } => {
                TAG_DECK_INIT.write(out);
                deck.write(out);
            }
            Self::Shuffle { seat, deck, proof } => {
                TAG_SHUFFLE.write(out);
                seat.write(out);
                deck.write(out);
                proof.write(out);
            }
            Self::Reveal {
                seat,
                slot,
                target,
                token,
            } => {
                TAG_REVEAL.write(out);
                seat.write(out);
                slot.write(out);
                target.write(out);
                token.write(out);
            }
            Self::Action(action) => {
                TAG_ACTION.write(out);
                action.write(out);
            }
        }
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        match u8::read(input)? {
            TAG_KEY_SHARE => Ok(Self::KeyShare {
                seat: Seat::read(input)?,
                pk: C::PublicKey::read(input)?,
                proof: C::KeyProof::read(input)?,
            }),
            TAG_DECK_INIT => Ok(Self::DeckInit {
                deck: Vec::<C::MaskedCard>::read(input)?,
            }),
            TAG_SHUFFLE => Ok(Self::Shuffle {
                seat: Seat::read(input)?,
                deck: Vec::<C::MaskedCard>::read(input)?,
                proof: C::ShuffleProof::read(input)?,
            }),
            TAG_REVEAL => Ok(Self::Reveal {
                seat: Seat::read(input)?,
                slot: u32::read(input)?,
                target: RevealTarget::read(input)?,
                token: C::RevealToken::read(input)?,
            }),
            TAG_ACTION => Ok(Self::Action(A::read(input)?)),
            tag => Err(WireError::UnknownTag {
                kind: "EventPayload",
                tag,
            }),
        }
    }
}

impl<C, A> EventPayload<C, A>
where
    C: CardCrypto,
    C::PublicKey: Wire,
    C::KeyProof: Wire,
    C::MaskedCard: Wire,
    C::ShuffleProof: Wire,
    C::RevealToken: Wire,
    A: Wire,
{
    /// Encode this payload to the bytes a [`SignedEvent`] carries and signs.
    ///
    /// # Examples
    /// ```
    /// use pkmental::{Binding, CardCrypto, ElGamalCrypto, EventPayload};
    ///
    /// let mut rng = ark_std::test_rng();
    /// let crypto = ElGamalCrypto::new();
    /// let hand = Binding::new(7, 1);
    /// let (_sk, pk, proof) = crypto.keygen(&hand, 0, &mut rng);
    ///
    /// let payload: EventPayload<ElGamalCrypto> =
    ///     EventPayload::KeyShare { seat: 0, pk, proof };
    /// assert!(!payload.to_bytes().is_empty());
    /// ```
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// Decode a payload from the bytes of a [`SignedEvent`].
    ///
    /// Strict: trailing bytes are rejected, so a peer cannot append data that
    /// the author never signed for.
    ///
    /// # Errors
    /// Returns [`WireError`] if the bytes are truncated, carry an unknown tag,
    /// contain a malformed curve point, or have anything left over at the end.
    ///
    /// # Examples
    /// ```
    /// use pkmental::{Binding, CardCrypto, ElGamalCrypto, EventPayload};
    ///
    /// let mut rng = ark_std::test_rng();
    /// let crypto = ElGamalCrypto::new();
    /// let hand = Binding::new(7, 1);
    /// let (_sk, pk, proof) = crypto.keygen(&hand, 2, &mut rng);
    ///
    /// let payload: EventPayload<ElGamalCrypto> =
    ///     EventPayload::KeyShare { seat: 2, pk, proof };
    /// let bytes = payload.to_bytes();
    ///
    /// let decoded = EventPayload::<ElGamalCrypto>::from_bytes(&bytes).unwrap();
    /// assert!(matches!(decoded, EventPayload::KeyShare { seat: 2, .. }));
    /// ```
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        let mut cursor = bytes;
        let value = Self::read(&mut cursor)?;
        if cursor.is_empty() {
            Ok(value)
        } else {
            Err(WireError::TrailingBytes(cursor.len()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ElGamalCrypto;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn hand() -> Binding {
        Binding::new(7, 1)
    }

    #[test]
    fn signed_event_verifies_with_authors_key() {
        let k = key(1);
        let e = SignedEvent::create(0, GENESIS, 0, &hand(), b"hello".to_vec(), &k);
        assert!(e.verify(&hand(), &k.verifying_key()));
    }

    #[test]
    fn tampered_payload_fails_verification() {
        let k = key(1);
        let mut e = SignedEvent::create(0, GENESIS, 0, &hand(), b"hello".to_vec(), &k);
        e.payload = b"hellp".to_vec();
        assert!(!e.verify(&hand(), &k.verifying_key()));
    }

    #[test]
    fn wrong_signer_fails_verification() {
        let e = SignedEvent::create(0, GENESIS, 0, &hand(), b"hi".to_vec(), &key(1));
        assert!(!e.verify(&hand(), &key(2).verifying_key()));
    }

    #[test]
    fn an_event_relabelled_into_another_hand_fails_verification() {
        let k = key(1);
        let mut e = SignedEvent::create(0, GENESIS, 0, &hand(), b"hi".to_vec(), &k);
        // Rewrite the claim *and* ask for the hand it now claims: the digest
        // covers the binding, so the signature no longer matches.
        e.hand_id = 2;
        assert!(!e.verify(&Binding::new(7, 2), &k.verifying_key()));
    }

    #[test]
    fn an_unknown_envelope_version_is_refused() {
        let k = key(1);
        let mut e = SignedEvent::create(0, GENESIS, 0, &hand(), b"hi".to_vec(), &k);
        e.version = PROTOCOL_VERSION + 1;
        assert!(!e.verify(&hand(), &k.verifying_key()));
    }

    #[test]
    fn chain_hash_changes_with_contents() {
        let k = key(1);
        let a = SignedEvent::create(0, GENESIS, 0, &hand(), b"a".to_vec(), &k);
        let b = SignedEvent::create(1, a.chain_hash(), 0, &hand(), b"b".to_vec(), &k);
        assert_ne!(a.chain_hash(), b.chain_hash());
        assert_eq!(b.prev_hash, a.chain_hash());
    }

    #[test]
    fn chain_hash_changes_with_the_binding() {
        let k = key(1);
        let a = SignedEvent::create(0, GENESIS, 0, &hand(), b"a".to_vec(), &k);
        let b = SignedEvent::create(0, GENESIS, 0, &Binding::new(7, 2), b"a".to_vec(), &k);
        assert_ne!(a.chain_hash(), b.chain_hash());
    }

    #[test]
    fn key_share_payload_round_trips_through_bytes() {
        let mut rng = ark_std::test_rng();
        let crypto = ElGamalCrypto::new();
        let (_sk, pk, proof) = crypto.keygen(&hand(), 3, &mut rng);

        let payload: EventPayload<ElGamalCrypto> = EventPayload::KeyShare {
            seat: 3,
            pk,
            proof: proof.clone(),
        };
        let bytes = payload.to_bytes();
        let back = EventPayload::<ElGamalCrypto>::from_bytes(&bytes).expect("payload decodes");

        match back {
            EventPayload::KeyShare {
                seat,
                pk: pk_back,
                proof: proof_back,
            } => {
                assert_eq!(seat, 3);
                assert_eq!(pk_back, pk);
                assert_eq!(proof_back, proof);
            }
            _ => panic!("decoded the wrong variant"),
        }
    }

    #[test]
    fn action_payload_carries_its_generic_engine_action() {
        // `A` stands in for the engine's action type (`pkcore`'s `TableAction`).
        // A non-trivial `A` is what proves the slot is really encoded: with the
        // unit type the variant would round-trip even if `A` were dropped.
        let payload: EventPayload<ElGamalCrypto, u64> = EventPayload::Action(9_876_543_210);
        let bytes = payload.to_bytes();
        let back = EventPayload::<ElGamalCrypto, u64>::from_bytes(&bytes).expect("payload decodes");

        match back {
            EventPayload::Action(action) => assert_eq!(action, 9_876_543_210),
            _ => panic!("decoded the wrong variant"),
        }
    }

    #[test]
    fn shuffle_payload_round_trips_and_its_proof_still_verifies() {
        let mut rng = ark_std::test_rng();
        let bind = hand();
        let crypto = ElGamalCrypto::new();
        let (_sk, pk, _) = crypto.keygen(&bind, 0, &mut rng);
        let agg = crypto.aggregate(&[pk]);

        // A short deck keeps the cut-and-choose proof cheap in debug builds;
        // the encoding is length-driven, so 4 cards exercise it as well as 52.
        let deck: Vec<_> = pkcore::deck::DECK_ARRAY[..4]
            .iter()
            .map(|&c| crypto.mask(&agg, &crypto.encode(c), &mut rng).0)
            .collect();
        let (shuffled, proof) = crypto.shuffle(&agg, &deck, &bind, 0, &mut rng);

        let payload: EventPayload<ElGamalCrypto> = EventPayload::Shuffle {
            seat: 1,
            deck: shuffled.clone(),
            proof,
        };
        let bytes = payload.to_bytes();
        let back = EventPayload::<ElGamalCrypto>::from_bytes(&bytes).expect("payload decodes");

        match back {
            EventPayload::Shuffle {
                seat,
                deck: deck_back,
                proof: proof_back,
            } => {
                assert_eq!(seat, 1);
                assert_eq!(deck_back, shuffled);
                // The point of the round trip: a proof that travelled as bytes
                // must still convince a verifier — in the hand it was made for.
                assert!(
                    crypto
                        .verify_shuffle(&agg, &deck, &deck_back, &bind, 0, &proof_back)
                        .is_ok(),
                    "decoded shuffle proof must still verify"
                );
            }
            _ => panic!("decoded the wrong variant"),
        }
    }
}
