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
//!   orders. It signs `SHA-256(seq ‖ prev_hash ‖ author ‖ payload)` with the
//!   author's Ed25519 key and chains each event onto the hash of the previous
//!   one, so the log cannot be reordered, dropped, or spliced.
//!
//! [`Coordinator`]: crate::Coordinator

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::crypto::CardCrypto;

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
        slot: usize,
        /// Who the card is being revealed to.
        target: RevealTarget,
        /// The author's partial unmask + proof.
        token: C::RevealToken,
    },
    /// A betting / dealer action handed straight to the pure engine.
    Action(A),
}

/// The signed, hash-linked envelope the coordinator orders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEvent {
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
    /// except the signature itself.
    fn signing_digest(seq: u64, prev_hash: &Hash, author: Seat, payload: &[u8]) -> Hash {
        let mut h = Sha256::new();
        h.update(seq.to_le_bytes());
        h.update(prev_hash);
        h.update([author]);
        h.update((payload.len() as u64).to_le_bytes());
        h.update(payload);
        h.finalize().into()
    }

    /// Sign and create an event chained onto `prev_hash`.
    #[must_use]
    pub fn create(
        seq: u64,
        prev_hash: Hash,
        author: Seat,
        payload: Vec<u8>,
        key: &SigningKey,
    ) -> Self {
        let digest = Self::signing_digest(seq, &prev_hash, author, &payload);
        let sig = key.sign(&digest);
        Self {
            seq,
            prev_hash,
            author,
            payload,
            sig,
        }
    }

    /// Verify the author's signature against their public key.
    #[must_use]
    pub fn verify(&self, vk: &VerifyingKey) -> bool {
        let digest = Self::signing_digest(self.seq, &self.prev_hash, self.author, &self.payload);
        vk.verify(&digest, &self.sig).is_ok()
    }

    /// The hash the *next* event chains onto: binds in the signature, so any
    /// tampering anywhere in the log breaks the chain.
    #[must_use]
    pub fn chain_hash(&self) -> Hash {
        let mut h = Sha256::new();
        h.update(Self::signing_digest(
            self.seq,
            &self.prev_hash,
            self.author,
            &self.payload,
        ));
        h.update(self.sig.to_bytes());
        h.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn signed_event_verifies_with_authors_key() {
        let k = key(1);
        let e = SignedEvent::create(0, GENESIS, 0, b"hello".to_vec(), &k);
        assert!(e.verify(&k.verifying_key()));
    }

    #[test]
    fn tampered_payload_fails_verification() {
        let k = key(1);
        let mut e = SignedEvent::create(0, GENESIS, 0, b"hello".to_vec(), &k);
        e.payload = b"hellp".to_vec();
        assert!(!e.verify(&k.verifying_key()));
    }

    #[test]
    fn wrong_signer_fails_verification() {
        let e = SignedEvent::create(0, GENESIS, 0, b"hi".to_vec(), &key(1));
        assert!(!e.verify(&key(2).verifying_key()));
    }

    #[test]
    fn chain_hash_changes_with_contents() {
        let k = key(1);
        let a = SignedEvent::create(0, GENESIS, 0, b"a".to_vec(), &k);
        let b = SignedEvent::create(1, a.chain_hash(), 0, b"b".to_vec(), &k);
        assert_ne!(a.chain_hash(), b.chain_hash());
        assert_eq!(b.prev_hash, a.chain_hash());
    }
}
