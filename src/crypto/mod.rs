//! The mental-poker card layer: the [`CardCrypto`] seam and its two backends.
//!
//! [`CardCrypto`] wraps the Barnett–Smart *verifiable l-out-of-l threshold
//! masking function* (VTMF) — `keygen` / `mask` / `remask` / `unmask` — plus a
//! verifiable shuffle and per-card reveal tokens. Masked cards and every proof
//! are associated types, so the event schema and the engine stay generic over
//! the scheme.
//!
//! Two backends ship:
//! - [`ElGamalCrypto`] — real threshold `ElGamal` over the Pallas curve, with
//!   Schnorr / Chaum–Pedersen proofs and a sound cut-and-choose shuffle proof.
//! - [`PlaintextCrypto`] — a fast mock: cards in the clear, but the *l*-out-of-*l*
//!   padlock accounting is faithful, so threshold tests are meaningful.

mod elgamal;
mod plaintext;
mod shuffle;
mod sigma;

pub use elgamal::{
    AggregateKey, ElGamalCrypto, MaskProof, MaskedCard, PublicKey, RevealToken, SchnorrKeyProof,
    SecretKey, ShuffleProof,
};
pub use plaintext::{PlainMasked, PlainToken, PlaintextCrypto};

use pkcore::card::Card;
use rand::RngCore;

/// Errors raised by a [`CardCrypto`] backend.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MpError {
    /// `decode` was called on a card that is not yet fully unmasked: the
    /// recovered point is not one of the 52 card encodings.
    #[error("card is still masked: not enough reveal tokens applied")]
    StillMasked,
    /// A zero-knowledge proof failed to verify.
    #[error("proof failed to verify: {0}")]
    BadProof(&'static str),
    /// Two decks that should match (e.g. shuffle input/output) differ in length.
    #[error("deck length mismatch: expected {expected}, got {got}")]
    DeckLength { expected: usize, got: usize },
}

/// A verifiable *l*-out-of-*l* threshold masking scheme plus a verifiable shuffle.
///
/// Swap the implementation to change security/curve without touching the poker
/// engine or the transport: every method either produces a value the engine
/// carries opaquely, or a `verify_*` checked at the node boundary.
pub trait CardCrypto {
    /// A player's secret key share.
    type SecretKey;
    /// A player's public key share.
    type PublicKey: Clone;
    /// The aggregate public key all cards are masked under.
    type AggregateKey: Clone;
    /// A masked card (an `ElGamal` ciphertext in the real backend).
    type MaskedCard: Clone + Eq;
    /// One player's partial unmask of a card, with its proof.
    type RevealToken: Clone;
    /// Proof a key share's owner knows the secret behind it.
    type KeyProof;
    /// Proof a mask/remask re-encrypts its input under the aggregate key.
    type MaskProof;
    /// Proof a deck is a permutation-plus-re-mask of another deck.
    type ShuffleProof;

    /// Generate a key share with a proof of knowledge of its secret (Step 0).
    fn keygen(&self, rng: &mut impl RngCore) -> (Self::SecretKey, Self::PublicKey, Self::KeyProof);
    /// Verify a key share's proof of knowledge (stops rogue-key attacks).
    ///
    /// # Errors
    /// Returns [`MpError::BadProof`] if the proof does not match `pk`.
    fn verify_key(&self, pk: &Self::PublicKey, proof: &Self::KeyProof) -> Result<(), MpError>;
    /// Fold verified key shares into the aggregate key `h = ∏ h_i`.
    fn aggregate(&self, pks: &[Self::PublicKey]) -> Self::AggregateKey;

    /// Encode a [`Card`] to its trivial (public) masked form.
    fn encode(&self, card: Card) -> Self::MaskedCard;
    /// Recover a [`Card`] from a fully unmasked card.
    ///
    /// # Errors
    /// Returns [`MpError::StillMasked`] if the card is not yet fully revealed.
    fn decode(&self, m: &Self::MaskedCard) -> Result<Card, MpError>;

    /// Mask a (public) card under the aggregate key (Step 1).
    fn mask(
        &self,
        agg: &Self::AggregateKey,
        m: &Self::MaskedCard,
        rng: &mut impl RngCore,
    ) -> (Self::MaskedCard, Self::MaskProof);
    /// Re-mask an already-masked card without decrypting it (Step 2).
    fn remask(
        &self,
        agg: &Self::AggregateKey,
        c: &Self::MaskedCard,
        rng: &mut impl RngCore,
    ) -> (Self::MaskedCard, Self::MaskProof);
    /// Verify a mask/remask proof.
    ///
    /// # Errors
    /// Returns [`MpError::BadProof`] if `output` is not a re-encryption of `input`.
    fn verify_mask(
        &self,
        agg: &Self::AggregateKey,
        input: &Self::MaskedCard,
        output: &Self::MaskedCard,
        proof: &Self::MaskProof,
    ) -> Result<(), MpError>;

    /// Shuffle a deck: permute and re-mask every card, with a proof (Step 2).
    fn shuffle(
        &self,
        agg: &Self::AggregateKey,
        deck: &[Self::MaskedCard],
        rng: &mut impl RngCore,
    ) -> (Vec<Self::MaskedCard>, Self::ShuffleProof);
    /// Verify a shuffle proof.
    ///
    /// # Errors
    /// Returns [`MpError::BadProof`] if `output` is not a valid shuffle of `input`.
    fn verify_shuffle(
        &self,
        agg: &Self::AggregateKey,
        input: &[Self::MaskedCard],
        output: &[Self::MaskedCard],
        proof: &Self::ShuffleProof,
    ) -> Result<(), MpError>;

    /// Produce this player's reveal token (partial unmask) for a card (Steps 4–6).
    fn reveal_token(
        &self,
        sk: &Self::SecretKey,
        pk: &Self::PublicKey,
        c: &Self::MaskedCard,
        rng: &mut impl RngCore,
    ) -> Self::RevealToken;
    /// Verify a reveal token against its author's public key.
    ///
    /// # Errors
    /// Returns [`MpError::BadProof`] if the token is malformed.
    fn verify_reveal_token(
        &self,
        pk: &Self::PublicKey,
        c: &Self::MaskedCard,
        t: &Self::RevealToken,
    ) -> Result<(), MpError>;
    /// Apply reveal tokens. A *subset* leaves a still-locked card
    /// (reveal-to-one); the *full* set yields a card that `decode` accepts.
    ///
    /// # Errors
    /// Returns [`MpError::DeckLength`] never; reserved for future backends.
    fn unmask(
        &self,
        c: &Self::MaskedCard,
        tokens: &[Self::RevealToken],
    ) -> Result<Self::MaskedCard, MpError>;
}
