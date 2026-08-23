//! Real threshold-ElGamal backend over the Pallas curve.
//!
//! Each card is an `ElGamal` ciphertext `(c1, c2)` of a plaintext group element
//! `M` under the aggregate key `H = ∑ x_i·G`:
//!
//! ```text
//! mask:    (c1, c2) = (r·G, M + r·H)
//! token_i: d_i = x_i·c1                       (with a Chaum–Pedersen proof)
//! unmask:  M = c2 − ∑ d_i = (M + r·H) − r·H   (since ∑ x_i·c1 = r·H)
//! ```
//!
//! A *full* set of tokens recovers `M`, which [`decode`](ElGamalCrypto::decode)
//! maps back to a [`Card`]. A *subset* leaves `c2 − partial` equal to
//! `M + x_j·c1`, a non-card point, so `decode` reports
//! [`StillMasked`](super::MpError::StillMasked) — the threshold property.

use ark_pallas::{Fr, Projective};
use ark_std::UniformRand;
use ark_std::Zero;
use pkcore::card::Card;
use rand::RngCore;

use super::shuffle::{self, ShuffleProof as InnerShuffleProof};
use super::sigma::{DleqProof, SchnorrProof, generator};
use super::{CardCrypto, MpError};
use crate::encode::{decode_point, encode_point};
use crate::wire::{Wire, WireError};

/// A player's secret key share `x_i`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretKey(pub(crate) Fr);

/// A player's public key share `h_i = x_i·G`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey(pub(crate) Projective);

/// The aggregate public key `H = ∑ h_i`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AggregateKey(pub(crate) Projective);

/// A masked card: an `ElGamal` ciphertext, two Pallas points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaskedCard {
    /// `c1 = r·G`.
    pub c1: Projective,
    /// `c2 = M + r·H`.
    pub c2: Projective,
}

/// Proof a player knows the secret behind their key share.
pub type SchnorrKeyProof = SchnorrProof;

/// Proof a mask/remask is a re-encryption under the aggregate key.
pub type MaskProof = DleqProof;

/// A reveal token: one player's partial unmask `d_i` plus its DLEQ proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevealToken {
    /// `d_i = x_i·c1`.
    pub d: Projective,
    proof: DleqProof,
}

/// Proof a deck is a permutation-plus-re-mask of another deck.
pub type ShuffleProof = InnerShuffleProof;

/// The real threshold-ElGamal mental-poker backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct ElGamalCrypto {
    _private: (),
}

impl ElGamalCrypto {
    /// Construct the backend. Group parameters are the fixed Pallas curve.
    #[must_use]
    pub fn new() -> Self {
        Self { _private: () }
    }

    /// Re-mask `c` with explicit randomness `a`: `(c1 + a·G, c2 + a·H)`.
    /// Shared by `mask`, `remask`, and the shuffle prover.
    pub(crate) fn remask_with(agg: &AggregateKey, c: &MaskedCard, a: Fr) -> MaskedCard {
        MaskedCard {
            c1: c.c1 + generator() * a,
            c2: c.c2 + agg.0 * a,
        }
    }
}

impl CardCrypto for ElGamalCrypto {
    type SecretKey = SecretKey;
    type PublicKey = PublicKey;
    type AggregateKey = AggregateKey;
    type MaskedCard = MaskedCard;
    type RevealToken = RevealToken;
    type KeyProof = SchnorrKeyProof;
    type MaskProof = MaskProof;
    type ShuffleProof = ShuffleProof;

    fn keygen(&self, rng: &mut impl RngCore) -> (SecretKey, PublicKey, SchnorrKeyProof) {
        let x = Fr::rand(rng);
        let h = generator() * x;
        let proof = SchnorrProof::prove(x, h, rng);
        (SecretKey(x), PublicKey(h), proof)
    }

    fn verify_key(&self, pk: &PublicKey, proof: &SchnorrKeyProof) -> Result<(), MpError> {
        if proof.verify(pk.0) {
            Ok(())
        } else {
            Err(MpError::BadProof("key ownership"))
        }
    }

    fn aggregate(&self, pks: &[PublicKey]) -> AggregateKey {
        let mut sum = Projective::zero();
        for pk in pks {
            sum += pk.0;
        }
        AggregateKey(sum)
    }

    fn encode(&self, card: Card) -> MaskedCard {
        // Trivial encryption: r = 0, so c1 = identity and c2 = M.
        MaskedCard {
            c1: Projective::zero(),
            c2: encode_point(card),
        }
    }

    fn decode(&self, m: &MaskedCard) -> Result<Card, MpError> {
        decode_point(&m.c2).ok_or(MpError::StillMasked)
    }

    fn mask(
        &self,
        agg: &AggregateKey,
        m: &MaskedCard,
        rng: &mut impl RngCore,
    ) -> (MaskedCard, MaskProof) {
        self.remask(agg, m, rng)
    }

    fn remask(
        &self,
        agg: &AggregateKey,
        c: &MaskedCard,
        rng: &mut impl RngCore,
    ) -> (MaskedCard, MaskProof) {
        let a = Fr::rand(rng);
        let out = Self::remask_with(agg, c, a);
        // Prove the increments (Δc1, Δc2) = (a·G, a·H) share the witness a.
        let proof = DleqProof::prove(a, generator(), out.c1 - c.c1, agg.0, out.c2 - c.c2, rng);
        (out, proof)
    }

    fn verify_mask(
        &self,
        agg: &AggregateKey,
        input: &MaskedCard,
        output: &MaskedCard,
        proof: &MaskProof,
    ) -> Result<(), MpError> {
        let d1 = output.c1 - input.c1;
        let d2 = output.c2 - input.c2;
        if proof.verify(generator(), d1, agg.0, d2) {
            Ok(())
        } else {
            Err(MpError::BadProof("mask re-encryption"))
        }
    }

    fn shuffle(
        &self,
        agg: &AggregateKey,
        deck: &[MaskedCard],
        rng: &mut impl RngCore,
    ) -> (Vec<MaskedCard>, ShuffleProof) {
        shuffle::prove(agg, deck, rng)
    }

    fn verify_shuffle(
        &self,
        agg: &AggregateKey,
        input: &[MaskedCard],
        output: &[MaskedCard],
        proof: &ShuffleProof,
    ) -> Result<(), MpError> {
        shuffle::verify(agg, input, output, proof)
    }

    fn reveal_token(
        &self,
        sk: &SecretKey,
        pk: &PublicKey,
        c: &MaskedCard,
        rng: &mut impl RngCore,
    ) -> RevealToken {
        let d = c.c1 * sk.0;
        // Prove log_G(pk) = log_{c1}(d) = x_i.
        let proof = DleqProof::prove(sk.0, generator(), pk.0, c.c1, d, rng);
        RevealToken { d, proof }
    }

    fn verify_reveal_token(
        &self,
        pk: &PublicKey,
        c: &MaskedCard,
        t: &RevealToken,
    ) -> Result<(), MpError> {
        if t.proof.verify(generator(), pk.0, c.c1, t.d) {
            Ok(())
        } else {
            Err(MpError::BadProof("reveal token"))
        }
    }

    fn unmask(&self, c: &MaskedCard, tokens: &[RevealToken]) -> Result<MaskedCard, MpError> {
        let mut sum = Projective::zero();
        for t in tokens {
            sum += t.d;
        }
        Ok(MaskedCard {
            c1: c.c1,
            c2: c.c2 - sum,
        })
    }
}

impl Wire for PublicKey {
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(Self(Projective::read(input)?))
    }
}

impl Wire for MaskedCard {
    fn write(&self, out: &mut Vec<u8>) {
        self.c1.write(out);
        self.c2.write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            c1: Projective::read(input)?,
            c2: Projective::read(input)?,
        })
    }
}

impl Wire for RevealToken {
    fn write(&self, out: &mut Vec<u8>) {
        self.d.write(out);
        self.proof.write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            d: Projective::read(input)?,
            proof: DleqProof::read(input)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(n: usize) -> (ElGamalCrypto, Vec<SecretKey>, Vec<PublicKey>, AggregateKey) {
        let mut rng = ark_std::test_rng();
        let crypto = ElGamalCrypto::new();
        let mut sks = Vec::new();
        let mut pks = Vec::new();
        for _ in 0..n {
            let (sk, pk, proof) = crypto.keygen(&mut rng);
            crypto.verify_key(&pk, &proof).unwrap();
            sks.push(sk);
            pks.push(pk);
        }
        let agg = crypto.aggregate(&pks);
        (crypto, sks, pks, agg)
    }

    #[test]
    fn full_unmask_recovers_card() {
        let mut rng = ark_std::test_rng();
        let (crypto, sks, pks, agg) = setup(3);
        let card = pkcore::deck::DECK_ARRAY[17];
        let (masked, _) = crypto.mask(&agg, &crypto.encode(card), &mut rng);
        let tokens: Vec<_> = (0..3)
            .map(|i| crypto.reveal_token(&sks[i], &pks[i], &masked, &mut rng))
            .collect();
        let opened = crypto.unmask(&masked, &tokens).unwrap();
        assert_eq!(crypto.decode(&opened), Ok(card));
    }

    #[test]
    fn partial_unmask_stays_masked() {
        let mut rng = ark_std::test_rng();
        let (crypto, sks, pks, agg) = setup(3);
        let card = pkcore::deck::DECK_ARRAY[17];
        let (masked, _) = crypto.mask(&agg, &crypto.encode(card), &mut rng);
        // Only seats 1 and 2 contribute; seat 0 (the recipient) withholds.
        let tokens: Vec<_> = (1..3)
            .map(|i| crypto.reveal_token(&sks[i], &pks[i], &masked, &mut rng))
            .collect();
        let partial = crypto.unmask(&masked, &tokens).unwrap();
        assert_eq!(crypto.decode(&partial), Err(MpError::StillMasked));
    }

    #[test]
    fn mask_proof_round_trips() {
        let mut rng = ark_std::test_rng();
        let (crypto, _, _, agg) = setup(2);
        let card = pkcore::deck::DECK_ARRAY[0];
        let input = crypto.encode(card);
        let (output, proof) = crypto.mask(&agg, &input, &mut rng);
        assert!(crypto.verify_mask(&agg, &input, &output, &proof).is_ok());
    }

    #[test]
    fn reveal_token_with_wrong_key_fails() {
        let mut rng = ark_std::test_rng();
        let (crypto, sks, pks, agg) = setup(2);
        let card = pkcore::deck::DECK_ARRAY[0];
        let (masked, _) = crypto.mask(&agg, &crypto.encode(card), &mut rng);
        // Token computed with seat 0's secret but presented as seat 1's.
        let t = crypto.reveal_token(&sks[0], &pks[0], &masked, &mut rng);
        assert!(crypto.verify_reveal_token(&pks[1], &masked, &t).is_err());
    }
}
