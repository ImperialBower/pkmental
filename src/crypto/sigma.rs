//! Non-interactive sigma proofs (Fiat–Shamir) used throughout the protocol.
//!
//! Two building blocks, both over the Pallas group with the standard generator
//! `G`:
//!
//! - [`SchnorrProof`] — proof of knowledge of a discrete log `w` such that
//!   `P = w·G`. Used to prove a player knows the secret behind their published
//!   key share, which stops rogue-key attacks on the aggregate key.
//! - [`DleqProof`] — Chaum–Pedersen proof that two points share a discrete log:
//!   `P1 = w·G1` and `P2 = w·G2` for the *same* `w`. Used for reveal tokens
//!   (`log_G(pk) = log_{c1}(d)`) and for mask/remask randomness
//!   (`log_G(Δc1) = log_H(Δc2)`).
//!
//! The Fiat–Shamir challenge hashes a caller-supplied **context** first, then
//! the full statement, then the prover's commitments — so a proof is bound both
//! to exactly what it claims *and* to the table, hand, seat and slot it was made
//! for. See [`Binding`](crate::Binding) for how those context bytes are built.

use ark_ec::PrimeGroup;
use ark_ff::PrimeField;
use ark_pallas::{Fr, Projective};
use ark_serialize::CanonicalSerialize;
use ark_std::UniformRand;
use rand::RngCore;
use sha2::{Digest, Sha512};

use crate::wire::{Wire, WireError};

/// The fixed Pallas generator `G`.
pub fn generator() -> Projective {
    Projective::generator()
}

/// Absorb points into a Fiat–Shamir transcript and squeeze a scalar challenge.
struct Transcript(Sha512);

impl Transcript {
    fn new(label: &[u8]) -> Self {
        let mut h = Sha512::new();
        h.update(label);
        Self(h)
    }

    /// Absorb caller context (see [`Binding`](crate::Binding)) before any
    /// point. Length-prefixed, so context and statement cannot be confused.
    fn absorb_ctx(&mut self, ctx: &[u8]) {
        self.0.update((ctx.len() as u64).to_le_bytes());
        self.0.update(ctx);
    }

    fn absorb(&mut self, p: &Projective) {
        let mut bytes = Vec::new();
        // Serializing a Pallas point into a Vec cannot fail.
        #[allow(clippy::expect_used)]
        p.serialize_compressed(&mut bytes)
            .expect("Pallas point serialization is infallible");
        self.0.update(&bytes);
    }

    fn challenge(self) -> Fr {
        Fr::from_le_bytes_mod_order(&self.0.finalize())
    }
}

/// A Schnorr proof of knowledge of `w` with `P = w·G`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrProof {
    r: Projective,
    s: Fr,
}

impl SchnorrProof {
    /// Prove knowledge of `w` such that `point = w·G`, bound to `ctx`.
    pub fn prove(w: Fr, point: Projective, ctx: &[u8], rng: &mut impl RngCore) -> Self {
        let g = generator();
        let k = Fr::rand(rng);
        let r = g * k;
        let mut t = Transcript::new(b"pkmental/schnorr");
        t.absorb_ctx(ctx);
        t.absorb(&g);
        t.absorb(&point);
        t.absorb(&r);
        let e = t.challenge();
        let s = k + e * w;
        Self { r, s }
    }

    /// Verify the proof against the claimed `point = w·G` under `ctx`.
    ///
    /// A proof made under a different `ctx` — another hand, another seat —
    /// fails here even though the algebra is sound.
    #[must_use]
    pub fn verify(&self, point: Projective, ctx: &[u8]) -> bool {
        let g = generator();
        let mut t = Transcript::new(b"pkmental/schnorr");
        t.absorb_ctx(ctx);
        t.absorb(&g);
        t.absorb(&point);
        t.absorb(&self.r);
        let e = t.challenge();
        g * self.s == self.r + point * e
    }
}

/// A Chaum–Pedersen proof that `p1 = w·g1` and `p2 = w·g2` for one `w`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DleqProof {
    r1: Projective,
    r2: Projective,
    s: Fr,
}

impl DleqProof {
    /// Prove `p1 = w·g1` and `p2 = w·g2` share the witness `w`, bound to `ctx`.
    pub fn prove(
        w: Fr,
        g1: Projective,
        p1: Projective,
        g2: Projective,
        p2: Projective,
        ctx: &[u8],
        rng: &mut impl RngCore,
    ) -> Self {
        let k = Fr::rand(rng);
        let r1 = g1 * k;
        let r2 = g2 * k;
        let e = Self::challenge(g1, p1, g2, p2, r1, r2, ctx);
        let s = k + e * w;
        Self { r1, r2, s }
    }

    /// Verify the equality-of-discrete-logs proof under `ctx`.
    ///
    /// A proof made under a different `ctx` — another hand, another deck slot —
    /// fails here even though the algebra is sound.
    #[must_use]
    pub fn verify(
        &self,
        g1: Projective,
        p1: Projective,
        g2: Projective,
        p2: Projective,
        ctx: &[u8],
    ) -> bool {
        let e = Self::challenge(g1, p1, g2, p2, self.r1, self.r2, ctx);
        g1 * self.s == self.r1 + p1 * e && g2 * self.s == self.r2 + p2 * e
    }

    fn challenge(
        g1: Projective,
        p1: Projective,
        g2: Projective,
        p2: Projective,
        r1: Projective,
        r2: Projective,
        ctx: &[u8],
    ) -> Fr {
        let mut t = Transcript::new(b"pkmental/dleq");
        t.absorb_ctx(ctx);
        for p in [&g1, &p1, &g2, &p2, &r1, &r2] {
            t.absorb(p);
        }
        t.challenge()
    }
}

/// Derive `rounds` Fiat–Shamir challenge bits bound to `ctx` and a sequence of
/// points — used by the cut-and-choose shuffle proof. The context (see
/// [`Binding`](crate::Binding)) and the points (input deck, output deck, and
/// every published intermediate) are hashed into a seed, which is then expanded
/// in counter mode so the prover cannot pick intermediates after seeing the
/// challenge.
#[must_use]
pub fn fiat_shamir_bits(
    label: &[u8],
    ctx: &[u8],
    points: &[Projective],
    rounds: usize,
) -> Vec<bool> {
    let mut seed = Sha512::new();
    seed.update(label);
    seed.update((ctx.len() as u64).to_le_bytes());
    seed.update(ctx);
    for p in points {
        let mut bytes = Vec::new();
        // Serializing a Pallas point into a Vec cannot fail.
        #[allow(clippy::expect_used)]
        p.serialize_compressed(&mut bytes)
            .expect("Pallas point serialization is infallible");
        seed.update(&bytes);
    }
    let seed = seed.finalize();

    let mut bits = Vec::with_capacity(rounds);
    let mut counter: u64 = 0;
    while bits.len() < rounds {
        let mut block = Sha512::new();
        block.update(b"pkmental/shuffle-bits");
        block.update(seed);
        block.update(counter.to_le_bytes());
        for byte in block.finalize() {
            for bit in 0..8 {
                if bits.len() == rounds {
                    break;
                }
                bits.push((byte >> bit) & 1 == 1);
            }
        }
        counter += 1;
    }
    bits
}

impl Wire for SchnorrProof {
    fn write(&self, out: &mut Vec<u8>) {
        self.r.write(out);
        self.s.write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            r: Projective::read(input)?,
            s: Fr::read(input)?,
        })
    }
}

impl Wire for DleqProof {
    fn write(&self, out: &mut Vec<u8>) {
        self.r1.write(out);
        self.r2.write(out);
        self.s.write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            r1: Projective::read(input)?,
            r2: Projective::read(input)?,
            s: Fr::read(input)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: &[u8] = b"table 1 / hand 1";
    const OTHER: &[u8] = b"table 1 / hand 2";

    fn rng() -> impl RngCore {
        ark_std::test_rng()
    }

    #[test]
    fn schnorr_valid_proof_verifies() {
        let mut r = rng();
        let w = Fr::rand(&mut r);
        let p = generator() * w;
        let proof = SchnorrProof::prove(w, p, CTX, &mut r);
        assert!(proof.verify(p, CTX));
    }

    #[test]
    fn schnorr_wrong_point_fails() {
        let mut r = rng();
        let w = Fr::rand(&mut r);
        let p = generator() * w;
        let proof = SchnorrProof::prove(w, p, CTX, &mut r);
        let other = generator() * Fr::rand(&mut r);
        assert!(!proof.verify(other, CTX));
    }

    #[test]
    fn schnorr_wrong_context_fails() {
        let mut r = rng();
        let w = Fr::rand(&mut r);
        let p = generator() * w;
        let proof = SchnorrProof::prove(w, p, CTX, &mut r);
        assert!(!proof.verify(p, OTHER));
    }

    #[test]
    fn dleq_valid_proof_verifies() {
        let mut r = rng();
        let w = Fr::rand(&mut r);
        let g1 = generator();
        let g2 = generator() * Fr::rand(&mut r);
        let p1 = g1 * w;
        let p2 = g2 * w;
        let proof = DleqProof::prove(w, g1, p1, g2, p2, CTX, &mut r);
        assert!(proof.verify(g1, p1, g2, p2, CTX));
    }

    #[test]
    fn dleq_mismatched_logs_fail() {
        let mut r = rng();
        let g1 = generator();
        let g2 = generator() * Fr::rand(&mut r);
        let p1 = g1 * Fr::rand(&mut r);
        let p2 = g2 * Fr::rand(&mut r); // independent witness
        let proof = DleqProof::prove(Fr::rand(&mut r), g1, p1, g2, p2, CTX, &mut r);
        assert!(!proof.verify(g1, p1, g2, p2, CTX));
    }

    #[test]
    fn dleq_wrong_context_fails() {
        let mut r = rng();
        let w = Fr::rand(&mut r);
        let g1 = generator();
        let g2 = generator() * Fr::rand(&mut r);
        let proof = DleqProof::prove(w, g1, g1 * w, g2, g2 * w, CTX, &mut r);
        assert!(!proof.verify(g1, g1 * w, g2, g2 * w, OTHER));
    }

    #[test]
    fn fiat_shamir_bits_depend_on_the_context() {
        let points = [generator()];
        assert_ne!(
            fiat_shamir_bits(b"label", CTX, &points, 40),
            fiat_shamir_bits(b"label", OTHER, &points, 40)
        );
    }
}
