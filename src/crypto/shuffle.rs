//! A sound, zero-knowledge **cut-and-choose** verifiable shuffle.
//!
//! Re-masking and permuting a deck is easy; *proving* the output is a genuine
//! permutation of the input (no card added, dropped, or duplicated) without
//! revealing the permutation is the hard part. Bayer–Groth does it in
//! `O(√n)`; here we use the simpler Sako–Kilian cut-and-choose, which is sound
//! and zero-knowledge and which we can implement from scratch with confidence.
//!
//! For each of `ROUNDS` rounds the prover publishes an independent intermediate
//! shuffle `E_j` of the input. A Fiat–Shamir challenge bit then forces the
//! prover to reveal *one* linkage:
//!
//! - bit 0: how `E_j` is a shuffle of the **input**, or
//! - bit 1: how the **output** is a shuffle of `E_j`.
//!
//! If the output is *not* a real shuffle of the input, no single `E_j` can be
//! both a valid shuffle of the input and a valid pre-image of the output (else
//! composition would make the output a valid shuffle of the input). So a cheat
//! survives a round with probability ≤ 1/2, and `ROUNDS` rounds drive the
//! soundness error to `2^-ROUNDS`. Revealing only one linkage per round leaks
//! nothing about the real permutation.

use ark_pallas::{Fr, Projective};
use ark_std::UniformRand;
use rand::RngCore;

use super::MpError;
use super::elgamal::{AggregateKey, ElGamalCrypto, MaskedCard};
use super::sigma::fiat_shamir_bits;
use crate::wire::{Wire, WireError};

/// Number of cut-and-choose rounds; soundness error is `2^-ROUNDS`.
pub const ROUNDS: usize = 40;

/// One round's revealed linkage: a permutation and the per-card re-mask
/// randomness that maps one deck onto another. The challenge bit decides which
/// pair of decks it links.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RoundResponse {
    perm: Vec<usize>,
    rand: Vec<Fr>,
}

/// Proof that one deck is a permutation-plus-re-mask of another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShuffleProof {
    intermediates: Vec<Vec<MaskedCard>>,
    responses: Vec<RoundResponse>,
}

/// Draw a uniformly random permutation of `0..n` (Fisher–Yates).
fn random_permutation(n: usize, rng: &mut impl RngCore) -> Vec<usize> {
    let mut p: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        // `_ % (i + 1)` is < i + 1 <= n <= usize::MAX, so the cast is exact.
        #[allow(clippy::cast_possible_truncation)]
        let j = (rng.next_u64() % (i as u64 + 1)) as usize;
        p.swap(i, j);
    }
    p
}

/// Invert a permutation: `inv[p[i]] = i`.
fn invert(p: &[usize]) -> Vec<usize> {
    let mut inv = vec![0usize; p.len()];
    for (i, &pi) in p.iter().enumerate() {
        inv[pi] = i;
    }
    inv
}

/// Is `p` a permutation of `0..n`?
fn is_permutation(p: &[usize], n: usize) -> bool {
    if p.len() != n {
        return false;
    }
    let mut seen = vec![false; n];
    for &x in p {
        if x >= n || seen[x] {
            return false;
        }
        seen[x] = true;
    }
    true
}

/// Apply `out[i] = remask(deck[perm[i]], rand[i])`.
fn apply(agg: &AggregateKey, deck: &[MaskedCard], perm: &[usize], rand: &[Fr]) -> Vec<MaskedCard> {
    perm.iter()
        .zip(rand.iter())
        .map(|(&src, &a)| ElGamalCrypto::remask_with(agg, &deck[src], a))
        .collect()
}

/// Flatten decks into a point sequence for the Fiat–Shamir challenge.
fn transcript_points(
    input: &[MaskedCard],
    output: &[MaskedCard],
    intermediates: &[Vec<MaskedCard>],
) -> Vec<Projective> {
    let mut pts = Vec::new();
    let mut push = |deck: &[MaskedCard]| {
        for c in deck {
            pts.push(c.c1);
            pts.push(c.c2);
        }
    };
    push(input);
    push(output);
    for e in intermediates {
        push(e);
    }
    pts
}

/// Shuffle `deck` under `agg` and prove it, bound to `ctx`.
///
/// `ctx` is the caller's context (see [`Binding`](crate::Binding)): the table,
/// the hand and the position of this shuffle in the shuffle order. It is hashed
/// into the challenge bits, so the proof is worthless anywhere else.
pub fn prove(
    agg: &AggregateKey,
    deck: &[MaskedCard],
    ctx: &[u8],
    rng: &mut impl RngCore,
) -> (Vec<MaskedCard>, ShuffleProof) {
    let n = deck.len();

    // The real shuffle: pi[i] = source index for output position i.
    let pi = random_permutation(n, rng);
    let rho: Vec<Fr> = (0..n).map(|_| Fr::rand(rng)).collect();
    let output = apply(agg, deck, &pi, &rho);

    // Per round, an independent intermediate shuffle E_j of the input.
    let mut intermediates = Vec::with_capacity(ROUNDS);
    let mut sigmas = Vec::with_capacity(ROUNDS);
    let mut alphas = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let sigma = random_permutation(n, rng);
        let alpha: Vec<Fr> = (0..n).map(|_| Fr::rand(rng)).collect();
        intermediates.push(apply(agg, deck, &sigma, &alpha));
        sigmas.push(sigma);
        alphas.push(alpha);
    }

    // Fiat–Shamir: bits bound to input, output, and every intermediate.
    let bits = fiat_shamir_bits(
        b"pkmental/shuffle",
        ctx,
        &transcript_points(deck, &output, &intermediates),
        ROUNDS,
    );

    let mut responses = Vec::with_capacity(ROUNDS);
    for j in 0..ROUNDS {
        let sigma = &sigmas[j];
        let alpha = &alphas[j];
        let response = if bits[j] {
            // Reveal E_j -> output. tau[i] = sigma^{-1}[pi[i]],
            // b[i] = rho[i] - alpha[tau[i]].
            let sigma_inv = invert(sigma);
            let tau: Vec<usize> = (0..n).map(|i| sigma_inv[pi[i]]).collect();
            let b: Vec<Fr> = (0..n).map(|i| rho[i] - alpha[tau[i]]).collect();
            RoundResponse { perm: tau, rand: b }
        } else {
            // Reveal input -> E_j.
            RoundResponse {
                perm: sigma.clone(),
                rand: alpha.clone(),
            }
        };
        responses.push(response);
    }

    (
        output,
        ShuffleProof {
            intermediates,
            responses,
        },
    )
}

/// Verify a shuffle proof under `ctx`.
///
/// # Errors
/// Returns [`MpError::DeckLength`] if decks disagree in length, or
/// [`MpError::BadProof`] if any round's revealed linkage is wrong — which is
/// also what a proof replayed from another hand or another round looks like,
/// because the wrong `ctx` produces different challenge bits.
pub fn verify(
    agg: &AggregateKey,
    input: &[MaskedCard],
    output: &[MaskedCard],
    ctx: &[u8],
    proof: &ShuffleProof,
) -> Result<(), MpError> {
    let n = input.len();
    if output.len() != n {
        return Err(MpError::DeckLength {
            expected: n,
            got: output.len(),
        });
    }
    if proof.intermediates.len() != ROUNDS || proof.responses.len() != ROUNDS {
        return Err(MpError::BadProof("shuffle round count"));
    }
    for e in &proof.intermediates {
        if e.len() != n {
            return Err(MpError::DeckLength {
                expected: n,
                got: e.len(),
            });
        }
    }

    let bits = fiat_shamir_bits(
        b"pkmental/shuffle",
        ctx,
        &transcript_points(input, output, &proof.intermediates),
        ROUNDS,
    );

    for ((bit, e_j), resp) in bits.iter().zip(&proof.intermediates).zip(&proof.responses) {
        if !is_permutation(&resp.perm, n) || resp.rand.len() != n {
            return Err(MpError::BadProof("shuffle response shape"));
        }
        let recomputed = if *bit {
            // bit 1: output must be E_j permuted+re-masked.
            apply(agg, e_j, &resp.perm, &resp.rand)
        } else {
            // bit 0: E_j must be input permuted+re-masked.
            apply(agg, input, &resp.perm, &resp.rand)
        };
        let target: &[MaskedCard] = if *bit { output } else { e_j };
        if recomputed.as_slice() != target {
            return Err(MpError::BadProof("shuffle linkage"));
        }
    }
    Ok(())
}

impl Wire for RoundResponse {
    fn write(&self, out: &mut Vec<u8>) {
        self.perm.write(out);
        self.rand.write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            perm: Vec::<usize>::read(input)?,
            rand: Vec::<Fr>::read(input)?,
        })
    }
}

impl Wire for ShuffleProof {
    fn write(&self, out: &mut Vec<u8>) {
        self.intermediates.write(out);
        self.responses.write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self, WireError> {
        Ok(Self {
            intermediates: Vec::<Vec<MaskedCard>>::read(input)?,
            responses: Vec::<RoundResponse>::read(input)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::Binding;
    use crate::crypto::CardCrypto;

    const CTX: &[u8] = b"table 7 / hand 1 / round 0";

    fn agg_and_deck() -> (ElGamalCrypto, AggregateKey, Vec<MaskedCard>) {
        let mut rng = ark_std::test_rng();
        let crypto = ElGamalCrypto::new();
        let bind = Binding::new(7, 1);
        let (_, pk0, _) = crypto.keygen(&bind, 0, &mut rng);
        let (_, pk1, _) = crypto.keygen(&bind, 1, &mut rng);
        let agg = crypto.aggregate(&[pk0, pk1]);
        let deck: Vec<MaskedCard> = pkcore::deck::DECK_ARRAY
            .iter()
            .map(|&c| crypto.mask(&agg, &crypto.encode(c), &mut rng).0)
            .collect();
        (crypto, agg, deck)
    }

    #[test]
    fn honest_shuffle_verifies() {
        let mut rng = ark_std::test_rng();
        let (_, agg, deck) = agg_and_deck();
        let (out, proof) = prove(&agg, &deck, CTX, &mut rng);
        assert_eq!(out.len(), 52);
        assert!(verify(&agg, &deck, &out, CTX, &proof).is_ok());
    }

    #[test]
    fn tampered_output_is_rejected() {
        let mut rng = ark_std::test_rng();
        let (_, agg, deck) = agg_and_deck();
        let (mut out, proof) = prove(&agg, &deck, CTX, &mut rng);
        // Swap two output cards: still 52 cards, but no longer matches the proof.
        out.swap(0, 1);
        assert!(verify(&agg, &deck, &out, CTX, &proof).is_err());
    }

    #[test]
    fn duplicated_card_is_rejected() {
        let mut rng = ark_std::test_rng();
        let (_, agg, deck) = agg_and_deck();
        let (mut out, proof) = prove(&agg, &deck, CTX, &mut rng);
        out[5] = out[6]; // inject a duplicate
        assert!(verify(&agg, &deck, &out, CTX, &proof).is_err());
    }

    #[test]
    fn a_proof_from_another_context_is_rejected() {
        let mut rng = ark_std::test_rng();
        let (_, agg, deck) = agg_and_deck();
        let (out, proof) = prove(&agg, &deck, CTX, &mut rng);
        // Identical decks, identical proof — only the context moves.
        assert!(verify(&agg, &deck, &out, b"table 7 / hand 2 / round 0", &proof).is_err());
    }
}
