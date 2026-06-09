[![Build and Test](https://github.com/devplaybooks/rs_blank/actions/workflows/CI.yaml/badge.svg)](https://github.com/devplaybooks/rs_blank/actions/workflows/CI.yaml)
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg)](CODE_OF_CONDUCT.md)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue?style=flat-square)](LICENSE-APACHE)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0.en.html)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE-MIT)
[![Crates.io Version](https://img.shields.io/crates/v/rs_blank_example.svg)](https://crates.io/crates/rs_blank_example)
[![Rustdocs](https://docs.rs/rs_blank_example/badge.svg)](https://docs.rs/rs_blank_example/)

# pkmental

Trustless, serverless **mental poker** for
[`pkcore`](https://github.com/ImperialBower/pkcore) — a real
[Barnett–Smart](https://doi.org/10.1007/978-3-540-40974-8_29) threshold-ElGamal
card layer plus a signed, hash-linked event log, built so the poker engine, the
cryptography, and the deployment topology each change without touching the other
two.

> Mental poker is the 1979 question of Shamir, Rivest & Adleman: *can we play a
> fair card game with no trusted dealer?* `pkmental` answers it for `pkcore`'s
> deterministic engine. Implements the design in
> [`pkcore/docs/EPIC-79_Mental_Poker.md`](https://github.com/ImperialBower/pkcore/blob/main/docs/EPIC-79_Mental_Poker.md)
> and its source analysis.

## The two seams

Everything that isn't `pkcore` lives behind two traits:

- **`CardCrypto`** — the verifiable *l*-out-of-*l* threshold masking scheme
  (`keygen` / `mask` / `remask` / `unmask`) plus a verifiable shuffle and
  per-card reveal tokens. Swap the impl to change security/curve without
  touching the engine.
- **`Coordinator`** — transport + total ordering of the signed event log. Each
  deployment topology (in-process, relay, mesh, state channel, chain) is one
  impl.

The **engine boundary** is the invariant that keeps `pkcore` crypto-free:
`pkcore` only ever sees a plaintext `Card` (returned by `CardCrypto::decode`
once a card is fully unmasked) and a betting action. Ciphertexts and proofs are
verified at the node boundary (`verify_shuffle`, `verify_reveal_token`, …) and
never enter the transition function.

## What's real

This crate implements **genuine cryptography**, not a mock — over the
prime-order [Pallas](https://o1-labs.github.io/proof-systems/specs/pasta.html)
curve via [arkworks](https://arkworks.rs/):

| Piece | Construction |
|------|------|
| Key setup | Threshold keygen; **Schnorr** proof of knowledge per key share; aggregate key `H = ∑ x_i·G` |
| Card encoding | `pkcore`'s `DECK_ARRAY` fixes the 52-card ↔ group-element bijection; `decode` inverts a precomputed table |
| Mask / remask | ElGamal `(c1, c2) = (r·G, M + r·H)`, with a **Chaum–Pedersen** proof the output re-encrypts the input |
| Reveal tokens | `d_i = x_i·c1` with a **Chaum–Pedersen** DLEQ proof `log_G(pk_i) = log_{c1}(d_i)` |
| Threshold unmask | Subtract the tokens; a *subset* leaves the card `StillMasked`, the *full* set yields a `decode`-able `Card` |
| Verifiable shuffle | Re-mask + permute with a sound, zero-knowledge **cut-and-choose** proof (see below) |
| Event log | `SignedEvent` = **Ed25519** signature over a **SHA-256** hash-chained envelope |

Two `CardCrypto` backends ship:

- **`ElGamalCrypto`** — the real backend above.
- **`PlaintextCrypto`** — a fast mock: cards in the clear, but with faithful
  *l*-out-of-*l* padlock accounting, so threshold tests stay meaningful while
  iterating on the engine glue.

## The verifiable shuffle (cut-and-choose)

Proving a shuffle is a true permutation (no card added, dropped, or duplicated)
*without revealing the permutation* is the hard part of mental poker.
`pkmental` uses the **Sako–Kilian cut-and-choose** argument rather than the more
efficient Bayer–Groth: for each of `ROUNDS` rounds the prover publishes an
independent intermediate shuffle, and a Fiat–Shamir challenge bit forces it to
reveal *one* linkage — input→intermediate **or** intermediate→output, never
both. A dishonest output survives a round with probability ≤ ½, so the soundness
error is `2^-ROUNDS` (default `ROUNDS = 40`). It is genuinely sound and
zero-knowledge; the trade-off versus Bayer–Groth is proof size and speed, which
is fine for a 52-card deck.

## Run it

Requires Rust ≥ 1.94.1 (edition 2024), matching `pkcore`.

```bash
cargo test                 # all unit, doc, and integration tests
cargo test --release       # ~20× faster: the cut-and-choose proofs are heavy in debug
```

The headline integration test, `tests/round.rs`, plays a full heads-up deal over
the real backend — keygen → mask → verifiable shuffle ×2 → deal hole cards
(reveal-to-one) → reveal the board (reveal-to-all) — and asserts the threshold
property and deck integrity:

```
$ cargo test --release --test round -- --nocapture
seat0 hole: 4♥ 7♣
seat1 hole: A♣ 4♣
board: 7♠ K♥ 7♥ 9♦ 8♣
test two_seat_deal_and_reveal ... ok
```

## How this maps to Barnett–Smart

| Protocol step | `CardCrypto` method |
|---|---|
| 0. Key setup (+ Schnorr PoK) | `keygen` / `verify_key` / `aggregate` |
| 1. Init deck (trivial encryptions) | `encode` |
| 2. Shuffle round-robin (re-mask + permute + proof) | `shuffle` / `verify_shuffle` |
| 4. Reveal hole card to one seat | `reveal_token` (all but `j`) → `unmask` → recipient adds theirs |
| 5. Reveal community card to all | `reveal_token` (all seats) → `unmask` → `decode` |
| 6. Showdown | the withheld `reveal_token`, now published |

## Scope & next steps

This crate is the **card-crypto + coordination** layer. It stops at handing a
plaintext `Card` to the engine boundary. To turn it into a live serverless
table:

1. **Engine glue.** Feed each `decode`d `Card` and each betting `EventPayload::Action`
   into `pkcore`'s `TableNoCell`, flipping the slot's `Visibility` to `Up`. Keep
   the transition function crypto-free.
2. **Networked transport.** Add a `RelayCoordinator` / `ChannelCoordinator`
   (EPIC-79 topologies #3 / #5); make `publish` / `next_event` async over a real
   socket.
3. **Liveness.** Add the timeout + forfeiture path for when a required
   `ToSeat` / `ToAll` reveal stalls because a seat went offline — the dropout
   problem `(n, n)` threshold decryption can't solve alone.
4. **Stronger shuffle (optional).** Swap the cut-and-choose proof for a
   Bayer–Groth argument if proof size/speed matters.

### Non-goals

No real-money settlement (mental poker makes the *cards* trustless, not the
*money* — that needs on-chain escrow), and no collusion prevention (side-channel
hand-sharing is unsolvable by cryptography).

## License

MIT OR Apache-2.0, matching `pkcore`.
