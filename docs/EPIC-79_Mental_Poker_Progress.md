# EPIC-79 Mental Poker — Progress Report & Quality Evaluation (`pkmental`)

**Date:** 2026-08-22
**Evaluated at:** `753b579` on `main` ("init and clippy", 2026-06-08) — the
only code commit in this repo; the working tree is clean.
**Against:** [`pkcore/docs/epics/EPIC-79_Mental_Poker.md`](../../pkcore/docs/epics/EPIC-79_Mental_Poker.md)
(the design spike) and its children
[`EPIC-79a_Real_Cryptography_Backend.md`](../../pkcore/docs/epics/EPIC-79a_Real_Cryptography_Backend.md)
/ [`EPIC-79b_Sealed_Deck.md`](../../pkcore/docs/epics/EPIC-79b_Sealed_Deck.md).
**Sibling:** `pkcore` v0.7.1 at `14245b53` (2026-08-22), resolved via
`pkcore = { path = "../pkcore" }` (`Cargo.toml:15`).
**Toolchain:** rustc 1.97.1 / cargo 1.97.1 (crate pins `rust-version = "1.94.1"`, edition 2024).
**Note:** EPIC-79's *consolidation note* (2026-08-14) and EPIC-79b (2026-08-18)
post-date this code by two months. Neither EPIC's Status table has been
reconciled against what is in this repo.
**Update (2026-08-23):** two follow-up passes have since been done — see
[Follow-up: Option A remediation](#follow-up-option-a-remediation-uncommitted)
(recommendations 1–2, landed as `c3b09aa`) and
[Follow-up: recommendations 3–6](#follow-up-recommendations-36-2026-08-23)
(the token-verification hole, context binding, key hygiene, doc debt; landed as
`8736afd`) at the end. Everything above this line remains the evaluation **as of `753b579`** and
is deliberately left unedited — including two claims the second pass proved
stale:

- Every statement below that EPIC-79b has **"nothing landed"** was true on
  2026-08-18 and is false now. As of pkcore `8635a665` (2026-08-23), EPIC-79b
  Phases 0–2, 4a–4c and 5a–5d are **Complete**. See
  [EPIC-79b, reconciled](#epic-79b-reconciled) below.
- The *Still open from the recommendations* list closing the first follow-up is
  superseded: 3, 4, 5 and 6 are now done.

---

## Executive summary

`pkmental` is the `pkcore-mp` spike promoted into a real crate, and it goes
further than EPIC-79 Phase 1 asked: the `CardCrypto` seam has a **genuine
threshold-ElGamal backend** over Pallas with Schnorr / Chaum–Pedersen proofs
and a sound cut-and-choose verifiable shuffle, adversarially tested. That is
EPIC-79 Phases 3, 4 and 5 — in substance — landed in one commit.

What it does **not** do is the thing EPIC-79 Phase 1 is actually for: *wire
the crypto to the engine and the transport*. `pkcore` is consumed only for
`Card` and `DECK_ARRAY`; `TableNoCell` / `TableAction` are never touched. The
typed `EventPayload` schema exists but is dead code — it has no serializer and
no derives, so it cannot be placed in a `SignedEvent`, and no test ever sends a
crypto payload through the `Coordinator`. The two halves of the crate never
meet. CI as committed cannot run (path dependency on a sibling repo that the
Actions checkout doesn't have), and `cargo deny` fails on transitive pkcore
dependencies.

**Status:** crypto kernel real and tested; coordination half a skeleton; no
engine integration; 75 days dormant.
**Overall grade:** **B−** — *"a working heart with no body to pump for."*

---

## Timeline & activity

| Period | Activity |
|---|---|
| 2026-06-08 | `01b8f60` "Initial commit" (Christoph) — `rs_blank` template scaffold (README, Makefile, CI, licenses incl. GPL-3). |
| 2026-06-08 | `753b579` "init and clippy" (folkengine) — the entire crate: 16 files, +2,268 / −896 lines. Drops `LICENSE-GPL3.0`, adds all `src/` and `tests/`. |
| 2026-06-09 → 2026-08-22 | **No commits.** 75 days dormant. |
| 2026-08-14 | (pkcore) EPIC-79 consolidation note archives the spike workspace to `docs/files/mentalpoker/`. |
| 2026-08-18 | (pkcore) EPIC-79b *Sealed Deck* written — the pkcore-side boundary this crate is meant to plug into. Status: nothing landed. |

## Size & shape

| Measure | Value |
|---|---|
| Rust source (`src/`) | 1,775 lines across 10 files |
| Tests (`tests/`) | 228 lines, 2 files |
| Test count | 22 unit + 3 integration + 4 doc = **29** |
| Direct deps | `pkcore` (path), `ark-{ec,ff,pallas,serialize,std}` 0.6, `ed25519-dalek` 2, `sha2`, `rand` 0.8, `thiserror` 2 |
| Relationship to spike | Restructured, not copied: spike was one `src/lib.rs` + `src/card.rs` + `tests/round.rs` with a stubbed `Card`; `pkmental` splits into `coordinator/`, `crypto/{elgamal,plaintext,shuffle,sigma}`, `encode`, `event` and uses the real `pkcore::card::Card`. `src/lib.rs` differs from the spike by 403 lines, `tests/round.rs` by 159. |
| pkcore surface used | `pkcore::card::Card`, `pkcore::deck::DECK_ARRAY` only (`src/encode.rs:20-21`, `src/crypto/mod.rs:26`). No engine types. |

Module map:

| File | Lines | Role |
|---|---|---|
| `src/crypto/mod.rs` | 158 | `CardCrypto` trait (`:49`), `MpError` (`:31`) |
| `src/crypto/elgamal.rs` | 295 | `ElGamalCrypto` — the real backend (`:68`) |
| `src/crypto/sigma.rs` | 226 | `SchnorrProof` (`:56`), `DleqProof` (`:91`), `fiat_shamir_bits` (`:144`) |
| `src/crypto/shuffle.rs` | 277 | cut-and-choose shuffle `prove` (`:116`) / `verify` (`:182`), `ROUNDS = 40` (`:32`) |
| `src/crypto/plaintext.rs` | 223 | `PlaintextCrypto` mock with padlock accounting (`:40`) |
| `src/encode.rs` | 134 | `Card ↔ G·(i+1)` bijection over `DECK_ARRAY` (`:34`) |
| `src/event.rs` | 194 | `EventPayload<C, A>` (`:47`), `SignedEvent` (`:88`) |
| `src/coordinator/mod.rs` | 40 | `Coordinator` trait (`:21`) |
| `src/coordinator/in_proc.rs` | 148 | `InProcCoordinator` (`:41`) |
| `tests/round.rs` | 166 | two-seat deal/reveal over the **real** backend |
| `tests/coordinator.rs` | 62 | ordered, chained, signature-verified replay |

## Verification results

All commands run on 2026-08-22 at `753b579`.

| Check | Result |
|---|---|
| `cargo test --release` | ✅ **29 passed, 0 failed** (22 unit / 2 `coordinator` / 1 `round` / 4 doc) |
| `cargo test --test round` (debug) | ✅ passes, **42.1 s** (release: 2.4 s — ~17×; README's "~20×" claim holds) |
| `cargo clippy -- -Dclippy::all -Dclippy::pedantic` (CI's exact command, lib only) | ✅ clean |
| `cargo clippy --all-targets -- -Dclippy::all -Dclippy::pedantic` | ❌ **4 errors** in `tests/round.rs` (`trivially_copy_pass_by_ref` ×2, `doc_markdown` ×2) |
| `cargo clippy --all-targets -- -D warnings` | ❌ 18 errors — `#![warn(clippy::unwrap_used)]` in `src/lib.rs:1` fires inside `#[cfg(test)]` modules (`src/crypto/plaintext.rs:215,220`, `src/crypto/elgamal.rs:240,257,271`, `src/coordinator/in_proc.rs:136-145`) |
| `cargo fmt --all -- --check` | ✅ clean |
| `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --document-private-items` | ✅ clean |
| `cargo build --no-default-features` | ✅ (crate has no features) |
| `cargo build --target wasm32-unknown-unknown` | ✅ `libpkmental.rlib` produced — EPIC-79a's wasm goal holds today |
| `cargo deny check` | ❌ **3 errors**: yanked `spin 0.9.8` (via `cardpack → fluent-templates → flume`), 1 RUSTSEC vulnerability (`crossbeam-epoch` `fmt::Pointer`), `colored 3.1.1` MPL-2.0 not in `deny.toml` allow-list. All transitive through `pkcore`. |
| GitHub Actions `.github/workflows/CI.yaml` | ❌ **cannot pass as committed** — see *CI is structurally broken* below. Not run; reasoned from the manifest. |
| Miri job (`cargo miri test`) | ⚠️ not run locally; arkworks field arithmetic under Miri with a 45-min timeout is unlikely to finish. Unverified. |
| Mutation / coverage (`make mutants`, `make coverage`) | ⚠️ not run. |

### CI is structurally broken

1. `Cargo.toml:15` — `pkcore = { path = "../pkcore" }` with no `version`. An
   Actions checkout of `pkmental` has no `../pkcore`, so every job fails at
   dependency resolution before compiling a line.
2. `.github/workflows/CI.yaml:20` — matrix pins `rust: [beta, stable, 1.85.0]`
   while `Cargo.toml:5` declares `rust-version = "1.94.1"`. The 1.85 job would
   refuse the crate even if the path resolved.
3. The `deny` job runs `cargo-deny-action` against the failing `deny.toml`
   above.
4. `README.md:1-7` — badges still point at `devplaybooks/rs_blank`,
   `rs_blank_example` on crates.io/docs.rs, and a **GPL v3** badge although the
   crate is `MIT OR Apache-2.0` (`Cargo.toml:6`) and `LICENSE-GPL3.0` was
   deleted in `753b579`.

## What works today

A consumer can, with no network and no engine:

- **Generate threshold keys with rogue-key protection.** `ElGamalCrypto::keygen`
  returns `(x_i, h_i, SchnorrProof)`; `verify_key` checks the PoK
  (`src/crypto/elgamal.rs:99-112`). `aggregate` sums shares (`:114`).
- **Encode the 52-card universe as distinct group elements.** `DECK_ARRAY[i] ↔ G·(i+1)`
  (`src/encode.rs:34`), inverted by a `OnceLock` table (`:39`). Tests prove
  all 52 round-trip and are distinct (`:108-130`).
- **Mask / remask with a correctness proof.** ElGamal `(r·G, M + r·H)` plus a
  DLEQ proof that `(Δc1, Δc2)` share witness `r` (`src/crypto/elgamal.rs:134-170`).
- **Verifiably shuffle** a 52-card deck with a cut-and-choose proof;
  swapping two outputs or duplicating a card is rejected
  (`src/crypto/shuffle.rs:251-275`).
- **Deal to one seat and reveal to all** via reveal tokens with Chaum–Pedersen
  proofs; a recipient's card stays `StillMasked` until their own token is
  applied (`tests/round.rs:66-75`; `src/crypto/elgamal.rs:262-273`).
- **Sign and chain events.** `SignedEvent` = Ed25519 over
  `SHA-256(seq ‖ prev_hash ‖ author ‖ len ‖ payload)`; `chain_hash` binds the
  signature (`src/event.rs:104-153`). Forged signer, tampered payload, and
  broken chain are all caught (`src/event.rs:166-190`, `tests/coordinator.rs:50-61`,
  `src/coordinator/in_proc.rs:124-128`).
- **Replay an ordered log** across subscribers with independent cursors
  (`src/coordinator/in_proc.rs:58-63`, `tests/coordinator.rs:16-47`).
- **Swap the backend.** `PlaintextCrypto` models the padlock accounting
  faithfully (`src/crypto/plaintext.rs:93-106`, `:177-186`) so engine glue can
  be developed without curve arithmetic.

## Mapping to EPIC-79's phased roadmap

EPIC-79 commits only to Phase 0 and says each later phase is "a future,
separately-approved epic" (`EPIC-79:598-599`). This repo is, de facto, that
implementation — unevenly.

| EPIC-79 phase | Asked for | Landed in `pkmental` | Verdict |
|---|---|---|---|
| **0** Design + decision gate | this document | — | Complete (in pkcore) |
| **1** Seams + reference harness (topology #1) | `CardCrypto` + `Coordinator` traits; `PlaintextCrypto` + `InProcCoordinator` **"wired to pkcore's `TableNoCell` / `TableAction`"** | Traits ✅ (`src/crypto/mod.rs:49`, `src/coordinator/mod.rs:21`); both mocks ✅. **Engine wiring ❌** — no `TableNoCell`/`TableAction` reference anywhere in `src/` or `tests/`. `EventPayload<C, A = ()>` leaves the engine action slot defaulted to unit (`src/event.rs:47`). | 🟡 Partial |
| **2** `mental-log` + relay (topology #3) | `SignedEvent` (Ed25519 + SHA-256) behind a pkcore `mental-log` feature gate; `RelayCoordinator` | Envelope ✅ but in `pkmental`, not pkcore — pkcore's `[features]` has no `mental-log`. Envelope omits `table_id` / `hand_id` from the schema (`EPIC-79:325-333` vs `src/event.rs:88-98`). `RelayCoordinator` ❌. | 🟡 Partial, relocated |
| **3** Real `CardCrypto` over arkworks | keygen + Schnorr PoK, aggregate `h`, trivial deck init | ✅ `src/crypto/elgamal.rs:99-118` | ✅ Complete |
| **4** Verifiable shuffle | round-robin remask + permute + **Bayer–Groth** argument | ✅ sound shuffle, but **cut-and-choose** (`src/crypto/shuffle.rs:1-22`), soundness `2^-40`, proof = 40 intermediate decks (**220 KB measured** once serialized — see the remediation section) | ✅ Complete with a substitution |
| **5** Threshold deal/reveal | `PartialDecrypt` + Chaum–Pedersen; `ToSeat` / `ToAll`; showdown | ✅ `reveal_token` / `verify_reveal_token` / `unmask` (`src/crypto/elgamal.rs:191-226`); both targets exercised in `tests/round.rs:53-56`. Showdown (publishing the *withheld* token later) has no dedicated test. | ✅ Complete (showdown untested) |
| **6** Recovery + settlement (topology #5) | timeout/forfeiture; `ChannelCoordinator` | Nothing. README lists it as next step 3 (`README.md:123-126`). | ❌ Not started |

### Decision gates (EPIC-79 exit criteria, `:763-781`)

| Gate | EPIC-79 says | Code says |
|---|---|---|
| 1. Crypto crate strategy | pending: depend / vendor / reimplement | **Reimplemented on raw arkworks** (`Cargo.toml:18-22`). No Geometry code. |
| 2. Curve / group | pending: Ristretto vs pairing-friendly | **Pallas** (`ark-pallas`), prime-order, not pairing-friendly — forecloses the SNARK-shuffle path (#6) unless swapped. EPIC-79a's Phase-0 ADR was never written. |
| 3. Shuffle scheme + proof-vs-argument | pending: Neff / Bayer–Groth / SNARK | **Neither** — cut-and-choose, statistical soundness `2^-40` per `ROUNDS` (`src/crypto/shuffle.rs:32`). Made non-interactive by Fiat–Shamir (`:141`). |
| 4. Deployment topology | pending; recommend `1 → 3 → 5` | Only **#1** exists. Trait is sync (`src/coordinator/mod.rs:11-12` notes async is for later). |
| 5. Dropout / forfeiture | pending | Unresolved; no timeout concept in the schema. |

Three of five gates were resolved *by writing code* rather than by the
approval step EPIC-79 describes. That is fine for a reference
implementation, but the EPIC's Status table (`EPIC-79:72-89`) still reads
"Decision pending" for all of them and "Designed" for `pkmental`, and
EPIC-79a's header still says **Status: Proposed**. Both are stale.

### Against EPIC-79a's Phase 1 checklist

| 79a Phase 1 item | State |
|---|---|
| Group + encoding (hash-to-curve, domain-separated labels) | 🟡 encoding exists but is `G·(i+1)` (`src/encode.rs:34`), not hash-to-curve. Cryptographically fine for ElGamal (message structure is irrelevant to CPA security); diverges from spec. |
| Keys with Schnorr PoK | ✅ |
| Mask / remask with Chaum–Pedersen | ✅ |
| Reveal tokens with DLEQ; **`verify_reveal_token` mandatory before `unmask` accepts** | 🟡 proof exists; **`unmask` does not verify** (`src/crypto/elgamal.rs:217-226` sums `t.d` unchecked). The trait doc (`src/crypto/mod.rs:139-142`) does not say the caller must verify first. `tests/round.rs:60-63` does it by hand. |
| Transcripts bind protocol version, table id, hand id, deck position, keys | ❌ transcripts bind only the algebraic statement (`src/crypto/sigma.rs:67-72`, `:130-133`, `:144-164`). No version, table, hand, or slot. Cross-hand / cross-slot replay of a token is not ruled out at the proof layer. |
| `OsRng` only; `zeroize` secrets; `ToyRng` firewalled | ❌ no `zeroize` dependency; `SecretKey` is `Copy + Debug` (`src/crypto/elgamal.rs:29-30`) so it can be printed and duplicated freely. RNG is caller-supplied (`impl RngCore`), which is correct, but nothing guides toward `OsRng`. |
| Port property tests; round test green on **both** backends via a generic harness | 🟡 round test runs only on `ElGamalCrypto` (`tests/round.rs:84`); `PlaintextCrypto` has its own small unit test (`src/crypto/plaintext.rs:203-222`). No generic harness. |
| `#![forbid(unsafe_code)]` | ❌ absent from `src/lib.rs:1-13` |
| wasm32 build | ✅ builds (verified above) |
| README states honest-shuffle assumption | n/a — shuffle is real, README says so (`README.md:65-77`) |

## Quality evaluation

**Strengths**

- **The crypto is real and the negative tests are the right ones.** Tampered
  shuffle output, duplicated card, wrong-key reveal token, mismatched DLEQ,
  wrong-point Schnorr, forged signature, tampered payload, broken chain —
  each has a test that asserts rejection (`src/crypto/shuffle.rs:251-275`,
  `src/crypto/elgamal.rs:286-294`, `src/crypto/sigma.rs:186-222`,
  `src/event.rs:166-190`, `src/coordinator/in_proc.rs:124-128`). This is the
  Gold Standard: a real behavioral regression would flip a passing test red.
- **The threshold property is asserted, not assumed.** Both backends test
  that `n−1` tokens leave the card `StillMasked` (`src/crypto/elgamal.rs:262-273`,
  `src/crypto/plaintext.rs:213-216`, `tests/round.rs:71`).
- **The seam is honest.** `CardCrypto` has associated types for every
  artifact; the mock and the real backend implement the identical trait;
  `tests/round.rs` is written against the trait's associated types
  (`:19-26`) so a third backend drops in.
- **Module-level docs explain the math** (`src/crypto/elgamal.rs:1-15`,
  `src/crypto/shuffle.rs:1-22`, `src/crypto/sigma.rs:1-16`). The soundness
  argument for cut-and-choose is stated in the code where it is implemented.
- **Lint posture is strict** — `clippy::pedantic`, `unwrap_used`,
  `expect_used` warned crate-wide (`src/lib.rs:1`); the three `expect`s in
  library code are each `#[allow]`ed with a one-line justification
  (`src/encode.rs:27-29`, `:80-82`; `src/crypto/sigma.rs:43-45`, `:150-152`).
- **It builds for wasm32** with no effort spent on it.

**Weaknesses**

- **`EventPayload` is dead code.** It has no `derive` at all
  (`src/event.rs:47`) — not `Debug`, not `Clone` — and there is no
  serializer, while `SignedEvent.payload` is `Vec<u8>` (`src/event.rs:96`).
  Nothing in `src/` or `tests/` constructs one. The integration tests push
  literal `b"shuffle"` bytes (`tests/coordinator.rs:29`). So the claim that
  "the crypto layer and the engine compose" (EPIC-79 Phase 1's purpose) is
  **unproven** — the two halves of this crate have never been in the same
  test.
- **No engine glue, and it is blocked upstream.** Feeding a `decode`d `Card`
  into `TableNoCell` needs a deck pkcore cannot read — that is EPIC-79b,
  which has **nothing landed** as of `9afddb83` / 2026-08-18
  (`EPIC-79b:66-67`). Until then `pkmental` can only ever stop at the
  boundary, as `README.md:111-116` admits.
- **`unmask` trusts its tokens** (`src/crypto/elgamal.rs:217-226`). A
  malicious seat can submit a garbage `d` and silently corrupt the unmask; the
  honest peer only finds out because `decode` fails, with no attribution of
  *who* cheated. EPIC-79a wanted verification mandatory at this call.
- **Envelope and transcripts are under-bound.** `SignedEvent` lacks
  `table_id` / `hand_id` / version byte (`src/event.rs:88-98`); the
  Fiat–Shamir transcripts lack table / hand / slot context. A reveal token
  for slot *i* verifies for any ciphertext equal to slot *i*'s, and an event
  from hand A chains onto hand B's genesis if the seq matches. EPIC-79a
  Phase 4's "cross-context replay tests" would fail today.
- **`SecretKey` is `Copy + Debug`** (`src/crypto/elgamal.rs:29-30`). A stray
  `{:?}` prints the secret scalar. No `zeroize`.
- **`InProcCoordinator` is `Rc<RefCell<_>>`** (`src/coordinator/in_proc.rs:42`)
  — `!Send`, so it cannot be the seam a threaded or async relay grows from;
  the EPIC's own table says every topology is "one impl" of this trait.
  `publish` checks only `prev_hash` (`:88`): no `seq` monotonicity, no
  signature, no author-is-on-turn check. Acceptable for topology #1, but the
  trait doc (`src/coordinator/mod.rs:24-26`) promises nothing more either.
- **Cut-and-choose is the expensive choice.** `2^-40` soundness is below the
  usual `2^-128` bar; the proof carries 40 full intermediate decks
  (`src/crypto/shuffle.rs:44-47`); debug-mode round is 42 s. Fine for a
  reference harness, unsuitable for the QR transport EPIC-79 sketches
  (`EPIC-79:526-531` already rules out even a Bayer–Groth proof per frame).
- **Doc-example coverage misses CLAUDE.md.** 17 `pub fn`s have no
  `# Examples` block, including every method on `SignedEvent`
  (`src/event.rs:116`, `:136`, `:144`), `InProcCoordinator::{new,subscribe,len,is_empty}`,
  and `ElGamalCrypto::new`. (`shuffle::{prove,verify}`, `sigma::*` are `pub`
  in private modules — effectively crate-private, so less pressing.) Only 4
  doc tests exist.
- **Test-target lint debt.** `cargo clippy --all-targets` fails on 4 pedantic
  findings in the `tests/round.rs` helper signatures (`masked_shuffled_deck`, `reveal`: `&ElGamalCrypto` / `&AggregateKey` are
  0-byte and `Copy`) and two undelimited identifiers in doc comments.
- **CI and metadata are template residue** — see *CI is structurally broken*.
- **The EPICs are stale** against this code (see decision-gate table).

## Risk register

| Risk | Severity | Note |
|---|---|---|
| Crypto and coordination never composed in a test | **High** | The one thing Phase 1 exists to prove. `EventPayload` cannot even be serialized. Cheap to fix; until fixed the crate is two libraries in a trench coat. |
| Engine glue blocked on EPIC-79b | **High** | pkcore has no sealed deck; nothing landed. `pkmental` cannot progress past the boundary without it. Schedule dependency, not a code defect. |
| Under-bound transcripts / envelope (no table/hand/slot/version) | **High** (before any real play) | Replay and cross-context reuse. EPIC-79a Phase 1 + 4 items. Must land before topology #3. |
| CI cannot run | Med | Path dep, 1.85 matrix, failing `deny`. Every push is red (or would be, if Actions is even enabled). |
| `unmask` accepts unverified tokens | Med | Safety depends on every caller remembering `verify_reveal_token`. Fold the check in or make the type system force it (verified-token newtype). |
| Secret-key hygiene (`Copy`, `Debug`, no `zeroize`) | Med | Only matters once keys are long-lived; trivial now, painful later. |
| Curve choice (Pallas) forecloses pairing-based SNARK shuffles | Low | Only topology #6 cares. Swappable behind the trait, but `encode.rs` and all proofs are Pallas-typed. |
| Cut-and-choose size/speed | Low | Reference harness only. Bayer–Groth is EPIC-79a Phase 3a, unchanged. |
| 75-day dormancy; single author commit; no release | Low | Not a defect; context for the stale EPIC tables. |

## Recommended next steps

Cheapest high-value first.

1. **Unbreak CI** (hour). Give `pkcore` a `version = "0.7"` alongside `path`
   (or a `[patch]` / CI step that checks out the sibling); drop `1.85.0` from
   the matrix or set it to `1.94.1`; fix the four `README.md:1-7` badges;
   allow `MPL-2.0` in `deny.toml` or exempt `colored`; `cargo update -p spin`.
2. **Make `EventPayload` real and compose the halves** (day). Derive
   `Clone`/`Debug` (bounded on `C::*`), add `to_bytes`/`from_bytes` via
   `ark-serialize` for the crypto types, and write the one test the EPIC
   asks for: seat 0 publishes `KeyShare`, `DeckInit`, `Shuffle`; seat 1 reads
   them from `InProcCoordinator`, calls `verify_shuffle`, then publishes a
   `Reveal`; seat 0 `unmask`s. That test *is* Phase 1's exit criterion.
3. **Close the token-verification hole** (hour). Either `unmask` verifies
   each token against a supplied `&[PublicKey]` and returns
   `BadProof("reveal token")` naming the seat, or introduce a
   `VerifiedToken` newtype only `verify_reveal_token` can mint.
4. **Bind context into the envelope and transcripts** (day). Add
   `table_id`, `hand_id`, `version` to `SignedEvent`; absorb
   `(table_id, hand_id, slot, seat)` into the DLEQ transcript for reveal
   tokens and `(table_id, hand_id, round)` into the shuffle transcript. Add
   the cross-context replay tests from EPIC-79a Phase 4.
5. **Key hygiene** (hour). Remove `Copy`/`Debug` from `SecretKey` (or a
   redacting `Debug`), add `zeroize`, add `#![forbid(unsafe_code)]`.
6. **Lint and doc debt** (hour). Fix the 4 `tests/round.rs` pedantic hits;
   add `#[cfg_attr(test, allow(clippy::unwrap_used))]` or scope the lint;
   add `# Examples` to `SignedEvent::{create,verify,chain_hash}` and
   `InProcCoordinator::{new,subscribe}` at minimum.
7. **Reconcile the EPICs** (hour, in pkcore). Flip EPIC-79 Status rows for
   Phases 3–5 to **Complete (`pkmental` @ `753b579`)**, record the three
   de-facto gate decisions (arkworks-raw, Pallas, cut-and-choose), and mark
   EPIC-79a Phases 1 and 3 mostly landed with the deltas above as its
   corrigendum.
8. **Engine glue** — wait for EPIC-79b `SealedDeck<S>`; `pkmental` then
   implements `CardSeal` for `ElGamalCrypto`. Do not fork a sealed deck here.
9. **Bayer–Groth** — EPIC-79a Phase 3a, unchanged, after 1–8.

## Relationship to EPIC-79 / other work

- **Parent:** [EPIC-79 Mental Poker](../../pkcore/docs/epics/EPIC-79_Mental_Poker.md) —
  this crate is the "pkmental sibling crate" its Status table calls
  *Designed*. It delivers EPIC-79 Phases 3–5 and half of Phases 1–2.
- **EPIC-79a Real Cryptography Backend** — the implementation epic this code
  most directly satisfies (Phase 1 ≈ done, Phase 2 envelope ≈ done, Phase 3
  done by a different scheme, Phase 4 not started). Its header still says
  *Proposed*.
- **EPIC-79b Sealed Deck** — the pkcore-side type boundary `pkmental` must
  plug into. Nothing landed. This is the blocker for the engine-glue gap.
- **EPIC-70 Collusion & Cheat Detection** (pkdealer) — EPIC-79 is cited as
  "the fix for the spectator-token hole EPIC-70 exploits"
  (`pkcore/ROADMAP.md:414`); that fix only materializes once 79b + engine glue
  land.
- **Archived spike:** `pkcore/docs/files/mentalpoker/pkcore-mp/` — the
  mock-only ancestor; `pkmental` supersedes it entirely. `pktable`'s relay /
  QR demos (lost binaries) are the nearest thing to a topology-#3
  `Coordinator` and were never ported here.

---

## Follow-up: Option A remediation (uncommitted)

**Date:** 2026-08-22, same session as the evaluation above.
**State:** working tree on `main`, **not committed**. The base commit is still
`753b579`; nothing here has landed, so no Status row above was flipped.
**Verified against:** `pkcore` at its committed HEAD `14245b53`, exported
read-only with `git archive` — see *Blocker* below for why the sibling working
tree could not be used.

This pass took the two cheapest high-value recommendations — *Unbreak CI* (1)
and *Make `EventPayload` real and compose the halves* (2) — and did them.

### 1. CI now has a chance of passing

| Fix | File | What changed |
|---|---|---|
| Sibling checkout | `.github/workflows/CI.yaml` | Every cargo job now checks out **both** `ImperialBower/pkmental` and `ImperialBower/pkcore` into sibling paths and runs with `working-directory: pkmental`, reproducing the `../pkcore` layout. Both repos are public (verified: GitHub API returns 200), so no token is needed. A `version = "0.7"` fallback was ruled out — `cargo info pkcore` resolves `from ./../pkcore`, i.e. pkcore is **not published to crates.io**. |
| MSRV matrix | `.github/workflows/CI.yaml:31` | `1.85.0` → `1.94.1`, matching `Cargo.toml:5`. |
| Lint scope | `.github/workflows/CI.yaml:69` | Clippy now runs `--all-targets`, so tests are linted too — and the debt that exposed was fixed rather than hidden (below). |
| `fmt` job | `.github/workflows/CI.yaml` | Left without the pkcore checkout on purpose: `cargo fmt` parses sources and never resolves dependencies. |
| Dependency graph | `Cargo.toml:15` | `pkcore` now taken with `default-features = false`. `pkmental` uses exactly two items from it (`Card`, `DECK_ARRAY`), so the default stack — `rusqlite`, `zstd`, `termion`, `serde_yaml_bw`, `rayon` — was pure cost. Debug build of the dependency graph dropped **52 s → 21 s**. All tests still pass. |
| `cargo deny` | `deny.toml` | Now exits 0. `MPL-2.0` allowed (`colored 3.1.1` via `cardpack`; file-level copyleft imposes nothing on a dependent). `yanked` demoted to `warn` and `RUSTSEC-2026-0204` ignored — both are `cardpack → fluent-templates` transitives that `pkmental` cannot influence, and each carries a comment naming the path and the condition for removal. The stale "This project is GPL-3.0-or-later" header was corrected to MIT OR Apache-2.0. |
| Badges | `README.md:1-4` | Repointed at `ImperialBower/pkmental`; dropped the **GPL v3** badge (the crate is MIT OR Apache-2.0 and `LICENSE-GPL3.0` was deleted in `753b579`) and the two `rs_blank_example` crates.io/docs.rs badges (nothing is published). |

Lint debt cleared so `--all-targets` is honest: `trivially_copy_pass_by_ref`
and `doc_markdown` in `tests/round.rs`; `ignored_unit_patterns` in
`src/crypto/plaintext.rs`; `explicit_iter_loop` in `src/encode.rs`. The
`unwrap`/`expect` warnings inside `#[cfg(test)]` modules are now scoped with
`#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]`
(`src/lib.rs:2-5`) — which encodes the project's own stated policy (panic
helpers fine in tests, never in library code) rather than suppressing it
globally.

### 2. The two halves now meet

The evaluation's sharpest finding was that `EventPayload` was dead code: no
derives, no serializer, and therefore no test in which a crypto payload ever
travelled the log. That is closed.

**New: `src/wire.rs` (268 lines)** — a `Wire` trait (`write`/`read`) plus a
`WireError`. Three design points:

- The `Wire` bounds sit on the **`impl` block for `EventPayload`, not on
  `CardCrypto`'s associated types**. Serialization is therefore opt-in and
  `CardCrypto` is unchanged — a non-breaking addition to the seam.
- `read` takes `&mut &[u8]`. Rust's `impl Read for &[u8]` advances the slice,
  so `arkworks`' `deserialize_compressed` consumes exactly its own bytes.
- Decoding is strict: truncation, unknown tags, non-canonical points, **and
  trailing bytes** are all errors. `Vec::read` deliberately does not
  pre-allocate its decoded length, so a forged length header cannot trigger a
  huge allocation (`src/wire.rs:155-165`, test at `:257`).

**New: `tests/composition.rs` (411 lines)** — EPIC-79 Phase 1's actual exit
criterion. Two `Node`s share one `InProcCoordinator` and exchange **nothing but
signed bytes**: each holds only its own Ed25519 identity and its own ElGamal
share, and everything else — peer key shares, the aggregate key, the shuffled
deck, reveal tokens — is decoded from an event it replayed and verified itself.
The flow is Barnett–Smart Steps 0→5 over the log, and it asserts:

1. both peers independently derive the **same aggregate key**;
2. `DeckInit` is *checked, not trusted* — each peer recomputes the canonical
   52-card deck from `DECK_ARRAY` and compares;
3. every peer verifies **every** shuffle proof before advancing, and both end
   on a **byte-identical shuffled deck**;
4. a betting `Action` interleaves in the same chain and replays;
5. seat 0 opens its hole card, and **seat 1 cannot** — `Err(MpError::StillMasked)`
   — the threshold property asserted across a transport, not in memory;
6. both peers decode the **same** community card, and end on the **same chain
   head**;
7. a flipped payload byte breaks the author's signature on replay;
8. trailing bytes appended to a payload are rejected.

**Test count: 29 → 45** (32 unit, 3 composition, 2 coordinator, 1 round, 7 doc).

### Measured wire sizes

Replaces the estimate in the Phase 4 row above, and confirms EPIC-79's own
QR-capacity table (`EPIC-79:526-531`) was close:

| Payload | Serialized | EPIC-79 estimate |
|---|---|---|
| `KeyShare` | 100 B | — |
| `Reveal` (token + Chaum–Pedersen proof) | 142 B | ~150–200 B ✅ |
| `DeckInit` (52 masked cards) | 3,441 B | ~3.3 KB ✅ |
| `Shuffle` (deck + cut-and-choose proof) | **224,898 B (219.6 KB)** | "kilobytes" — understated |

The shuffle payload is the outlier and the strongest practical argument for
EPIC-79a Phase 3's Bayer–Groth swap: 220 KB per shuffle, per seat, per hand.

### Verification of this pass

Every command run against `pkcore` HEAD `14245b53`:

| Check | Result |
|---|---|
| `cargo test --all --release` | ✅ **45 passed, 0 failed** |
| `RUSTFLAGS=-Dwarnings cargo clippy --all-targets -- -Dclippy::all -Dclippy::pedantic` | ✅ clean (the exact CI command **and** env) |
| `cargo fmt --all -- --check` | ✅ clean |
| `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --document-private-items` | ✅ clean |
| `cargo deny check` | ✅ **exit 0** (was 3 errors) |
| `cargo build --target wasm32-unknown-unknown` | ✅ still builds |
| GitHub Actions end-to-end | ⚠️ **not executed** — cannot run Actions locally. The dual-checkout layout is the one used for every command above, so the cargo half is verified; the `EmbarkStudios/cargo-deny-action@v2` `manifest-path` input is the one piece taken from documentation rather than observed. |
| `cargo miri test` | ❌ **job removed.** Miri is not installed here, and pkcore's default features pull C libraries (`rusqlite`, `zstd`) it cannot execute. Removing it is a deliberate scope decision, not an oversight: it was almost certainly never passing. `default-features = false` makes a re-introduction plausible — worth revisiting as its own task. |

### Blocker hit during this pass

`../pkcore` currently **does not compile**, and not because of anything here.
Its working tree carries uncommitted in-progress EPIC-79b work: `src/lib.rs` has
`+mod seal;` and `src/seal/` is untracked, containing only a `mod.rs` that
declares submodules with no files behind them (observed first as a stray `piu`
token, then as `pub mod slot;` with no `slot.rs` — it was being edited during
this session). Because it is someone's live, uncommitted work in a **different
repository**, it was left untouched; verification instead ran against a
read-only `git archive` export of pkcore HEAD. Nothing in `pkmental` depends on
that export — `Cargo.toml:15` points at `../pkcore`, and `pkmental` will build
again as soon as pkcore's tree does.

### Still open from the recommendations

*(Superseded — see [Follow-up: recommendations 3–6](#follow-up-recommendations-36-2026-08-23).
Everything described in this section landed as `c3b09aa`; the "uncommitted" in
this section's heading is true only of the moment it was written.)*


Items 3–9 are untouched: the `unmask`-accepts-unverified-tokens hole (3),
binding `table_id`/`hand_id`/slot into the envelope and transcripts (4), secret-key
hygiene — `zeroize`, non-`Copy`/`Debug` `SecretKey`, `#![forbid(unsafe_code)]`
(5), the 17 missing doc examples (6, partly reduced: doc tests went 4 → 7),
reconciling the EPIC Status tables (7), engine glue behind EPIC-79b (8), and
Bayer–Groth (9). One item is newly available: `Wire` is implemented only for the
`ElGamalCrypto` types, so `PlaintextCrypto` cannot yet ride the log — adding it
would prove the seam generic over *both* backends.

---

## Follow-up: recommendations 3–6 (2026-08-23)

**Date:** 2026-08-23.
**State:** **landed** on `main` as `8736afd` ("close the reveal-token hole and
bind every proof to its hand"), on top of `c3b09aa` — the first follow-up's work,
which had itself landed by then. Unlike that pass, this one is committed. No
Status row in the frozen evaluation above was flipped; this section is the
reconciliation instead.
**Verified against:** `pkcore` at its committed HEAD `8635a665`, exported
read-only with `git archive` — the sibling working tree is again mid-refactor
and does not compile. See *Blocker, again* below.

This pass took recommendations **3, 4, 5 and 6** and did them, plus one item the
recommendation list did not name: key-share proofs are bound too (see 4c).

### 3. `unmask` can no longer be handed an unverified token

The evaluation named two ways to close this — fold the check into `unmask`, or
introduce a newtype only `verify_reveal_token` can mint. The **newtype** was
taken, because it moves the failure from runtime to compile time.

| Piece | Where | What it does |
|---|---|---|
| `type VerifiedToken` | `src/crypto/mod.rs:70` | New associated type on `CardCrypto`. |
| `ElGamalCrypto::VerifiedToken` | `src/crypto/elgamal.rs:122` | Wraps `d` in a **private** field. No public constructor. |
| `verify_reveal_token` | `src/crypto/mod.rs:188`, `src/crypto/elgamal.rs:312` | Return type `()` → `Result<Self::VerifiedToken, MpError>`. This is the only mint site. |
| `unmask` | `src/crypto/mod.rs:200`, `src/crypto/elgamal.rs:326` | Takes `&[Self::VerifiedToken]`, not `&[Self::RevealToken]`. |

Two consequences worth stating:

- **Attribution comes free.** A caller verifies one token against one named `pk`
  and one named seat, so a failure identifies the seat that submitted it. The
  evaluation asked for an error that names the cheating seat; the type shape
  makes a dedicated error variant unnecessary.
- **`VerifiedToken` deliberately has no `Wire` impl** (`src/crypto/elgamal.rs:119-121`).
  A verified token is a *local conclusion*. If a peer could serialize one and
  send it, the guarantee would evaporate. Peers send `RevealToken`; each node
  mints its own receipt. **This half is not test-enforced** — stable Rust has no
  negative trait bounds, so "`VerifiedToken` is not `Wire`" cannot be asserted.
  `the_reveal_token_is_the_type_that_travels` pins only the positive half and
  carries the contract as a comment; the rest is review discipline.

`PlaintextCrypto` gets the same discipline — `PlainVerifiedToken`, private field
— so a test written against the mock ports to the real backend unchanged. The
mock also stopped handing out sequential seats from interior mutability: the
caller now names the seat on `keygen`, which is both simpler and faithful.

### 4. Context binding: every proof is nailed to its hand

The evaluation's finding was that transcripts bound only the algebraic
statement, so *"cross-hand / cross-slot replay of a token is not ruled out at the
proof layer."* That is now ruled out.

**New: `src/binding.rs` (197 lines).** Two types and one byte format:

```text
ctx = version ‖ len(domain) ‖ domain ‖ table_id ‖ hand_id ‖ <local fields>
```

| Type | Where | Carries |
|---|---|---|
| `Binding` | `src/binding.rs:49` | `(table_id, hand_id)` — one per hand. |
| `RevealCtx` | `src/binding.rs:121` | `(bind, slot, seat)` — exactly what one reveal token is for. |
| `PROTOCOL_VERSION` | `src/binding.rs:27` | First byte of every context, so a v1 proof can never verify as v2. |

Three details that are load-bearing rather than decorative:

- **The domain is length-prefixed** (`src/binding.rs:73-81`). Without it, domain
  `"ab"` at table 0 and domain `"a"` at a crafted table id can hash to the same
  bytes. Pinned by `the_length_prefix_stops_domain_confusion`.
- **Context is absorbed before any curve point** (`src/crypto/sigma.rs:46-49`,
  `:158-159`, `:174-183`), so it cannot be forged into the statement.
- **Every integer is fixed-width little-endian.** This is why
  `EventPayload::Reveal.slot` moved `usize` → `u32` (`src/event.rs:81`): a
  `usize` in a transcript is a 32-bit/64-bit divergence waiting to happen.

#### 4a. What each proof now binds

| Proof | Bound to | Signature |
|---|---|---|
| Schnorr key share | `(version, table, hand, seat)` | `keygen(&self, bind, seat, rng)` — `src/crypto/mod.rs:82` |
| Cut-and-choose shuffle | `(version, table, hand, round)` | `shuffle(&self, agg, deck, bind, round, rng)` — `src/crypto/mod.rs:142` |
| Chaum–Pedersen reveal token | `(version, table, hand, slot, seat)` | `reveal_token(&self, sk, pk, c, ctx, rng)` — `src/crypto/mod.rs:169` |
| Mask / remask DLEQ | fixed domain `pkmental/v1/mask` | unchanged signature — see 4d |

#### 4b. The envelope

`SignedEvent` gained `version`, `table_id` and `hand_id`
(`src/event.rs:100-104`), all inside `signing_digest` (`:120`). `verify` now
takes the binding the caller expects (`src/event.rs:205`) and returns `false` if
the version is unknown **or** the event belongs to another hand — before it even
checks the signature. A genuine event from last hand is therefore rejected on
replay, which `an_event_from_a_previous_hand_is_rejected_on_replay`
(`tests/coordinator.rs`) asserts against a real log.

#### 4c. Key shares are bound too — beyond the recommendation

Recommendation 4 named the envelope, the reveal transcript and the shuffle
transcript. It did not name the Schnorr key-share proof, which had the same
hole: a share published at table 1 was arithmetically valid at table 2. It is
now bound to `(table, hand, seat)`. This was an explicit scope addition, not an
oversight in either direction.

#### 4d. What is *not* bound, on purpose

Mask/remask DLEQ proofs carry a fixed domain rather than a `Binding`. A mask
proof already binds its own input and output ciphertexts, and those are
hand-specific — so `mask`, `remask` and `verify_mask` keep their signatures and
the churn stays where it buys something.

#### 4e. Wire-format effect

The [Measured wire sizes](#measured-wire-sizes) table above holds, with one
correction: `Reveal` is **4 bytes smaller**, because `slot` now encodes as `u32`
(`src/wire.rs:128-141`) rather than `usize`-as-`u64` (`:143-152`). No other
payload changed. `SignedEvent` has no `Wire` impl, so the three new envelope
fields cost nothing on the wire — they exist inside the signed digest.

### 5. Secret-key hygiene

`SecretKey` (`src/crypto/elgamal.rs:55`) lost `Copy`, `Clone`, `Debug` and
`PartialEq`. Nothing needed them, which is the point: a secret that copies
itself on every use is a secret you cannot count, let alone wipe.

| Change | Where |
|---|---|
| Redacting `Debug` — prints `SecretKey(<redacted>)` | `src/crypto/elgamal.rs:57-61` |
| `Zeroize` + `Drop` that overwrites the scalar | `src/crypto/elgamal.rs:63-73` |
| `#![forbid(unsafe_code)]` | `src/lib.rs:1` |

`zeroize` (`Cargo.toml:34`) was **already in `Cargo.lock`** via `ed25519-dalek`
and `ark-ff`, so this adds no new supply-chain surface. `cargo deny` is
unaffected.

Both properties are asserted, not assumed:
`secret_key_debug_never_prints_the_scalar` and
`zeroizing_a_secret_key_clears_the_scalar`.

### 6. Doc debt

Doc tests **7 → 21**. Every public function reachable from outside the crate now
carries a `# Examples` block: `SignedEvent::{create, verify, chain_hash}`,
`InProcCoordinator::{new, subscribe, len, is_empty}`, `ElGamalCrypto::new`,
`PlaintextCrypto::new`, plus the new `Binding` and `RevealCtx` constructors.

The remaining `pub fn`s without examples are in `src/crypto/sigma.rs` and
`src/crypto/shuffle.rs`, which are `pub` inside **private** modules
(`src/crypto/mod.rs:15-18`) — effectively crate-private, unreachable from a doc
test, and deliberately left.

The lint half of recommendation 6 was already closed by `c3b09aa`;
`cargo clippy --all-targets` was clean before this pass and is clean after.

### The one design change clippy forced

`reveal_token` reached 8 arguments and tripped `too_many_arguments`. The fix was
`RevealCtx` (`src/binding.rs:121`), not an `#[allow]`: `(bind, slot, seat)`
always travel together, so they were already one concept wearing three hats. The
signature reads better for it, and `reveal_token` / `verify_reveal_token` are now
symmetric.

### New test file

**`tests/binding.rs` (13 tests)** — the cross-context replay suite EPIC-79a
Phase 4 asks for. Each test replays a proof into a context differing in
**exactly one** field, holding every other input byte-identical, so the only
thing that can make it fail is the binding:

| Test | Moves |
|---|---|
| `key_share_proof_bound_to_a_hand_fails_in_another_hand` | hand |
| `key_share_proof_bound_to_a_seat_fails_at_another_seat` | seat |
| `reveal_token_bound_to_a_hand_fails_in_another_hand` | hand |
| `reveal_token_bound_to_a_table_fails_at_another_table` | table |
| `reveal_token_bound_to_a_slot_fails_at_another_slot` | slot |
| `reveal_token_bound_to_a_seat_fails_at_another_seat` | seat |
| `shuffle_proof_bound_to_a_round_fails_in_another_round` | round |
| `shuffle_proof_bound_to_a_hand_fails_in_another_hand` | hand |
| `signed_event_bound_to_a_hand_fails_verification_in_another_hand` | hand |
| `signed_event_bound_to_a_table_fails_verification_at_another_table` | table |
| `a_forged_token_never_becomes_a_verified_token` | — |
| `correctly_bound_tokens_still_open_the_card` | — (positive control) |
| `correctly_bound_shuffle_still_verifies` | — (positive control) |

The seat and slot tests verify against the token's **own** public key, so they
would still pass if the binding were removed and only the key mismatched — which
is precisely why they are written that way. This is the Gold Standard applied:
strip the binding from any transcript and a previously-green test goes red.

One expectation was corrected during the run rather than the code: a
context-mismatched shuffle returns `BadProof("shuffle linkage")`, not a
dedicated round error. That is the cut-and-choose design showing through — a
wrong context flips the challenge bits, so the verifier opens a *different*
round than the prover answered (`src/crypto/shuffle.rs:217-238`).

### Verification of this pass

Every command run against `pkcore` HEAD `8635a665`.

| Check | Result |
|---|---|
| `cargo test --release` | ✅ **91 passed, 0 failed** (50 lib / 13 binding / 3 composition / 3 coordinator / 1 round / 21 doc) |
| `cargo clippy --all-targets --all-features -- -Dclippy::all -Dclippy::pedantic` | ✅ clean |
| `cargo fmt --all -- --check` | ✅ clean |
| `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --document-private-items` | ✅ clean |
| `cargo build --target wasm32-unknown-unknown` | ✅ still builds |
| `cargo deny check` | ⚠️ **not re-run.** `zeroize` was already in the lock file, so the dependency graph did not gain a crate; the first follow-up's exit-0 result should hold, but this is inference, not observation. |
| GitHub Actions end-to-end | ⚠️ not executed — unchanged from the first follow-up. |

Test count across the two follow-ups: **29 → 45 → 91**.

### Blocker, again

`../pkcore` **still does not compile**, for a different reason than in August's
first pass: its working tree now carries uncommitted **EPIC-79b Phase 3** work —
`src/casino/table.rs`, `src/casino/table/actions.rs`,
`src/casino/table/transition.rs`, `src/seal/mod.rs`, `src/seal/sealed_deck.rs`
modified, `src/seal/null.rs` untracked — with `TableOf<S>` mid-rename and
`SealedDeck<S>` missing `Clone`/`Debug`. The file list grew *during* this
session, so it is live work in another repo and was left untouched.

pkcore **HEAD compiles cleanly**, so verification ran against a read-only
`git archive` export of `8635a665`. `Cargo.toml:15` still points at
`../pkcore`; `pkmental` will build in place again as soon as pkcore's tree does.

### EPIC-79b, reconciled

The frozen evaluation says EPIC-79b has *"nothing landed"* (as of pkcore
`9afddb83` / 2026-08-18) and names it the blocker for engine glue. Both halves
need correcting.

`EPIC-79b_Sealed_Deck.md` is itself uncommitted-modified in pkcore's tree right
now, so it is cited here by **section heading rather than line number** — line
numbers in that file are moving.

| EPIC-79b component | Evaluation said | Actual, pkcore `8635a665` (2026-08-23) |
|---|---|---|
| `CardSeal` trait, `SlotId`, `SealedCard<S>`, `SealedDeck<S>`, `PlaintextSeal`, `PKError` variants | ❌ nothing landed | ✅ **Complete** (Phases 0–2) |
| `TableAction::SealedDealt` / `Revealed` ledger | ❌ | ✅ **Complete** (4a–4b) |
| `HandHistory::revealed_hole_cards` seam | ❌ | ✅ **Complete** (4c) |
| `pkmental` implementation handoff table | Planned | ✅ **Complete** (5a) — a written `CardSeal` ↔ `CardCrypto` mapping against this crate's real source |
| `Table` sealed dealing path (Phase 3) | ❌ | 🟡 **Gate opened 2026-08-23** (Option A′: the deck is always `SealedDeck<S>`, `NullSeal` for the no-secrecy case). Items 3c–3j approved; **in progress, uncommitted** — see *Blocker, again*. |
| Byte-identical sealed replay (4d) | ❌ | 🔒 still gated with Phase 3 |

Two things follow for `pkmental`:

1. **Recommendation 8 is closer than the evaluation thought.** EPIC-79b's work
   item 5a already specifies the mapping (§*"Implementing `CardSeal` in
   `pkmental`"*) — `Sealed = MaskedCard`,
   `Token = Vec<RevealToken>` (the token is *plural*, l-out-of-l),
   `Error = MpError`, `seal = encode` then `mask`, `unseal` = fold every token
   then `decode`. `pkmental` implements `CardSeal for ElGamalCrypto` against
   that, and does **not** fork a sealed deck here. It remains blocked only on
   Phase 3 landing.
2. **`CardSeal::unseal` and this pass's `VerifiedToken` disagree in shape.**
   EPIC-79b's `unseal(&self, sealed, token)` takes tokens directly; `pkmental`
   now requires each one to pass through `verify_reveal_token` first. The
   `CardSeal` impl must therefore verify *inside* `unseal` — pkcore hands over a
   `Vec<RevealToken>` and cannot mint a `VerifiedToken`. That is the correct
   division (EPIC-79b §*"The two things pkcore deliberately cannot check"*
   already says payload distinctness and token checking are `pkmental`'s job), but it is a real interface detail that
   neither document records yet.

### Still open

| # | Item | State |
|---|---|---|
| 1–2 | CI, `Wire`, composition test | ✅ done, `c3b09aa` |
| 3–6 | Token verification, context binding, key hygiene, doc debt | ✅ done, `8736afd` |
| 7 | Reconcile the EPIC Status tables | 🟡 **half done.** This section reconciles the `pkmental` side. The `pkcore` side — flipping EPIC-79's Phase 3–5 rows to Complete, recording the three de-facto gate decisions (arkworks-raw, Pallas, cut-and-choose), and EPIC-79a's corrigendum — is **not** done: pkcore's tree is mid-refactor by another session and editing its docs now would collide. |
| 8 | Engine glue (`CardSeal for ElGamalCrypto`) | ⛔ blocked on EPIC-79b Phase 3 landing; the mapping is already written (EPIC-79b §*"Implementing `CardSeal` in `pkmental`"*). |
| 9 | Bayer–Groth | ⛔ unchanged. 220 KB per shuffle is still the strongest argument for it. |
| — | `Wire for PlaintextCrypto` types | ⛔ unchanged — the mock still cannot ride the log, so the seam is unproven generic over *both* backends. |
| — | Generic round-test harness over both backends | ⛔ unchanged (EPIC-79a Phase 1). |
| — | Showdown test (publishing the withheld token later) | ⛔ unchanged. |
