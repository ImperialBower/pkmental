#![forbid(unsafe_code)]
#![warn(clippy::pedantic, clippy::unwrap_used, clippy::expect_used)]
// `unwrap`/`expect` stay forbidden in library code, but are the clearest way to
// assert inside a test. This matches the project's stated testing policy: panic
// helpers are acceptable in tests, never in production code.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![allow(
    non_upper_case_globals,
    clippy::iter_without_into_iter,
    // Crypto routines name values after the math (w, g, k, r, e, s, …).
    clippy::many_single_char_names,
    clippy::module_inception,
    clippy::should_implement_trait,
    clippy::similar_names,
    clippy::unreadable_literal,
    clippy::upper_case_acronyms,
    macro_expanded_macro_exports_accessed_by_absolute_paths
)]

//! # pkmental
//!
//! Trustless, serverless **mental poker** for [`pkcore`](https://github.com/ImperialBower/pkcore).
//!
//! Mental poker is the 1979 question of Shamir, Rivest & Adleman: *can we play a
//! fair card game with no trusted dealer?* `pkmental` answers it for `pkcore`'s
//! engine with the Barnett–Smart (2003) protocol — threshold `ElGamal` over a
//! prime-order elliptic curve, with zero-knowledge proofs at every step — split
//! into two swappable seams so the poker engine, the cryptography, and the
//! deployment topology each change without touching the other two.
//!
//! ## The two seams
//!
//! - [`CardCrypto`] — the verifiable *l*-out-of-*l* threshold masking scheme
//!   (`keygen` / `mask` / `remask` / `unmask`) plus a verifiable shuffle. Two
//!   impls ship: [`ElGamalCrypto`] (real arkworks crypto over the Pallas curve)
//!   and [`PlaintextCrypto`] (a fast mock that models the padlock accounting
//!   faithfully but keeps cards in the clear).
//! - [`Coordinator`] — transport + total ordering of the signed, hash-linked
//!   event log. [`InProcCoordinator`] is the in-process reference impl.
//!
//! ## The engine boundary
//!
//! `pkcore`'s engine only ever sees plaintext [`pkcore::card::Card`]s. All crypto
//! is verified at the node boundary ([`CardCrypto::verify_shuffle`],
//! [`CardCrypto::verify_reveal_token`], …) and never crosses into the transition
//! function — so `pkcore`'s evaluation and analysis code is untouched by
//! ciphertext.
//!
//! ## Quick start
//!
//! ```
//! use pkmental::{Binding, CardCrypto, ElGamalCrypto, RevealCtx, RevealTarget};
//! use pkcore::deck::DECK_ARRAY;
//!
//! let mut rng = ark_std::test_rng();
//! let crypto = ElGamalCrypto::new();
//!
//! // Everything below is nailed to this one hand at this one table.
//! let hand = Binding::new(7, 1);
//!
//! // Two seats generate keys; everyone folds them into one aggregate key.
//! let (sk0, pk0, pf0) = crypto.keygen(&hand, 0, &mut rng);
//! let (sk1, pk1, pf1) = crypto.keygen(&hand, 1, &mut rng);
//! crypto.verify_key(&pk0, &hand, 0, &pf0).unwrap();
//! crypto.verify_key(&pk1, &hand, 1, &pf1).unwrap();
//! let agg = crypto.aggregate(&[pk0.clone(), pk1.clone()]);
//!
//! // Mask one card under the aggregate key.
//! let card = DECK_ARRAY[0];
//! let plain = crypto.encode(card);
//! let (masked, _proof) = crypto.mask(&agg, &plain, &mut rng);
//!
//! // Reveal it to everyone: both seats publish a reveal token. Each token is
//! // verified before use — `unmask` accepts nothing else.
//! // `RevealCtx` names the card: this hand, deck slot 0, opened by seat N.
//! let c0 = RevealCtx::new(hand, 0, 0);
//! let c1 = RevealCtx::new(hand, 0, 1);
//! let t0 = crypto.reveal_token(&sk0, &pk0, &masked, &c0, &mut rng);
//! let t1 = crypto.reveal_token(&sk1, &pk1, &masked, &c1, &mut rng);
//! let v0 = crypto.verify_reveal_token(&pk0, &masked, &c0, &t0).unwrap();
//! let v1 = crypto.verify_reveal_token(&pk1, &masked, &c1, &t1).unwrap();
//!
//! let opened = crypto.unmask(&masked, &[v0, v1]).unwrap();
//! assert_eq!(crypto.decode(&opened).unwrap(), card);
//! # let _ = RevealTarget::ToAll;
//! ```

pub mod binding;
pub mod coordinator;
pub mod crypto;
pub mod encode;
pub mod event;
pub mod wire;

pub use binding::{Binding, PROTOCOL_VERSION, RevealCtx};
pub use coordinator::{Coordinator, InProcCoordinator};
pub use crypto::{CardCrypto, ElGamalCrypto, MpError, PlaintextCrypto};
pub use event::{EventPayload, Hash, RevealTarget, Seat, SignedEvent};
pub use wire::{Wire, WireError};
