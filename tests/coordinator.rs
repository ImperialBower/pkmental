//! Two peers share one in-process log (the broadcast channel): events are
//! totally ordered, hash-chained, and each peer independently verifies every
//! author's Ed25519 signature on replay — equivocation and tampering are caught
//! without any central authority.

use std::collections::HashMap;

use ed25519_dalek::{SigningKey, VerifyingKey};
use pkmental::event::{Seat, SignedEvent};
use pkmental::{Binding, Coordinator, InProcCoordinator};

/// The one hand every event in these tests belongs to.
const HAND: Binding = Binding::new(7, 1);

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn peers_replay_ordered_signed_and_chained() {
    // Per-seat keypairs; the public-key directory every peer shares.
    let keys: HashMap<Seat, SigningKey> = [(0, signing_key(10)), (1, signing_key(20))]
        .into_iter()
        .collect();
    let directory: HashMap<Seat, VerifyingKey> =
        keys.iter().map(|(&s, k)| (s, k.verifying_key())).collect();

    let mut writer = InProcCoordinator::new();
    let mut reader = writer.subscribe();

    // Seat 0 then seat 1 each publish, chaining onto the live head.
    let e0 = SignedEvent::create(0, writer.head(), 0, &HAND, b"shuffle".to_vec(), &keys[&0]);
    writer.publish(e0).unwrap();
    let e1 = SignedEvent::create(1, writer.head(), 1, &HAND, b"reveal".to_vec(), &keys[&1]);
    writer.publish(e1).unwrap();

    // The reader replays in order, verifying each author's signature and that
    // every event links onto the previous one's hash.
    let mut prev = pkmental::event::GENESIS;
    let mut seen = 0;
    while let Some(ev) = reader.next_event().unwrap() {
        assert_eq!(ev.prev_hash, prev, "event chains onto the prior head");
        let vk = directory.get(&ev.author).expect("known author");
        assert!(ev.verify(&HAND, vk), "author signature verifies");
        prev = ev.chain_hash();
        seen += 1;
    }
    assert_eq!(seen, 2);
    assert_eq!(writer.len(), 2);
}

#[test]
fn forged_signature_is_detected_on_replay() {
    let real = signing_key(10);
    let attacker = signing_key(99);

    let mut node = InProcCoordinator::new();
    // The attacker signs an event but claims to be seat 0.
    let forged = SignedEvent::create(0, node.head(), 0, &HAND, b"i am seat 0".to_vec(), &attacker);
    node.publish(forged).unwrap();

    let ev = node.next_event().unwrap().unwrap();
    // Verified against seat 0's *real* key, the forgery is rejected.
    assert!(!ev.verify(&HAND, &real.verifying_key()));
}

#[test]
fn an_event_from_a_previous_hand_is_rejected_on_replay() {
    let key = signing_key(10);
    let mut node = InProcCoordinator::new();

    // A perfectly valid event — from last hand.
    let stale = SignedEvent::create(
        0,
        node.head(),
        0,
        &Binding::new(7, 0),
        b"reveal".to_vec(),
        &key,
    );
    node.publish(stale).unwrap();

    let ev = node.next_event().unwrap().unwrap();
    // The signature is genuine; the hand is not this one.
    assert!(ev.verify(&Binding::new(7, 0), &key.verifying_key()));
    assert!(!ev.verify(&HAND, &key.verifying_key()));
}
