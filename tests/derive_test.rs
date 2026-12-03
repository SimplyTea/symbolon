//! Key derivation for add-ons, checked on real sessions.

use std::thread;
use std::time::Duration;

use symbolon::error::ChatError;
use symbolon::identity::{Identity, PeerRegistry};
use symbolon::session::{Role, Session, SessionConfig};
use symbolon::transport::memory_pair;

fn pair(a: &Identity, b: &Identity) -> (Session, Session) {
    let (ca, cb) = memory_pair(Duration::ZERO);
    let (mut ra, mut rb) = (PeerRegistry::new(), PeerRegistry::new());
    ra.trust(b.public_key());
    rb.trust(a.public_key());
    thread::scope(|s| {
        let h = s.spawn(|| {
            Session::establish_over(
                Box::new(cb),
                Role::Responder,
                b,
                &rb,
                SessionConfig::default(),
                None,
            )
            .unwrap()
        });
        let sa = Session::establish_over(
            Box::new(ca),
            Role::Initiator,
            a,
            &ra,
            SessionConfig::default(),
            None,
        )
        .unwrap();
        (sa, h.join().unwrap())
    })
}

#[test]
fn both_peers_derive_the_same_session_key() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let (sa, sb) = pair(&a, &b);
    let ka = sa.export_key("test/call-key/v1", b"call-1").unwrap();
    let kb = sb.export_key("test/call-key/v1", b"call-1").unwrap();
    assert_eq!(*ka, *kb);
    assert_ne!(*ka, [0u8; 32]);
}

#[test]
fn a_different_label_or_context_gives_a_different_key() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let (sa, sb) = pair(&a, &b);
    let base = sa.export_key("test/x/v1", b"1").unwrap();
    assert_ne!(*base, *sa.export_key("test/x/v1", b"2").unwrap());
    assert_ne!(*base, *sa.export_key("test/y/v1", b"1").unwrap());
    // And the peer disagrees if it asks with other inputs.
    assert_ne!(*base, *sb.export_key("test/x/v1", b"2").unwrap());
}

#[test]
fn a_new_session_between_the_same_peers_gives_a_new_key() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let (s1, _s1b) = pair(&a, &b);
    let (s2, _s2b) = pair(&a, &b);
    assert_ne!(
        *s1.export_key("test/x/v1", b"").unwrap(),
        *s2.export_key("test/x/v1", b"").unwrap()
    );
}

#[test]
fn a_third_party_session_cannot_match() {
    // Alice-Bob and Alice-Carol sessions share no export keys.
    let (a, b, c) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let (sab, _) = pair(&a, &b);
    let (sac, _) = pair(&a, &c);
    assert_ne!(
        *sab.export_key("test/x/v1", b"").unwrap(),
        *sac.export_key("test/x/v1", b"").unwrap()
    );
}

#[test]
fn reserved_labels_are_refused_on_both_sources() {
    let a = Identity::generate();
    let b = Identity::generate();
    let (sa, _sb) = pair(&a, &b);
    assert!(matches!(
        sa.export_key("symbolon/exporter/v1", b""),
        Err(ChatError::KeyDerivation(_))
    ));
    assert!(matches!(
        a.derive_key("symbolon/derive/identity/v1", b""),
        Err(ChatError::KeyDerivation(_))
    ));
}

#[test]
fn the_identity_key_is_stable_and_private_to_the_identity() {
    let a = Identity::generate();
    let again = Identity::from_bytes(&a.secret_bytes());
    let other = Identity::generate();
    let k = a.derive_key("test/store/v1", b"file-7").unwrap();
    assert_eq!(*k, *again.derive_key("test/store/v1", b"file-7").unwrap());
    assert_ne!(*k, *other.derive_key("test/store/v1", b"file-7").unwrap());
    assert_ne!(*k, *a.derive_key("test/store/v1", b"file-8").unwrap());
}

#[test]
fn an_identity_key_never_equals_a_session_key_for_the_same_label() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let (sa, _sb) = pair(&a, &b);
    assert_ne!(
        *a.derive_key("test/x/v1", b"").unwrap(),
        *sa.export_key("test/x/v1", b"").unwrap()
    );
}

#[test]
fn after_a_reconnect_the_key_changes_and_both_sides_still_agree() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let (ca, cb) = memory_pair(Duration::ZERO);
    let hole = ca.blackhole_switch();
    let (mut ra, mut rb) = (PeerRegistry::new(), PeerRegistry::new());
    ra.trust(b.public_key());
    rb.trust(a.public_key());
    let quick = || SessionConfig {
        heartbeat_interval: Some(Duration::from_millis(40)),
        dead_after: Duration::from_millis(400),
        ..SessionConfig::default()
    };
    let (sa, sb) = thread::scope(|s| {
        let h = s.spawn(|| {
            Session::establish_over(Box::new(cb), Role::Responder, &b, &rb, quick(), None).unwrap()
        });
        let sa =
            Session::establish_over(Box::new(ca), Role::Initiator, &a, &ra, quick(), None).unwrap();
        (sa, h.join().unwrap())
    });
    let before_a = sa.export_key("test/x/v1", b"").unwrap();
    assert_eq!(*before_a, *sb.export_key("test/x/v1", b"").unwrap());

    hole.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(sa.recv().is_err()); // wait for the dead link to be noticed

    let (ca2, cb2) = memory_pair(Duration::ZERO);
    thread::scope(|s| {
        let h = s.spawn(|| {
            sb.reconnect_over(Box::new(cb2), Role::Responder, &b, &rb, quick(), None)
                .unwrap()
        });
        sa.reconnect_over(Box::new(ca2), Role::Initiator, &a, &ra, quick(), None)
            .unwrap();
        h.join().unwrap();
    });

    let after_a = sa.export_key("test/x/v1", b"").unwrap();
    let after_b = sb.export_key("test/x/v1", b"").unwrap();
    assert_eq!(*after_a, *after_b, "both sides must still agree");
    assert_ne!(*after_a, *before_a, "a new handshake gives a new key");
}
