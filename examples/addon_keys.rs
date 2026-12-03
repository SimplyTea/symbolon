//! How an add-on crate gets its own keys. Run: `cargo run --example addon_keys`
//!
//! Two peers connect over an in-memory link. Each derives (1) a key only it
//! can compute, for its own files, and (2) a key both can compute, for
//! something they do together (here: a pretend call).

use std::thread;
use std::time::Duration;

use symbolon::identity::{Identity, PeerRegistry};
use symbolon::session::{Role, Session, SessionConfig};
use symbolon::transport::memory_pair;

fn main() {
    let (alice, bob) = (Identity::generate(), Identity::generate());
    let (ca, cb) = memory_pair(Duration::ZERO);
    let (mut ra, mut rb) = (PeerRegistry::new(), PeerRegistry::new());
    ra.trust(bob.public_key());
    rb.trust(alice.public_key());
    let (sa, sb) = thread::scope(|s| {
        let h = s.spawn(|| {
            Session::establish_over(
                Box::new(cb),
                Role::Responder,
                &bob,
                &rb,
                SessionConfig::default(),
                None,
            )
            .unwrap()
        });
        let sa = Session::establish_over(
            Box::new(ca),
            Role::Initiator,
            &alice,
            &ra,
            SessionConfig::default(),
            None,
        )
        .unwrap();
        (sa, h.join().unwrap())
    });

    // 1. A key only Alice can compute: for her add-on's own files. The label
    //    names the crate and the purpose; the context picks one key out of many.
    let file_key = alice
        .derive_key("acme-backup/file-key/v1", b"photos.tar")
        .unwrap();
    println!("alice's private file key : {}", hex(&file_key[..8]));

    // 2. A key BOTH can compute, for this connection: nothing is sent.
    let call_a = sa.export_key("acme-voice/call-key/v1", b"call-42").unwrap();
    let call_b = sb.export_key("acme-voice/call-key/v1", b"call-42").unwrap();
    println!("shared call key (alice)  : {}", hex(&call_a[..8]));
    println!("shared call key (bob)    : {}", hex(&call_b[..8]));
    assert_eq!(*call_a, *call_b);

    // 3. The library's own space is off limits.
    println!(
        "reserved label           : {:?}",
        alice.derive_key("symbolon/anything", b"").err()
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
