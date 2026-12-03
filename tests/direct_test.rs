//! One-to-one chat: text and file sharing over a real (in-memory) session.

use std::io;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use symbolon::direct::{Direct, DirectConfig, DirectEvent, MAX_PENDING_OFFERS};
use symbolon::file::{
    prepare, FileFrame, FileId, FileSink, MemorySource, DEFAULT_CHUNK_SIZE, MIN_CHUNK_SIZE,
};
use symbolon::identity::{Identity, PeerRegistry};
use symbolon::session::{Role, Session, SessionConfig};
use symbolon::transport::memory_pair;

fn sessions() -> (Session, Session) {
    let (ca, cb) = memory_pair(Duration::ZERO);
    let (a, b) = (Identity::generate(), Identity::generate());
    let (mut ra, mut rb) = (PeerRegistry::new(), PeerRegistry::new());
    ra.trust(b.public_key());
    rb.trust(a.public_key());
    thread::scope(|s| {
        let h = s.spawn(|| {
            Session::establish_over(
                Box::new(cb),
                Role::Responder,
                &b,
                &rb,
                SessionConfig::default(),
                None,
            )
            .unwrap()
        });
        let sa = Session::establish_over(
            Box::new(ca),
            Role::Initiator,
            &a,
            &ra,
            SessionConfig::default(),
            None,
        )
        .unwrap();
        (sa, h.join().unwrap())
    })
}

/// A chat end plus a thread that keeps calling `next_event` and forwards the
/// events, as an app's loop would.
struct End {
    chat: Arc<Direct>,
    events: Receiver<DirectEvent>,
}

fn end(session: Session, cfg: DirectConfig) -> End {
    let chat = Arc::new(Direct::new(Arc::new(session), cfg).unwrap());
    let (tx, events) = channel();
    let c = chat.clone();
    thread::spawn(move || {
        while let Ok(e) = c.next_event() {
            if tx.send(e).is_err() {
                break;
            }
        }
    });
    End { chat, events }
}

fn pair(cfg_b: DirectConfig) -> (End, End) {
    let (sa, sb) = sessions();
    (end(sa, DirectConfig::default()), end(sb, cfg_b))
}

impl End {
    fn next(&self) -> DirectEvent {
        self.events
            .recv_timeout(Duration::from_secs(10))
            .expect("timed out waiting for an event")
    }
    fn quiet(&self) -> bool {
        self.events
            .recv_timeout(Duration::from_millis(300))
            .is_err()
    }
}

#[derive(Clone, Default)]
struct MemSink(Arc<Mutex<Vec<u8>>>);

impl FileSink for MemSink {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut v = self.0.lock().unwrap();
        let end = offset as usize + data.len();
        if v.len() < end {
            v.resize(end, 0);
        }
        v[offset as usize..end].copy_from_slice(data);
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn read_back(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<bool> {
        let v = self.0.lock().unwrap();
        let end = offset as usize + buf.len();
        if v.len() < end {
            return Ok(false);
        }
        buf.copy_from_slice(&v[offset as usize..end]);
        Ok(true)
    }
}

fn file_of(n: usize) -> Arc<MemorySource> {
    Arc::new(MemorySource((0..n).map(|i| (i * 31 % 251) as u8).collect()))
}

fn offered(e: DirectEvent) -> (FileId, symbolon::file::FileOffer) {
    match e {
        DirectEvent::FileOffered { file, offer } => (file, offer),
        other => panic!("expected an offer, got {other:?}"),
    }
}

#[test]
fn text_goes_both_ways() {
    let (a, b) = pair(DirectConfig::default());
    a.chat.send_text(b"hello").unwrap();
    assert_eq!(b.next(), DirectEvent::Text(b"hello".to_vec()));
    b.chat.send_text(b"").unwrap();
    assert_eq!(a.next(), DirectEvent::Text(vec![]));
}

#[test]
fn a_file_is_shown_first_and_sent_only_when_accepted() {
    let (a, b) = pair(DirectConfig::default());
    let src = file_of(700_000);
    let want = src.0.clone();
    let id = a
        .chat
        .offer_file(src, Some("notes.bin"), DEFAULT_CHUNK_SIZE)
        .unwrap();

    let (file, offer) = offered(b.next());
    assert_eq!(file, id);
    assert_eq!(offer.name.as_deref(), Some("notes.bin"));
    assert_eq!(offer.size, 700_000);
    assert_eq!(offer.prefix, want[..512].to_vec());

    // No yes, no transfer: nothing happens on either side.
    assert!(b.quiet() && a.quiet());

    let sink = MemSink::default();
    b.chat.accept_file(&file, Box::new(sink.clone())).unwrap();
    loop {
        match b.next() {
            DirectEvent::FileComplete { file: f } => {
                assert_eq!(f, id);
                break;
            }
            DirectEvent::FileProgress { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(*sink.0.lock().unwrap(), want);
}

#[test]
fn an_empty_file_transfers() {
    let (a, b) = pair(DirectConfig::default());
    a.chat
        .offer_file(file_of(0), None, DEFAULT_CHUNK_SIZE)
        .unwrap();
    let (file, _) = offered(b.next());
    b.chat
        .accept_file(&file, Box::new(MemSink::default()))
        .unwrap();
    assert!(matches!(b.next(), DirectEvent::FileComplete { .. }));
}

#[test]
fn declining_forgets_the_offer_and_tells_nobody() {
    let (a, b) = pair(DirectConfig::default());
    a.chat
        .offer_file(file_of(5_000), None, MIN_CHUNK_SIZE)
        .unwrap();
    let (file, _) = offered(b.next());
    b.chat.decline_file(&file);
    assert!(b
        .chat
        .accept_file(&file, Box::new(MemSink::default()))
        .is_err());
    assert!(a.quiet(), "the offerer must not learn about the decline");
}

#[test]
fn withdrawing_takes_the_offer_back() {
    let (a, b) = pair(DirectConfig::default());
    let id = a
        .chat
        .offer_file(file_of(5_000), None, MIN_CHUNK_SIZE)
        .unwrap();
    let (file, _) = offered(b.next());
    a.chat.withdraw_file(&id).unwrap();
    assert_eq!(b.next(), DirectEvent::FileWithdrawn { file });
    assert!(b
        .chat
        .accept_file(&file, Box::new(MemSink::default()))
        .is_err());
    // Withdrawing what is not on offer is an error.
    assert!(a.chat.withdraw_file(&id).is_err());
}

#[test]
fn an_offer_over_the_limit_is_shown_but_cannot_be_accepted() {
    let (a, b) = pair(DirectConfig {
        max_file_size: 1_000,
        ..DirectConfig::default()
    });
    a.chat
        .offer_file(file_of(5_000), None, MIN_CHUNK_SIZE)
        .unwrap();
    let (file, offer) = offered(b.next());
    assert_eq!(offer.size, 5_000);
    assert!(b
        .chat
        .accept_file(&file, Box::new(MemSink::default()))
        .is_err());
}

#[test]
fn the_same_file_cannot_be_accepted_twice_and_downloads_are_capped() {
    let (a, b) = pair(DirectConfig {
        max_concurrent_downloads: 1,
        ..DirectConfig::default()
    });
    // Big enough that the first is still running when we try the others.
    a.chat
        .offer_file(file_of(3_000_000), None, MIN_CHUNK_SIZE)
        .unwrap();
    a.chat
        .offer_file(file_of(3_000_001), None, MIN_CHUNK_SIZE)
        .unwrap();
    let (f1, _) = offered(b.next());
    let (f2, _) = offered(b.next());
    b.chat
        .accept_file(&f1, Box::new(MemSink::default()))
        .unwrap();
    assert!(b
        .chat
        .accept_file(&f1, Box::new(MemSink::default()))
        .is_err());
    assert!(b
        .chat
        .accept_file(&f2, Box::new(MemSink::default()))
        .is_err());
}

#[test]
fn a_peer_cannot_make_us_remember_unlimited_offers() {
    let (a, b) = pair(DirectConfig::default());
    for i in 0..(MAX_PENDING_OFFERS + 20) {
        a.chat
            .offer_file(
                Arc::new(MemorySource(i.to_be_bytes().to_vec())),
                None,
                MIN_CHUNK_SIZE,
            )
            .unwrap();
    }
    let mut shown = 0;
    while let Ok(e) = b.events.recv_timeout(Duration::from_millis(500)) {
        assert!(matches!(e, DirectEvent::FileOffered { .. }));
        shown += 1;
    }
    assert_eq!(shown, MAX_PENDING_OFFERS);
}

/// Wrap a frame the way the chat does: type byte 2, then the frame.
fn frame_msg(f: &FileFrame) -> Vec<u8> {
    let mut v = vec![2u8];
    v.extend_from_slice(&f.encode());
    v
}

#[test]
fn junk_and_unsolicited_messages_are_ignored_and_the_chat_goes_on() {
    let (sa, sb) = sessions();
    let b = end(sb, DirectConfig::default());
    let junk: Vec<Vec<u8>> = vec![
        vec![],           // empty
        vec![9, 1, 2, 3], // unknown type
        vec![1, 0, 0],    // truncated offer
        vec![2, 0xFF],    // truncated frame
        vec![3, 1, 2],    // withdraw with a short id
        vec![3; 33],      // withdraw of something never offered
        frame_msg(&FileFrame::Chunk {
            file: [7; 32],
            index: 0,
            data: vec![1, 2, 3],
        }), // a chunk nobody asked for
        frame_msg(&FileFrame::Manifest {
            file: [7; 32],
            manifest: vec![0; 32],
        }), // a manifest nobody asked for
        frame_msg(&FileFrame::Unavailable { file: [7; 32] }),
    ];
    for m in &junk {
        sa.send(m).unwrap();
    }
    sa.send(&[0, b'o', b'k']).unwrap();
    // Only the final text arrives; none of the junk produced an event.
    assert_eq!(b.next(), DirectEvent::Text(b"ok".to_vec()));
}

#[test]
fn asking_for_a_file_never_offered_gets_unavailable() {
    let (sa, sb) = sessions();
    let _b = end(sb, DirectConfig::default());
    sa.send(&frame_msg(&FileFrame::ManifestRequest { file: [5; 32] }))
        .unwrap();
    sa.send(&frame_msg(&FileFrame::ChunkRequest {
        file: [5; 32],
        indices: vec![0],
    }))
    .unwrap();
    for _ in 0..2 {
        let reply = sa.recv().unwrap();
        assert_eq!(reply[0], 2);
        assert!(matches!(
            FileFrame::decode(&reply[1..]).unwrap(),
            FileFrame::Unavailable { file } if file == [5; 32]
        ));
    }
}

#[test]
fn a_lying_peer_ends_the_download_and_nothing_is_written() {
    let (sa, sb) = sessions();
    let b = end(sb, DirectConfig::default());

    // The peer offers a real file but then answers with another file's manifest.
    let real = file_of(40_000);
    let other = Arc::new(MemorySource(vec![9; 40_000]));
    let (offer, _) = prepare(real.as_ref(), None, MIN_CHUNK_SIZE).unwrap();
    let (_, wrong_manifest) = prepare(other.as_ref(), None, MIN_CHUNK_SIZE).unwrap();
    let mut msg = vec![1u8];
    msg.extend_from_slice(&offer.encode());
    sa.send(&msg).unwrap();

    let (file, _) = offered(b.next());
    let sink = MemSink::default();
    b.chat.accept_file(&file, Box::new(sink.clone())).unwrap();
    let req = sa.recv().unwrap();
    assert!(matches!(
        FileFrame::decode(&req[1..]).unwrap(),
        FileFrame::ManifestRequest { .. }
    ));
    sa.send(&frame_msg(&FileFrame::Manifest {
        file,
        manifest: wrong_manifest.encode(),
    }))
    .unwrap();
    assert!(matches!(b.next(), DirectEvent::FileFailed { .. }));
    assert!(sink.0.lock().unwrap().is_empty());
}

#[test]
fn the_same_file_can_be_offered_again_after_it_finished() {
    let (a, b) = pair(DirectConfig::default());
    for _ in 0..2 {
        a.chat
            .offer_file(file_of(5_000), None, MIN_CHUNK_SIZE)
            .unwrap();
        let (file, _) = offered(b.next());
        b.chat
            .accept_file(&file, Box::new(MemSink::default()))
            .unwrap();
        loop {
            match b.next() {
                DirectEvent::FileComplete { .. } => break,
                DirectEvent::FileProgress { .. } => {}
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}

#[test]
fn a_restarted_download_keeps_what_verifies_and_only_fetches_the_rest() {
    let (a, b) = pair(DirectConfig::default());
    let src = file_of(10 * MIN_CHUNK_SIZE as usize); // ten chunks
    let want = src.0.clone();
    a.chat.offer_file(src, None, MIN_CHUNK_SIZE).unwrap();
    let (file, _) = offered(b.next());

    // What an earlier attempt left: the first six chunks, one of them damaged.
    let cs = MIN_CHUNK_SIZE as usize;
    let mut left = want[..6 * cs].to_vec();
    left[2 * cs + 5] ^= 0xFF; // chunk 2 is damaged
    let sink = MemSink(Arc::new(Mutex::new(left)));
    b.chat.accept_file(&file, Box::new(sink.clone())).unwrap();

    // The first thing reported is the progress already in hand: 5 of 10.
    match b.next() {
        DirectEvent::FileProgress { done, total, .. } => assert_eq!((done, total), (5, 10)),
        other => panic!("expected progress from the leftover, got {other:?}"),
    }
    loop {
        match b.next() {
            DirectEvent::FileComplete { .. } => break,
            DirectEvent::FileProgress { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(
        *sink.0.lock().unwrap(),
        want,
        "the damaged chunk was replaced"
    );
}
