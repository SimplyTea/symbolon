//! Sample conversation shown with `--demo`, so the look can be judged
//! (and screenshotted) without any network or identity.

use crate::model::*;

pub fn sample() -> Vec<Chat> {
    vec![
        Chat {
            peer: "Pi".into(),
            fingerprint: "7f3a 91c2 0be4 55d1".into(),
            state: Link::Secure,
            items: vec![
                Item::Note("Secure session established · hybrid X25519 + ML-KEM-768".into()),
                Item::Text { mine: false, text: "hey, are you getting this?".into(), time: "21:04".into(), status: None },
                Item::Text { mine: true, text: "loud and clear. sending the log now".into(), time: "21:04".into(), status: Some(Status::Read) },
                Item::File(FileCard {
                    id: None,
                    mine: true,
                    name: "build.log".into(),
                    size: 3_412_880,
                    done: 3_412_880,
                    state: FileState::Done,
                    time: "21:05".into(),
                }),
                Item::File(FileCard {
                    id: None,
                    mine: false,
                    name: "kernel-6.18.tar.xz".into(),
                    size: 142_606_336,
                    done: 61_865_984,
                    state: FileState::Receiving,
                    time: "21:07".into(),
                }),
                Item::File(FileCard {
                    id: None,
                    mine: false,
                    name: "notes.pdf".into(),
                    size: 482_113,
                    done: 0,
                    state: FileState::Offered,
                    time: "21:08".into(),
                }),
            ],
            wire: wire(),
        },
        Chat {
            peer: "Laptop".into(),
            fingerprint: "c0de 12ab 98f0 7733".into(),
            state: Link::Offline,
            items: vec![],
            wire: vec![],
        },
    ]
}

pub fn wire() -> Vec<WireLine> {
    let l = |dir: Dir, layer: &str, what: &str, bytes: usize| WireLine {
        dir,
        layer: layer.into(),
        what: what.into(),
        bytes: Some(bytes),
    };
    vec![
        l(Dir::Out, "frame", "Hello (ephemeral keys, ML-KEM-768 pk)", 1216),
        l(Dir::In, "frame", "Reply (ciphertext, signature)", 1184),
        l(Dir::Out, "frame", "Confirm", 240),
        l(Dir::Out, "ratchet", "Direct::Text", 96),
        l(Dir::In, "ratchet", "Direct::Text", 112),
        l(Dir::Out, "ratchet", "Direct::Offer build.log", 160),
        l(Dir::In, "ratchet", "Direct::Frame ChunkRequest ×8", 64),
        l(Dir::Out, "ratchet", "Direct::Frame Chunk 0..8", 262_144),
    ]
}
