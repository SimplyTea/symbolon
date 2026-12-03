//! Deriving keys for add-ons and apps.
//!
//! Add-on crates (a backup tool, a verification-code feature, voice chat, an
//! app encrypting its own files) need keys of their own. They must never be
//! handed the keys the core uses, and two add-ons must never end up with the
//! same key by accident. This module gives them two sources, both going
//! through HKDF-SHA256 with the **label** the add-on picks bound in:
//!
//! | Source | Call | Who gets the same key | Lives |
//! |---|---|---|---|
//! | Your long-term identity | [`Identity::derive_key`](crate::identity::Identity::derive_key) | only you, on any machine with the same identity file | as long as the identity |
//! | One connection to one peer | [`Session::export_key`](crate::session::Session::export_key) | **both** peers, and nobody else | until the link is re-established |
//!
//! The second is an "exporter", the same idea as TLS's (RFC 5705 / 8446
//! section 7.5): both sides ran the same handshake, so both can compute the
//! same key without sending anything, and the key is unrelated to the
//! message keys and the ratchet.
//!
//! # Labels and context
//!
//! * The **label** names the purpose and owner, for example
//!   `"acme-backup/file-key/v1"`. Printable ASCII, 1 to 64 bytes. Put your
//!   crate or app name first and a version last, so a change of use is a new
//!   label. Labels starting with `symbolon/` are reserved and refused.
//! * The **context** is optional extra bytes (up to 1024) mixed into the key,
//!   for example a file id or a call id, so one label can produce many keys.
//! * Label and context are length-prefixed in the HKDF input, so
//!   `("ab", "c")` and `("a", "bc")` give different keys.
//!
//! # What is and is not promised
//!
//! * Different (label, context) pairs give independent keys: learning one
//!   tells you nothing about another.
//! * The key is 32 bytes. Need more? Derive again with another context.
//! * The same inputs always give the same key (identity) or the same key
//!   for the life of one connection (session). A session key CHANGES when
//!   the link is re-established, because it comes from that handshake; if
//!   your add-on needs a key that survives reconnects, exchange a fresh
//!   random value in a message and use it as the context.
//! * An identity-derived key is only as secret as the identity file. Anyone
//!   with the identity can compute it. It is NOT a backup key you can
//!   recover without the identity.
//! * Keys are symmetric 256-bit, so quantum attacks (Grover) leave about 128
//!   bits. A session key inherits the handshake's hybrid post-quantum
//!   protection; an identity key does not depend on any public-key scheme.
//! * Returned keys are wiped from memory when dropped. Copying them out
//!   leaves the copy your responsibility.
//!
//! See `docs/KEY_DERIVATION.md` for worked examples.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{ChatError, Result};

/// Longest label, in bytes.
pub const MAX_LABEL: usize = 64;
/// Longest context, in bytes.
pub const MAX_CONTEXT: usize = 1024;
/// Labels starting with this belong to the library itself.
const RESERVED_PREFIX: &str = "symbolon/";

/// A 32-byte derived key, wiped when dropped.
pub type DerivedKey = Zeroizing<[u8; 32]>;

/// Which source a key comes from. Part of the HKDF input, so the same
/// label and context from two sources can never collide.
#[derive(Clone, Copy)]
enum Source {
    Identity = 0,
    Session = 1,
}

/// Check a label: 1..=64 printable ASCII bytes, not in the reserved space.
pub fn check_label(label: &str) -> Result<()> {
    if label.is_empty() || label.len() > MAX_LABEL {
        return Err(ChatError::KeyDerivation("label must be 1 to 64 bytes"));
    }
    if !label.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ChatError::KeyDerivation(
            "label may only use printable ASCII without spaces",
        ));
    }
    if label.to_ascii_lowercase().starts_with(RESERVED_PREFIX) {
        return Err(ChatError::KeyDerivation(
            "labels starting with \"symbolon/\" are reserved for the library",
        ));
    }
    Ok(())
}

/// The HKDF "info": domain tag, source, then label and context with lengths.
fn info(source: Source, label: &str, context: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + label.len() + context.len());
    v.extend_from_slice(b"symbolon/derive/v1");
    v.push(source as u8);
    v.extend_from_slice(&(label.len() as u16).to_be_bytes());
    v.extend_from_slice(label.as_bytes());
    v.extend_from_slice(&(context.len() as u32).to_be_bytes());
    v.extend_from_slice(context);
    v
}

fn expand(
    source: Source,
    salt: &[u8],
    secret: &[u8; 32],
    label: &str,
    context: &[u8],
) -> Result<DerivedKey> {
    check_label(label)?;
    if context.len() > MAX_CONTEXT {
        return Err(ChatError::KeyDerivation(
            "context is longer than 1024 bytes",
        ));
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info(source, label, context), out.as_mut_slice())
        .expect("32 bytes is a valid HKDF output length");
    Ok(out)
}

/// A key from the identity's secret seed. See the module docs.
pub(crate) fn identity_key(seed: &[u8; 32], label: &str, context: &[u8]) -> Result<DerivedKey> {
    expand(
        Source::Identity,
        b"symbolon/derive/identity/v1",
        seed,
        label,
        context,
    )
}

/// A key from a session's exporter secret. See the module docs.
pub(crate) fn session_key(exporter: &[u8; 32], label: &str, context: &[u8]) -> Result<DerivedKey> {
    expand(
        Source::Session,
        b"symbolon/derive/session/v1",
        exporter,
        label,
        context,
    )
}

/// The per-handshake exporter secret: derived from the handshake's combined
/// secret and transcript with its own label, so it is independent of the
/// message keys and of the ratchet. Never leaves the library; add-ons only
/// ever see keys derived FROM it.
pub(crate) fn exporter_secret(combined: &[u8; 32], transcript: &[u8; 32]) -> DerivedKey {
    let hk = Hkdf::<Sha256>::new(Some(transcript), combined);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"symbolon/exporter/v1", out.as_mut_slice())
        .expect("32 bytes is a valid HKDF output length");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7; 32];

    #[test]
    fn the_same_inputs_give_the_same_key() {
        let a = identity_key(&SEED, "acme/backup/v1", b"ctx").unwrap();
        let b = identity_key(&SEED, "acme/backup/v1", b"ctx").unwrap();
        assert_eq!(*a, *b);
    }

    #[test]
    fn any_change_of_label_context_secret_or_source_changes_the_key() {
        let base = identity_key(&SEED, "acme/backup/v1", b"ctx").unwrap();
        let others = [
            identity_key(&SEED, "acme/backup/v2", b"ctx").unwrap(),
            identity_key(&SEED, "acme/backup/v1", b"ctx2").unwrap(),
            identity_key(&SEED, "acme/backup/v1", b"").unwrap(),
            identity_key(&[8; 32], "acme/backup/v1", b"ctx").unwrap(),
            session_key(&SEED, "acme/backup/v1", b"ctx").unwrap(),
        ];
        for o in others {
            assert_ne!(*base, *o);
        }
    }

    #[test]
    fn label_and_context_cannot_be_shifted_into_each_other() {
        let a = identity_key(&SEED, "ab", b"c").unwrap();
        let b = identity_key(&SEED, "a", b"bc").unwrap();
        assert_ne!(*a, *b);
    }

    #[test]
    fn reserved_and_malformed_labels_are_refused() {
        for bad in [
            "",
            "symbolon/anything",
            "Symbolon/anything",
            "SYMBOLON/x",
            "has space",
            "tab\there",
            "non-ascii-é",
            &"x".repeat(65),
        ] {
            assert!(
                matches!(check_label(bad), Err(ChatError::KeyDerivation(_))),
                "{bad:?} should be refused"
            );
        }
        for good in ["a", "acme/backup/v1", &"x".repeat(64), "symbolonx/ok"] {
            assert!(check_label(good).is_ok(), "{good:?} should be accepted");
        }
    }

    #[test]
    fn an_oversized_context_is_refused() {
        assert!(identity_key(&SEED, "a", &vec![0; MAX_CONTEXT]).is_ok());
        assert!(identity_key(&SEED, "a", &vec![0; MAX_CONTEXT + 1]).is_err());
    }

    #[test]
    fn the_exporter_secret_depends_on_both_inputs_and_is_not_a_traffic_key() {
        let a = exporter_secret(&[1; 32], &[2; 32]);
        assert_ne!(*a, *exporter_secret(&[3; 32], &[2; 32]));
        assert_ne!(*a, *exporter_secret(&[1; 32], &[4; 32]));
        // The message keys use other labels over the same inputs: they differ.
        let hk = Hkdf::<Sha256>::new(Some(&[2u8; 32]), &[1u8; 32]);
        let mut traffic = [0u8; 32];
        hk.expand(b"initiator-to-responder", &mut traffic).unwrap();
        assert_ne!(*a, traffic);
    }
}
