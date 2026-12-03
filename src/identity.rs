//! Long-term peer identity.
//!
//! # Trust model
//!
//! This library does **not** use a certificate authority. In a pure P2P
//! setting there usually isn't one to trust anyway. Instead every peer has a
//! long-term Ed25519 keypair, and *before* two peers ever talk to each other
//! they must exchange their public keys (or a fingerprint of them) over some
//! channel they already trust: read out loud on a phone call, scanned as a
//! QR code in person, published somewhere both sides already trust, etc.
//! This is the same "pin the key, verify out of band" model SSH's
//! `known_hosts` and Signal's "safety numbers" use, and it is the only sound
//! way to get real mutual authentication without a CA.
//!
//! We deliberately do **not** implement Trust-On-First-Use (silently
//! trusting whichever key shows up first). TOFU is convenient but it means
//! an attacker who is on-path for the *very first* connection can plant
//! themselves permanently. Callers who want TOFU can implement it explicitly
//! on top of [`PeerRegistry`] (add the key the first time you see it) —
//! but the default posture here is "only talk to peers I already know".

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;

use crate::error::{ChatError, Result};

pub use crate::ids::PeerId;

/// Derive the [`PeerId`] fingerprint for a given Ed25519 public key: the
/// SHA-256 hash of the 32 key bytes.
pub fn fingerprint(public_key: &VerifyingKey) -> PeerId {
    use sha2::{Digest, Sha256};
    PeerId::from_bytes(Sha256::digest(public_key.as_bytes()).into())
}

/// Our own long-term identity: a signing keypair that proves "I am me"
/// across sessions and reconnects. Generate this once and persist the
/// private key somewhere safe (a real deployment would store this
/// encrypted-at-rest; that's outside this crate's scope).
pub struct Identity {
    pub(crate) signing_key: SigningKey,
}

impl Identity {
    /// Generate a brand-new random identity keypair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Identity { signing_key }
    }

    /// Recreate an identity from previously-saved private key bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Identity {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    /// The 32 raw private key bytes, for persistence. Handle with care:
    /// anyone who obtains these can impersonate us to every peer that has
    /// our public key pinned.
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// A 32-byte key for YOUR OWN use (encrypting an add-on's files, say),
    /// derived from this identity and the `label` (and optional `context`)
    /// you choose. The same identity, label and context give the same key on
    /// any machine; nobody without the identity can compute it. Different
    /// labels give independent keys, and `symbolon/...` labels are reserved.
    /// See [`crate::derive`] for the rules and what is promised.
    pub fn derive_key(&self, label: &str, context: &[u8]) -> Result<crate::derive::DerivedKey> {
        let seed = zeroize::Zeroizing::new(self.signing_key.to_bytes());
        crate::derive::identity_key(&seed, label, context)
    }

    /// Our long-term public key, safe to share with anyone.
    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Our own fingerprint, suitable for display / out-of-band verification.
    pub fn fingerprint(&self) -> PeerId {
        fingerprint(&self.public_key())
    }

    /// Sign an arbitrary message with our long-term identity key. Used
    /// exactly once per connection, during the handshake, to bind our
    /// identity to that specific session's ephemeral keys.
    pub fn sign(&self, message: &[u8]) -> ed25519_dalek::Signature {
        self.signing_key.sign(message)
    }
}

/// The set of peer identities we've pinned and are willing to talk to.
///
/// This is deliberately a simple allow-list: connections from (or to)
/// identities that are not in here are rejected before any application data
/// is exchanged, closing off impersonation and unknown-attacker MITM
/// attempts against the handshake.
pub struct PeerRegistry {
    store: std::sync::Arc<dyn crate::truststore::TrustStore>,
}

impl Default for PeerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerRegistry {
    /// A registry backed by a fresh in-memory [`crate::truststore::MemoryTrustStore`].
    pub fn new() -> Self {
        Self::with_store(std::sync::Arc::new(
            crate::truststore::MemoryTrustStore::new(),
        ))
    }

    /// A registry backed by any [`crate::truststore::TrustStore`]. Clones of
    /// the `Arc` share one list, so approvals made in your UI take effect
    /// for new handshakes immediately.
    pub fn with_store(store: std::sync::Arc<dyn crate::truststore::TrustStore>) -> Self {
        PeerRegistry { store }
    }

    /// The backing store (to list, approve or revoke keys).
    pub fn store(&self) -> &std::sync::Arc<dyn crate::truststore::TrustStore> {
        &self.store
    }

    /// Pin a peer's public key as trusted. Call this only after verifying
    /// the key out-of-band (see module docs). If the backing store fails to
    /// persist, the error is returned by [`PeerRegistry::try_trust`]; this
    /// convenience form ignores it (fine for the in-memory default).
    pub fn trust(&mut self, public_key: VerifyingKey) -> PeerId {
        let id = fingerprint(&public_key);
        let _ = self.store.add(public_key);
        id
    }

    /// Like [`PeerRegistry::trust`] but reports store failures.
    pub fn try_trust(&self, public_key: VerifyingKey) -> Result<PeerId> {
        let id = fingerprint(&public_key);
        self.store.add(public_key)?;
        Ok(id)
    }

    /// Look up whether a given public key is trusted, returning its
    /// fingerprint if so. An untrusted key is recorded in the store's
    /// approval queue (if it has one) and rejected.
    pub fn verify_trusted(&self, public_key: &VerifyingKey) -> Result<PeerId> {
        if self.store.is_trusted(public_key) {
            Ok(fingerprint(public_key))
        } else {
            self.store.record_unknown(public_key);
            Err(ChatError::UnknownPeer)
        }
    }

    /// Verify a signature was produced by the given (trusted) public key
    /// over the given message.
    pub fn verify_signature(
        public_key: &VerifyingKey,
        message: &[u8],
        signature: &ed25519_dalek::Signature,
    ) -> Result<()> {
        public_key
            .verify(message, signature)
            .map_err(|_| ChatError::HandshakeAuthenticationFailed)
    }
}

/// Encode a public key as 64 lowercase hex characters - the form people
/// copy/paste or put in a QR code when pinning each other out-of-band.
pub fn encode_public_key(key: &VerifyingKey) -> String {
    key.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse the output of [`encode_public_key`]. Rejects wrong length,
/// non-hex characters, and byte strings that are not a valid Ed25519 point.
/// Surrounding whitespace is tolerated (pasted keys often carry a newline).
pub fn decode_public_key(hex: &str) -> Result<VerifyingKey> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(ChatError::MalformedMessage(
            "public key must be 64 hex characters",
        ));
    }
    let mut bytes = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| ChatError::MalformedMessage("public key is not hex"))?;
        bytes[i] = u8::from_str_radix(pair, 16)
            .map_err(|_| ChatError::MalformedMessage("public key is not hex"))?;
    }
    VerifyingKey::from_bytes(&bytes).map_err(|_| ChatError::InvalidPublicKey)
}

#[cfg(test)]
mod key_hex_tests {
    use super::*;

    #[test]
    fn public_key_hex_round_trips() {
        let id = Identity::generate();
        let hex = encode_public_key(&id.public_key());
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_public_key(&hex).unwrap(), id.public_key());
        assert_eq!(
            decode_public_key(&format!("  {hex}\n")).unwrap(),
            id.public_key()
        );
    }

    #[test]
    fn malformed_public_key_strings_are_rejected() {
        for bad in [
            "",
            "abcd",
            &"zz".repeat(32),
            &"0".repeat(63),
            &"0".repeat(65),
            "é".repeat(32).as_str(),
        ] {
            assert!(decode_public_key(bad).is_err(), "accepted {bad:?}");
        }
    }
}
