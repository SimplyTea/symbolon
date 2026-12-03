# Key derivation for add-ons

Status: **built (0.4.0).** Code: `src/derive.rs`, `Identity::derive_key`,
`Session::export_key`. Example: `cargo run --example addon_keys`.

An add-on (a backup tool, a verification-code feature, voice chat, an app
that encrypts its own files) needs keys. It must not be handed the keys the
core uses, and two add-ons must not get the same key by accident. So the
library offers two derivation calls and keeps everything else private.

## The two sources

| | `Identity::derive_key(label, context)` | `Session::export_key(label, context)` |
|---|---|---|
| Who can compute it | Only the holder of the identity (any machine with the same identity file) | **Both peers** of one connection, and nobody else |
| Sent over the wire? | No | No: both sides ran the same handshake |
| Lives | As long as the identity | Until the link is re-established |
| Good for | Encrypting an add-on's own files or database; a stable local secret | Anything two peers do together: a call, a key-confirmation step, a pairing code |
| Post-quantum | Symmetric only (no public-key scheme involved) | Inherits the hybrid ML-KEM + X25519 handshake |

The session call is an **exporter**, the same idea as TLS's (RFC 5705, and
RFC 8446 section 7.5). Inside the handshake the library derives a separate
"exporter secret" from the combined key-exchange secret and the transcript,
under its own label (`symbolon/exporter/v1`). The message keys, the ratchet
and the exporter are three unrelated derivations of the same handshake, so
exporting a key cannot weaken or reveal the others.

## How a key is made

HKDF-SHA256. The input secret is the identity's seed or the exporter secret.
The salt names the source. The "info" is
`"symbolon/derive/v1" || source byte || len(label) || label || len(context) || context`.
Both parts are length-prefixed, so `("ab", "c")` and `("a", "bc")` give
different keys (tested), and the source byte means the same label and context
from the two sources never collide (tested). The result is 32 bytes, wiped
from memory when dropped.

## Label rules

- 1 to 64 bytes of printable ASCII, no spaces.
- Start with your crate or app name, end with a version: `acme-backup/file-key/v1`.
  A change of purpose is a new label; a change of format is a new version.
- Anything starting with `symbolon/` (any capitals) is **reserved** and refused,
  so an add-on can never ask for a key in the library's own space.
- The optional **context** (up to 1024 bytes) picks one key out of many for a
  label: a file id, a call id, a peer id.

## What is promised

- Different (label, context) pairs give independent keys.
- The same inputs give the same identity key everywhere, and the same session
  key for the life of one connection (tested across two peers).
- A session key **changes after a reconnect**, because it comes from the new
  handshake. Both sides still agree afterwards (tested). If your add-on needs a
  key that outlives reconnects, send a fresh random value in a message and use
  it as the context.
- Two different sessions between the same peers give different keys (tested).
  A session with someone else gives a different key (tested).

## What is not promised

- An identity key is **only as secret as the identity file**. Anyone holding the
  identity computes it. It is not a recoverable backup key; lose the identity
  and you lose the key.
- Groups have no shared secret (a group is a mesh of pairwise sessions), so
  there is no group-wide export. An add-on that needs one derives it per pair,
  or waits for tree groups.
- The library does not check how you USE the key. Do not use one key for two
  jobs; derive two.
- The key is 256-bit symmetric. Against a quantum computer that is about 128
  bits of security (Grover), which is fine.

## Two examples

Encrypting a file the add-on stores for the user:

```rust
let key = identity.derive_key("acme-backup/file-key/v1", file_id.as_bytes())?;
// use `key` with an AEAD of your choice; never reuse a nonce under it
```

Keys for a call between two peers (nothing is sent to agree on them):

```rust
let call_key = session.export_key("acme-voice/call-key/v1", &call_id)?;
// both sides get the same bytes; derive a second key for the other direction
// with another context, e.g. b"call-42/a-to-b"
```

A verification code (safety number) does **not** need this: it can be a hash
of the two public keys, which both people already know, and is stable across
sessions. See [Future crypto](FUTURE_CRYPTO.md) and the plan's add-on list.

## Related

[Identity and trust](IDENTITY_AND_TRUST.md), [Sessions](SESSIONS.md),
[Wire format](WIRE_FORMAT.md) (what is derived at the end of the handshake),
[Threat model](THREAT_MODEL.md).
