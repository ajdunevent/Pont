# Pont's patch to imap-types and imap-codec

These are imap-types 2.0.0-alpha.8 and imap-codec 2.0.0-alpha.10 from crates.io with IMAP `PREVIEW` (RFC 8970) added, used through `[patch.crates-io]` in Pont's `Cargo.toml`. Without it a client's `FETCH ... (PREVIEW)` fails to parse, the client gets an untagged `BAD`, and some clients wait forever.

Changes:

- `imap-types/src/fetch.rs`: `MessageDataItemName::Preview { lazy }` and `MessageDataItem::Preview(NString)`.
- `imap-codec/src/fetch.rs`: parses `PREVIEW` and `PREVIEW (LAZY)` in FETCH, and `PREVIEW <nstring>` in responses.
- `imap-codec/src/codec/encode.rs`: encodes both.

Other RFC 8970 modifiers are not parsed; the RFC defines only `LAZY`. Drop both copies, and the `[patch.crates-io]` section, once an upstream release has `PREVIEW`.

Both crates are by Damian Poddebniak and contributors, MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`, copied from the upstream repository since the published crates leave them out).
