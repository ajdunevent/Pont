# Developing Pont

Building, packaging, and the technical notes behind Pont. For what the app does, see the [README](../README.md).

Pont is a lightweight IMAP and SMTP shim for Proton Mail, meant for devices where Proton Mail Bridge is too heavy, such as a Linux phone. It serves the mail client what it asks for and fetches message bodies only when they are opened.

Pont is an independent project. It is not made, endorsed or supported by Proton.

## What it does

IMAP and SMTP, following Proton Mail Bridge's rules throughout, with a first draft of the window and a Flatpak.

- `pont` opens the window, which signs in and shows the settings a mail client needs. Each account's session is its own keyring item (Secret Service, or the Secret portal in the Flatpak): Proton's tokens and cookies, the key passphrase, a generated password for the mail client, the addresses it accepts as login names, and whether the account is paused. Settings shared by every account (the ports, starting at login, alternative routing, whether the window shows ports apart from the address, and the next account number) are in `$XDG_CONFIG_HOME/pont/settings.json`.
- `pontd` reuses that session, refreshing the tokens as Proton requires, lists every message's metadata into a small SQLite store, and serves IMAP and SMTP on 127.0.0.1. Keys and addresses follow Proton's events, so a key added while `pontd` runs is used at once.
- A message or attachment that does not decrypt with the account's keys is passed on still encrypted, as Bridge does, so a mail client holding the right key can open it.
- Mail clients that ask for previews (IMAP `PREVIEW`, RFC 8970) get about 200 characters of the message's text, decrypted from the kept copy each time and never stored. A lazy request (`PREVIEW (LAZY)`) for a message not yet downloaded gets NIL rather than starting a download. imap-codec has no `PREVIEW`, so patched copies of it and imap-types are in `third_party/` (see `third_party/imap-codec/PONT.md`).
- An update leaves the old pontd running, so pontd replaces itself with the installed version (`src/update.rs`). Inside the Flatpak it watches for `/app/.updated`, which Flatpak creates in the running version once a newer one is installed; the window also replaces a pontd older than itself when it opens (`GetVersion`, missing before 0.1.1, counts as older). Either way pontd first waits until nothing has been busy for 10 seconds (`src/busy.rs`: open SMTP connections, running IMAP commands, listings and polls, sessions not yet in the keyring), then has the Flatpak portal start the newest version with `--replace`. That one takes the bus name, the old one shuts down cleanly on losing it, and `pontd.lock` keeps the new one off the stores, ports and keyring until the old one has exited. Open notifications are handed over with `--posted`, so none is posted twice. Idle IMAP connections are dropped; mail apps reconnect. pontd 0.1.0 reports no version and can only be told to quit, even mid-send.
- Mail can be listed, read and searched by header, marked read or unread, starred, copied and moved between folders and labels, and deleted. Folders and labels can be created, renamed and deleted under `Folders/` and `Labels/`.
- Messages can be sent. Drafts the client saves become Proton drafts; the copy a client saves in Sent after sending is matched to the message Proton already saved; other added messages are imported.

How changes map to Proton, as in Bridge:

- Copying to a folder or label adds that label. Proton folders are exclusive, so copying to a folder moves the message.
- Moving also removes the source's label when the source is a label or the destination is a folder or a system mailbox. A message moved from a folder into a label keeps its folder.
- Expunging removes the mailbox's label. In Trash and Drafts, a message left with no other place (All Mail and the other "All" views do not count) is deleted for good.
- Nothing can be copied, moved or added into All Mail, moved out of it, or moved between the Inbox and Sent.
- If Proton refuses part of a change, Pont answers NO, reads Proton's events at once and tells the client what Proton actually holds. Label changes are undone batch by batch when a later batch fails, as go-proton-api does.

How sending works, as in Bridge (`internal/services/smtp`):

- The From address must be one of the account's, with sending enabled.
- Each recipient's encryption, signing, scheme and format follow Bridge's rules (`smtp_prefs.go`, ported with its test cases): Proton's keys for the address, the contact's signed vCard (pinned keys and per-contact settings), and the account's mail settings.
- Replies and forwards are linked to the original through In-Reply-To and References, so Proton marks the original and threads the reply.
- The same message to the same recipients is not sent twice within 30 minutes, which guards against a client retrying after a timeout.
- With "Attach public key" on in Proton's settings, the address's public key is attached.

## Building

```sh
cargo build --release
```

The window needs GTK 4.12 and libadwaita 1.6. `cargo build --release --no-default-features` leaves it out, for `pontd` alone; `pont` then only says that it was built without the window.

Proton's crypto crates are built with their pure Rust backend (`rustpgp`), so no Go toolchain is needed.

### Flatpak

```sh
build-aux/dev.sh
```

`dev.sh` builds for this machine's architecture, the other one (x86_64 or aarch64, under QEMU user emulation), or both, and writes bundles to `dist/` and/or installs the build. Cargo runs inside the SDK, so only changed code is rebuilt. The manifest, `build-aux/net.dunevent.Pont.json`, builds the published release offline from `build-aux/cargo-sources.json`; after `Cargo.lock` changes, regenerate that with `build-aux/update-cargo-sources.sh`.

Releases follow the newest `<release>` in `data/net.dunevent.Pont.metainfo.xml`, whose version must equal `Cargo.toml`'s: Forgejo tags it, the mirror carries the tag to GitHub, and the FrogPak releaser builds the bundles.

Inside the Flatpak, Pont keeps its session in the Secret portal's keyring and its files under `~/.var/app/net.dunevent.Pont`, apart from any session saved outside the Flatpak, so it needs its own sign-in.

## Running

```sh
target/release/pont
```

The window starts `pontd` if it is not running: through D-Bus activation where the service file is installed (always in the Flatpak), otherwise by running the `pontd` next to `pont`. Closing the window leaves `pontd` running while an account is active (switched on, including one Proton signed out of); "Quit Pont" in the menu stops it. With no active account, `pontd` quits once no window is open: it watches the window's bus name, `net.dunevent.Pont`, so this also happens when the window crashes, when it starts at login with nothing to serve, and when `pontd` is started by hand. "Start at Login" asks the Background portal to start `pontd` at login in the Flatpak, and writes an autostart entry outside it. In the Flatpak, `pontd` also posts a one-line status through the Background portal's `SetStatus`, shown in the desktop's list of background apps: problems first (Unable to reserve port(s), No active account, Signed out by Proton, Unable to save session, Unable to connect), then Connecting, then Connected. A change waits half a second before it is posted, so brief states do not flicker. It also posts a notification, through the Notification portal, for the two problems only the user can fix: Proton ending a session ("An account was signed out by Proton", one per account, which opens that account's page) and a port held by another program ("Unable to reserve port", which opens the main page; only while an account is active). Each is posted once when the problem starts, withdrawn when it is fixed, and skipped if the window is open at that moment, since the window shows it. Pont learns that Proton ended the session only when it next talks to Proton: when `pontd` starts, when a mail client checks for mail, or when it sends. A tapped notification starts the window through D-Bus activation (`DBusActivatable` in the desktop file, `net.dunevent.Pont.service`, and `pont --gapplication-service`), which runs the window's `show-account` or `show-main` action.

Once bound, the ports are kept: a failed accept, such as from running out of file descriptors, is logged and skipped rather than closing the listeners, so another program cannot take a port while `pontd` runs.

`pontd` and the window talk over D-Bus: `pontd` owns `net.dunevent.Pont.Daemon` (see `src/dbus.rs`). The interface signs in one step at a time and exposes each account as its own object, `/net/dunevent/Pont/Account/<n>`.

`cargo run --example fake_pontd --no-default-features` stands in for `pontd` with made-up answers, for working on the window without a Proton account. `FAKE_ACCOUNTS=3` starts it with three accounts; the other variables are listed at the top of `examples/fake_pontd.rs`.

Signing in asks for the password, a two-factor code if the account uses an authenticator app, and the mailbox password if the account has one. If Proton asks for human verification, the window offers the link to complete in a browser, then continues.

## Accounts

Any number of accounts can be added. They share one IMAP port, one SMTP port and the certificate; each has its own generated password, and the login (any of the account's addresses, as Bridge accepts, with that account's password) decides which account a connection serves. The addresses are saved with the account at sign-in and kept in step with Proton's address events, so an account that is switched off still recognises them. Each account gets a number when it is added, from `next_account` in the settings, and numbers are never reused; logs, D-Bus paths and file names use the number rather than the address. The window lists accounts in the order they were added.

A connection is refused at once only when there is no account or every account is switched off. Otherwise the reason comes at login, so a mail client sees it for its own account: IMAP answers `NO [UNAVAILABLE]` and SMTP `454 4.7.0`, each with the reason (switched off, still connecting, unable to reach Proton, or signed out by Proton). A wrong address or password gets the usual refusal, so an account that is switched off is not revealed to someone without its password.

The first start of `pontd` lists every message's metadata, about 150 per request, before it accepts connections. Later starts resume from the saved event cursor.

Salutations reads its accounts from GNOME Online Accounts. Add an Email account there; for a Proton address, GNOME Online Accounts usually fills in the servers itself, from Thunderbird's autoconfig database, with Bridge's ports:

| Setting | Value |
| --- | --- |
| IMAP server | `127.0.0.1:1143`, or the port the account's page shows |
| SMTP server | `127.0.0.1:1025`, or the port the account's page shows |
| Encryption | STARTTLS after connecting, for both |
| User name | The address the account signed in with |
| Password | The one on the account's page, for both |

Ports are chosen as Bridge chooses them: IMAP takes the first free port from 1143 and SMTP the first free port from 1025, once, when `pontd` first starts. If Bridge is running at that moment, Pont takes the next ports up. The ports are kept afterwards; if one is taken later, `pontd` reports it and tries again every 30 seconds rather than moving. The window can set the ports by hand, or choose them again automatically.

The listeners belong to `pontd`, not to an account. When no account is signed in or every account is switched off, IMAP answers with a `BYE [UNAVAILABLE]` greeting and SMTP with a `554` greeting, each giving the reason, and closes the connection.

If Proton cannot be reached when `pontd` starts, it tries again after 15 seconds, doubling the wait up to five minutes. If Proton ends an account's session, `pontd` stops serving that account until it signs in again, which keeps the mail client's password and certificate.

GNOME Online Accounts offers no unencrypted option, so Pont's servers use STARTTLS with a self-signed certificate. `pontd` creates the certificate with the first account and keeps it in the keyring as its own item, apart from any account, so it changes only when the last account is removed. The Encryption row's info popover shows its SHA-256 fingerprint. GNOME Online Accounts warns about it once; trying again accepts it, as it does for Bridge. Both servers refuse logins before STARTTLS. Anything a client sends between STARTTLS and the handshake is discarded on both. Before logging in, a client has 60 seconds in all, SMTP command lines are limited to 4 KB, and IMAP accepts only small literals (64 KB) until STARTTLS. Logged-in connections close after 30 minutes without a command on IMAP (RFC 3501's minimum) and 5 minutes on SMTP (RFC 5321's suggestion). At most 16 IMAP and 16 SMTP connections per active account (and at least 16) are served at once; more are refused as temporary. Pont's state and settings folders are 0700 and their files 0600. An unfinished sign-in is abandoned after 10 minutes, and the password it held is wiped. Proton replaces the refresh token on every refresh; the new tokens are used at once, and each account saves them to the keyring in the background, retrying from 5 seconds up to every 5 minutes until it succeeds. While it keeps failing, the account page and the background status say "Unable to save session".

Environment variables:

- `PONT_IMAP_PORT` and `PONT_SMTP_PORT`: override the saved ports.

When Proton asks for everything to be listed again (a refresh event), Pont lists into a fresh store beside the current one, which keeps serving unchanged; a complete listing replaces it, and every IMAP session from before then ends with a BYE on its next command, so clients reconnect and see each mailbox's new UIDVALIDITY. A failed listing leaves the current store, and the next poll tries again. Each message's IMAP flags are kept in their own column, so a mail check reads a mailbox in one query; STATUS is counted by the database.

Pont talks to Proton at Bridge's API address, `https://mail-api.proton.me`, and, like Bridge, accepts it only if its certificate's public key is one of Bridge's pinned keys (`src/pinning.rs`), on top of the platform's certificate checks. The build takes the keys from an unchanged copy of Bridge's list, `third_party/proton-bridge/dialer_pinning.go`; `build-aux/update-bridge-pins.sh` fetches Bridge's current one for review, and the release workflow stops a release while the two lists differ. A network that intercepts HTTPS is refused. A key Proton adopts that is not on the list needs a Pont release; Proton keeps hot and cold backups on it for that reason. Unlike Bridge, Pont does not report pin mismatches to Proton. "Alternative routing" (off by default, as in Bridge) follows Bridge's alternative routing (`src/routing.rs`): when a request cannot reach Proton, Pont pings Proton while asking DNS-over-HTTPS resolvers for Proton's list of proxies: Bridge's (Quad9, Quad9 on port 5053, Google), then Cloudflare, NextDNS and CIRA Canadian Shield, members of Mozilla's Trusted Recursive Resolver programme, one at a time with Bridge's 20-second timeout, stopping at the first that answers; if Proton still does not answer, it uses the first proxy that does for 24 hours, naming the proxy in TLS and the API in the Host header over HTTP/1.1. Proxies have self-signed certificates and are trusted by their pinned keys alone. While the setting is on and Proton is unreachable, the resolvers learn that someone asked for Proton's proxy list. Log lines carry no addresses: every line passes through a filter (`src/log.rs`) that replaces anything shaped like one.

Pont checks Proton only when a mail client asks (on login, `NOOP`, `STATUS`, `SELECT`), at most once every 30 seconds, and never by itself. It does not offer IDLE, unlike Bridge: Bridge is the mail client's whole server and polls Proton's events every 20 to 40 seconds whether or not a client is connected, while Pont is a shim, so how often to check is left to the mail client's own setting.

Each account's store is `$XDG_STATE_HOME/pont/store-<n>.sqlite`. It holds message-list entries, folders and labels, the IMAP UID map, the event cursor, and the flags Proton does not keep (`\Deleted` before an expunge, `\Answered` set by the client, and keywords such as `$Junk`). The first time a client asks about a message (its header, structure or size), Pont downloads it once without its attachments, builds it with placeholder bytes for each attachment, and saves the real header, structure and size together with Proton's message, body still encrypted. Listing and downloading then always agree, and opening the message later downloads only its attachments. A FETCH that covers many new messages prepares six at a time and answers each as soon as it is ready, since clients such as Geary give up on a command that stays silent for 30 seconds. Decrypting and building run on helper threads, two at a time. The last four built messages are kept in memory, each until two minutes after its last use, so a client that fetches one message in several pieces downloads it once and decrypted mail does not linger once the client is done.

`cargo run --example fixture_server --no-default-features` serves made-up mail on port 11440 (user `user@example.com`, password `secret`, STARTTLS with a certificate made for each run) without Proton, for trying a mail client against the server. Its SMTP port, 11441, only prints what it receives.

## If needed

Features held back until a real need shows up.

- **More CPU-heavy work off the main thread.** Opening messages already decrypts and builds on helper threads, two at a time (`off_thread` in `src/daemon.rs`). Key unlocking (account start, `Identity::apply`, sign-in) and encrypting mail for sending still run on the thread every connection shares, so they hold up other connections while they run. If that is ever noticeable, key unlocking is a small change; sending is fiddlier, as encryption is spread through `src/send` between network calls.

- **Listening for other devices.** `pontd` listens on 127.0.0.1 only, as Bridge does. Serving other devices would put the generated password alone between the network and the mailbox, so it would need to be off by default with a clear warning, throttle failed logins, and solve the certificate, which names only `127.0.0.1` and `localhost` while a device's network address changes from network to network.
- **IPv6 loopback.** A client given `localhost` may try `::1` first, and one that does not fall back (as in Node.js 17 to 19) would fail to connect. The window shows `127.0.0.1`, so only typed-in `localhost` is affected. The fix is listening on `::1` too, checking both addresses when choosing ports, and adding `::1` to the certificate, which means trusting it again.

## App identity

Every request to Proton carries an `x-pm-appversion` header naming the client. Proton rejects product names it does not know: `linux-pont@0.1.0-dev` gets error 2064, "Product `pont` is not valid". Pont will not claim to be Proton Mail Bridge or another Proton app, so it sends the generic `Other`, as the third-party bridge hydroxide does.

`PONT_APP_VERSION` overrides the header:

```sh
PONT_APP_VERSION='<identity>' target/release/pontd
```

Whether Proton will recognise a name of Pont's own is an open question (spec, question 7).

## Requirements

- A paid Proton Mail plan, as for Proton Mail Bridge.
- An authenticator app (TOTP) for two-factor sign-in. Accounts that use only a security key are not supported yet.

## Licensing

GPL-3.0-or-later (`LICENSE`). Much of Pont's behavior, including its sending logic and its rules for folders, labels and flags, is ported from Proton Mail Bridge, which is GPL-3.0-or-later.
