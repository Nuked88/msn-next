# msnnext

A P2P desktop messenger inspired by MSN Messenger. Its goal is to keep text, nudges, custom emoticons, and media exchange free of a central account: identities, keys, contacts, and history belong to users.

> ⚠️ **Experimental software — not for sensitive use.** This project is still under active development, is not fully functional or security-audited, and must not be relied on for confidential, important, or production communications or data. Expect bugs, incomplete features, compatibility problems, and potentially breaking changes.

> Current status: **development alpha**. Desktop (Windows, macOS, Linux) and Android builds are published and used for day-to-day testing, but this is not yet a reliable release. Most flows are covered by multi-node tests over loopback; long-running tests between installed applications on real networks are still thin.

## Current progress

### Desktop application

- single Tauri 2 + Svelte application with an integrated Rust core and no separate CLI process;
- MSN-inspired UI with online/offline contacts, a unified chat list, and unread counts that persist and sync between own devices;
- Android app (APK with in-app updates), with a foreground service that keeps it connected in the background and can be turned off;
- replies with a quote, reactions, message editing within 15 minutes, delete for everyone, and a typing indicator (1:1 only, can be turned off);
- sent messages show a single tick while queued and a double tick once the recipient's device confirmed them; there are no read receipts;
- search across contacts and the text of saved messages, jumping to the message found;
- one draft per conversation; an image pasted into the composer is sent as an attachment after a confirmation;
- blocking a contact keeps the chat but cuts the link, and can be undone; removing a contact deletes the chat and blocks too;
- app lock with PIN, biometrics where available, and an emergency PIN that opens decoy chats;
- persistent Light, Dark, and System themes;
- main window closes to the tray, with commands to reopen or truly quit the app;
- signed updates checked at startup and every five hours, with downloads started only by the user;
- onboarding, adding contacts through `msnnext://add/...` links, rendered QR codes, and QR scanning from images;
- native file and image picker plus drag and drop;
- persistent group chats with up to 32 participants, routed through individual encrypted channels; the owner forwards messages between members who are not each other's contacts, and members who are offline receive them later;
- one conversation per contact: every linked device of that contact shares the same chat;
- contacts, history, and identity persist across restarts;
- multi-device linking through a one-time QR/code, with a distinct Peer ID for every installation;
- typed bridge between GUI and core through Tauri commands and events.
- bots: `msnnext bot` runs a contact driven by any program through JSON lines on stdin/stdout, end-to-end encrypted like any chat and shown with a BOT badge (see [docs/bots.md](docs/bots.md)).

### Networking and security

- persistent Ed25519 identity, distinct per device and authorized by a shared account root;
- libp2p QUIC and TCP transport;
- LAN discovery through mDNS;
- Identify, Kademlia DHT, AutoNAT, DCUtR, and Circuit Relay v2;
- signed contact links and verification that the public key matches the Peer ID;
- hybrid Ed25519 + ML-DSA-65 account proof carried in presence, binding each device to its account: a contact's newly linked devices are recognized without a second approval, and an unproven peer still requires explicit consent;
- hybrid X25519 + ML-KEM-768 application handshake, with the transcript signed by each device's ML-DSA-65 key; the signature is mandatory, the key is pinned at the first handshake, and a changed key or a missing signature is rejected;
- application messages encrypted with XChaCha20-Poly1305 and a symmetric ratchet; sessions are renewed with a fresh hybrid handshake every hour or 1,000 messages, so a stolen session state stops working at the next renewal (post-compromise security at renewal granularity, not per message);
- replay protection and limited support for out-of-order messages;
- backoff reconnection after a lost connection;
- encrypted P2P device synchronization, attempting direct DCUtR with Circuit Relay fallback;
- idle connection timeout increased beyond the previous incorrect 60-second limit.

### Local data and protocol

- versioned CBOR envelopes bound to device and conversation;
- SQLite history with locally encrypted content;
- persistent contacts;
- chunked core transfers with BLAKE3 hashes and resuming missing chunks;
- attachments up to 5 GB, without reconstructing the whole file in RAM;
- locally encrypted received-attachment archive per chunk, including partial chunks;
- profile-configurable sent and received image previews;
- limits and validation for PNG, JPEG, GIF, and WebP emoticons;
- encrypted, rate-limited nudges;
- desktop identity in the operating-system keystore, with automatic migration from the previous `identity.key`; on Android the identity file is wrapped by a non-exportable Android Keystore key;
- encrypted incremental log with cursors, deduplication, and tombstones to synchronize contacts, history, groups, edits, reactions, read marks, and blocks; attachment files are not copied everywhere, but one that is missing locally is fetched on demand from another own device that is online;
- password-encrypted backups to recover account, contacts, and history on a new PC; restoring retains a distinct local Peer ID;
- Ed25519- and ML-DSA-65-signed v2 contact links; QR uses a compact Ed25519-signed v3 card because an ML-DSA-65 signature does not fit in one QR code, while retaining v1 card support;
- restrictive WebView CSP and a fingerprint displayed in the GUI;
- public mininode preconfigured as bootstrap and Circuit Relay v2 for clients behind CGNAT;
- offline mailbox on the mininode: text messages for an unreachable contact wait there for up to 14 days, sealed for the recipient's mailbox key (X25519 + ML-KEM-768) and signed by the sender (Ed25519 + ML-DSA-65). The relay cannot read them but sees sender, recipient, and size. It can be turned off in the network settings.

## What works today

- GUI startup and identity creation;
- adding contacts through a link or QR code;
- direct connection on the same machine or LAN under the conditions already tested;
- secure-channel negotiation;
- sending and receiving text messages;
- text history and contact list after a restart;
- synchronizing contacts, messages, groups, renames, and deletions while at least two account devices are online;
- text messages to an offline contact through the relay mailbox;
- basic nudge with web-window animation;
- release bundles for Windows, macOS, Linux (x64 and ARM64), and Android.

Reconnection stability has improved and was manually tested with two local cores, including a restart, but still needs long-running testing with two installed applications on different real networks.

## Known issues

### Custom emoticons

The flow is present in the core and GUI, including creation, saving, shortcut renaming, and deletion:

- sending, previewing, saving on the recipient side, and reuse through a shortcut still need end-to-end testing between two installed applications;
- emoticon spans are retained in encrypted history and restored after restart;
- shortcut conflicts are rejected, but the GUI does not yet automatically suggest an alternative shortcut.

The outcome required by `GROUND.md` remains: choose an image or GIF, assign a shortcut, see it in the recipient’s message, and let them save it in a few seconds.

### Images, videos, and files

The chunked Rust protocol, drag and drop, and encrypted archive are integrated, but the experience is still incomplete:

- reliable end-to-end verification between two desktop applications is missing;
- images and videos up to the preview limit are displayed internally;
- every received file requires explicit acceptance and pending offers are limited;
- sending shows chunk progress and can be cancelled; transfer speed and cancellation of an already accepted download remain;
- files that cannot be previewed are explicitly exported by the user and are not automatically opened in plaintext.

The original file sent is not copied into the msnnext archive: it is read in chunks from the selected path, verified with BLAKE3, and sent over the encrypted channel. On the recipient, chunks remain encrypted in the app data directory and are decrypted only in memory for preview or streamed to a path chosen during export; the temporary directory is not used. The archive key derives from the local identity, now held in the operating-system keystore on desktop.

### Group chats

- text is queued for members who are offline and also goes through the relay mailbox; a file waits for an offline member only while the sender's app stays open, and does not reach members who are not the sender's contacts;
- owner, administrators, and members have a persistent hierarchy; owners and administrators can apply mutes, temporary bans, and permanent bans; the owner can add and remove members, and anyone can leave;
- a message sent to a linked device that has not synchronized the group yet is rejected as an unknown group;
- nudges are not available in group chats.

### Connection and presence

- automatic reconnection still needs long-running tests on two PCs and different networks;
- hole punching and relay fallback have not been tested across two real NATs;
- there is only one preconfigured public relay, so there is currently no redundancy if the VPS is unavailable;
- offline messages cover text, group text, edits, reactions, and deletions only: files, nudges, and custom emoticon images still need both sides online, and a contact receives them only after one secure session (that is when mailbox keys are exchanged); the double tick appears only once both sides are online together, because the mailbox carries no receipts;
- the mininode coordinates reachability and relay but does not retain synchronized data; without overlapping online time between two devices, no synchronization occurs;
- multi-device pairing and synchronization still need testing on two real installations behind different NATs;
- on Android the background service and the Keystore wrapping have been built but not yet verified on a range of real phones; on macOS the identity still relies on a key derived from the hardware UUID.

### Nudges and UX

- nudges move the native window, with WebView fallback, and have a disableable sound;
- attachments pulled from another own device have no progress indicator yet, and image previews trigger that download automatically;
- a full accessibility pass is still missing.

### Security work remaining

- pin the ML-DSA key from a v2 contact card at import time instead of trusting the first handshake;
- a per-message asymmetric ratchet (Double Ratchet) for finer-grained post-compromise security;
- explicit persistence of fingerprint/QR comparison results;
- independent cryptographic and security audit;
- migration/versioning protocol for cryptographic primitives.

## Next priorities

1. Test the complete custom-emoticon flow between two installed GUIs.
2. Add speed reporting and cancellation for already accepted downloads.
3. Run extended connection, disconnection, and reconnection tests with two installed applications.
4. Complete native nudge, sound, presence, avatar, and contact management.
5. Test multi-device pairing, bootstrap, relay, and hole punching on real networks.
6. Strengthen key storage on macOS and iOS, and identity verification.

## Structure

```text
apps/cli                 Rust core and CLI client
apps/desktop             Svelte GUI
apps/desktop/src-tauri   Tauri desktop backend
crates/protocol          shared events and formats
services/mininode        public bootstrap, relay, and offline mailbox node
```

## Starting the desktop app

Prerequisites: Rust, Node.js, npm, and the system dependencies required by Tauri 2.

```powershell
cd apps/desktop
npm install
npm run desktop
```

## Checks

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

cd apps/desktop
npm run check
npm run build
npx tauri build --config '{"bundle":{"createUpdaterArtifacts":false}}'
```

CI runs `cargo test`, `cargo clippy -D warnings`, `npm run check` and `npm test` on every pull request. The core tests include two-node scenarios over loopback; the frontend tests (`apps/desktop/tests`) cover message parsing and translations.

Installers are generated in:

```text
target/release/bundle/msi/msnnext_<version>_x64_en-US.msi
target/release/bundle/nsis/msnnext_<version>_x64-setup.exe
```

## Creating releases and installers

On Windows, from the repository root:

```powershell
.\scripts\release-windows.ps1
```

This produces the release executable and NSIS setup. To reuse installed dependencies: `.\scripts\release-windows.ps1 -SkipInstall`.

The MSI format uses the old WiX toolset and can be requested with `.\scripts\release-windows.ps1 -Msi`; NSIS remains the default and more reliable Windows installer.

On Linux:

```sh
./scripts/release-linux.sh
```

This produces the release binary, a DEB package, and an AppImage. Run it directly on Linux with the system dependencies required by Tauri; to reuse `node_modules`, pass `--skip-install`.

On macOS, from the repository root, double-click `BUILD.command` or run:

```sh
./scripts/release-macos.sh
```

This produces a native DMG for the current Mac. To create the same universal Intel/Apple Silicon DMG as the GitHub workflow, pass `--universal`; to reuse `node_modules`, pass `--skip-install`. If it finds `~/.tauri/msnnext-updater.key`, the script asks for the password to sign the updater archive too; pressing Enter still creates the DMG without that archive. Local builds are ad-hoc signed but not notarized by Apple.

Windows, Linux, and macOS releases must be built on their respective operating systems. The Android APK is built by the GitHub workflow; for a local build run `tauri android init` and then `scripts/patch-android-project.sh`.

### Cross-platform builds on GitHub

The `Build release bundles` workflow compiles NSIS on Windows, DEB/AppImage on Linux (x64 and ARM64), a universal Intel/Apple Silicon DMG on macOS, and the Android APK. It runs only when manually started from the **Actions** tab, and publishes a complete GitHub release with installers, signatures, and `latest.json` for the integrated updater.

On Android the Tauri updater cannot install packages, so the workflow also signs the APK with the same key and adds an `android-aarch64` entry to `latest.json`. The Android app checks that entry, downloads the APK, verifies its signature and opens the system installer (Android also requires the APK to be signed with the same keystore as the installed app). The generated Gradle project is patched by `scripts/patch-android-project.sh` (install permission, FileProvider cache path, keyboard and inset handling, and the background service); run it after `tauri android init` for local builds too.

Updates are verified by the client with the public key included in the app. The private key must not enter the repository: GitHub Actions reads it from the `TAURI_SIGNING_PRIVATE_KEY` secret. A recovery copy of the current key is stored locally in `~/.tauri/msnnext-updater.key` with user-only permissions. For a signed local build, set `TAURI_SIGNING_PRIVATE_KEY` to that file’s path; without the key, use the development override shown above.

The app version follows SemVer and is defined only once in `apps/desktop/package.json`; Tauri reads it from that file. While the project is alpha, use `0.x.0` for new features or incompatible changes and `0.x.y` for compatible fixes. Future releases will use `v0.x.y` Git tags.

## Definition of “usable”

msnnext will not be considered usable until two people can, without manual restarts:

1. add each other through QR or a link;
2. connect and remain connected;
3. exchange text and nudges;
4. create, send, and save static or animated emoticons;
5. send and receive images, videos, and files with clear feedback;
6. close and reopen the app while retaining contacts and conversations.
