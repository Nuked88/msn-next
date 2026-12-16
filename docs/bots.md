# Bots

A bot is an ordinary MSNNext contact driven by a program instead of a person.
It has its own identity, keys and history, and talks to people over the same
end-to-end encrypted channel (hybrid X25519 + ML-KEM-768 handshake, ratcheted
XChaCha20-Poly1305). Nothing passes through a server that a person-to-person
chat would not use, and the bot sees only the conversations people open with it.

## Running a bot

Every release ships the `msnnext` command-line program next to the app:
`msnnext-cli_<version>_linux-x64.tar.gz`, `_linux-arm64.tar.gz`,
`_macos-universal.tar.gz` and `_windows-x64.exe` on the
[releases page](https://github.com/Nuked88/msn-next/releases). It needs no
graphical session, so a bot can run on a server or a Raspberry Pi. On macOS the
binary is unsigned: run `xattr -d com.apple.quarantine msnnext` once. To build
it yourself: `cargo build --release -p msnnext` (binary in `target/release/`).

```sh
msnnext bot --data ./meteo-bot --name "Meteo" [--accept-contacts] [--relay <multiaddr>] [--connect <multiaddr>]
```

| Option | Meaning |
| --- | --- |
| `--data <dir>` | Where the bot keeps its identity, history, downloads and avatar (default `.msnnext-bot`). Keep it: a new folder is a new bot. |
| `--name <name>` | Display name shown to contacts (default `Bot`, max 64 bytes). |
| `--accept-contacts` | Accept every contact request automatically. Without it the program decides with `acceptContact` / `rejectContact`. |
| `--relay <addrs>` | Relays/bootstrap nodes, comma separated (default: the public mininode). |
| `--connect <addr>` | Dial one peer at startup. |

The process reads **one JSON command per line on stdin** and writes **one JSON
event per line on stdout**. Logs go to stderr. Closing stdin (or sending
`shutdown`) stops the node; the last event is always `stopped`.

People add the bot like any contact: with an invite code (`createInvite`), a
contact link (`requestContactLink`), or a QR made from that link. The desktop
and Android apps show a **BOT** badge next to contacts whose presence says they
are bots. The badge is declared by the bot itself, so it tells people "this is
a program", not "this program is trustworthy": the fingerprint check is the
same as for people.

See [`examples/bots/echo_bot.py`](../examples/bots/echo_bot.py) for a complete
bot in 60 lines of Python.

## Commands (stdin)

Every command is an object with a `type`. Unknown types or fields are rejected
with an `error` event; the node keeps running.

| `type` | Fields | Effect |
| --- | --- | --- |
| `sendText` | `peerId`, `text` | Send a message to a contact. |
| `sendNudge` | `peerId` | Send a nudge (rate limited like the app). |
| `sendFile` | `peerId`, `path` | Offer a file (up to 5 GB). |
| `sendGroupText` | `groupId`, `text` | Message a group chat the bot belongs to. |
| `sendGroupFile` | `groupId`, `path` | Send a file to a group. |
| `leaveGroup` | `groupId` | Delete/leave a group chat. |
| `acceptContact` / `rejectContact` | `peerId` | Answer a `contactRequest`. |
| `requestPendingContacts` | | Re-emit pending `contactRequest` events. |
| `deleteContact` | `peerId` | Remove a contact. |
| `renameContact` | `peerId`, `name` | Local name for a contact. |
| `importContactLink` | `link` | Add someone from their `msnnext://add/...` link. |
| `requestContactLink` | | Emits `contactLink` with the bot's link. |
| `createInvite` / `cancelInvite` | | Emits `invite` with a 10-minute one-time code. The bot must still accept the resulting `contactRequest` (or run with `--accept-contacts`). |
| `joinInvite` | `code` | Use someone else's invite code. |
| `acceptAttachment` / `rejectAttachment` | `offerId` | Answer an `incomingAttachmentOffered`. |
| `setAutoAcceptExtensions` | `extensions` (e.g. `["jpg","png"]`, `["*"]`) | Accept small files with these extensions without asking. |
| `exportAttachment` | `id`, `path` | Decrypt a received attachment to a file. |
| `setStatus` | `status` (`online`, `busy`, `away`) | Presence status. |
| `setName` | `name` | Change the display name. |
| `setAvatar` | `path` or `null` | Profile picture from a PNG/JPEG/WebP/GIF file (decoded and re-encoded before it is sent); `null` removes it. |
| `createEmoticon` | `path`, `trigger` | Add a custom emoticon to the bot's collection. |
| `shutdown` | | Stop the node. |

Example:

```json
{"type":"sendText","peerId":"12D3KooW...","text":"Domani sole a Milano"}
```

## Events (stdout)

Events are the same ones the app receives, tagged by `type` with camelCase
fields. The useful ones for a bot:

| `type` | Fields |
| --- | --- |
| `started` | `peerId`, `displayName`, `fingerprint` |
| `ready` | Contacts, groups and history are loaded. |
| `contactRequest` | `peerId`, `name`, `fingerprint`, `viaInvite` |
| `contactUpdated` | `contact` { `peerId`, `name`, `online`, `secure`, `fingerprint` } |
| `contactKind` | `peerId`, `bot` (the contact is itself a bot) |
| `message` | `message` { `peerId`, `direction` (`in`/`out`), `kind` (`text`/`nudge`/...), `body`, `timestampMs`, `eventId`, ... } |
| `groupMessage` | `message` { `groupId`, `senderPeerId`, `direction`, `kind`, `body`, ... } |
| `incomingAttachmentOffered` | `offerId`, `peerId`, `filename`, `mime`, `size`, `groupId` |
| `attachmentReceived` | `peerId`, `id`, `filename`, `mime` |
| `contactLink` | `link`, `qrLink` |
| `invite` | `code`, `expiresAtMs` |
| `messageFailed` | `peerId`, `eventId`, `reason` |
| `error` | `message` |
| `stopped` | Last event before the process exits. |

Only react to `message` events with `direction == "in"`: the bot also sees its
own outgoing messages. Other events (`devicesUpdated`, `emoticonCatalog`, ...)
can be ignored.

## Security notes

- The bot's `--data` folder holds its private keys in plain files
  (`identity.key`, `identity.mldsa.key`); protect it like an SSH key.
- A bot is a single device: it cannot be linked to other devices and needs no
  recovery code.
- Received avatars and emoticons are decoded and re-encoded by the node, as in
  the app. Received files are kept encrypted until `exportAttachment`; treat
  their content as untrusted input.
- stdin is the bot's only control channel: whoever can write to it can speak
  as the bot. There is no network API to secure.
