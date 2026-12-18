# Transparency log

The relay maintains an append-only Merkle log for department, club, and bhawan notes (Nostr kind 1), date-based and time-based calendar events (31922 and 31923), and accepted NIP-09 deletion events (kind 5). Student notes remain outside this initial log. Existing database events are marked legacy at activation and are not evaluated for timestamp discrepancies.

Each entry is canonical JSON with sorted keys, compact separators, UTF-8 encoding, and schema `chaupal-transparency-entry` version 1. Fields include the sequence index, event type and kind, event ID, author key, author `created_at`, independent relay `first_seen_at`, an optional calendar `d` identifier, and SHA-256 commitment to the canonical complete signed event. Post content and signatures are not stored in the entry. The leaf is `SHA256(0x00 || canonical_entry_bytes)`; internal nodes are `SHA256(0x01 || left || right)`. The empty tree root is SHA-256 of the empty byte string. Non-power-of-two trees use the RFC 6962 largest power-of-two split rule. Inclusion and consistency proofs use the RFC audit-path algorithms.

Accepted event insertion and its log entry use one SQLite transaction (`BEGIN IMMEDIATE` through the store transaction context). SQLite recovery therefore restores both or neither after a crash. Relay notifications use the existing durable outbox and are sent after persistence. Tree heads are generated only from committed rows. On restart the ordered entries rebuild the tree. The first successful database initialization records pre-existing events as legacy.

## Deletion, moderation, and event updates

Accepted kind-5 events are retained and logged as deletion entries. Their referenced events remain in the database; handling deletion requests is covered separately by Todo issue #5. The audit verifies that each kind-5 event has a matching log entry and reports unexplained removal of logged events. Admin hide/unhide operations keep the existing API routes, require a NIP-98 signature over the exact action URL, and append a moderation control entry containing the admin public key, target event ID, and hide or restore action; they do not remove event rows or commitments. Calendar replacements remain separate log entries; the current event is shown in feeds and audits identify superseded versions.

## Signed tree heads

Each tree head is published as a signed NIP-78 application-data event (kind 30078) using the Nostr Schnorr key in `CHAUPAL_TRANSPARENCY_SIGNING_KEY` (32-byte secret key in hex). Supply it through deployment secrets; never put it in SQLite or source control. Its content is canonical JSON with version, tree size, root hash, and timestamp. The `d` tag includes both tree size and root, so every checkpoint, including competing roots at one size, has its own replaceable-event address and remains queryable. Subscribe with `{"kinds":[30078],"#t":["chaupal-transparency-head"]}` to retain heads in any Nostr client. The relay stores each event and publishes it through the durable event outbox. The worker creates a head after 100 new entries or 60 seconds by default, whichever comes first; configure these with `CHAUPAL_TRANSPARENCY_CHECKPOINT_ENTRIES` and `CHAUPAL_TRANSPARENCY_CHECKPOINT_SECONDS`. The browser verifies the event ID and Schnorr signature, but the relay's public key is self-published. Keep heads or compare the signing key through an independent channel to detect conflicting views.

Checkpoint creation serializes the tree snapshot, Schnorr signing, event persistence, and outbox insertion under a SQLite `BEGIN IMMEDIATE` transaction. If the same key already published the same tree size and root, that event is reused. Changing the configured key changes the Nostr event author; no key-transition protocol is used. Existing Ed25519 checkpoints are preserved in the database as legacy records, but are not used for new proofs or verified by the current audit. Wall-clock timestamps rely on host UTC synchronization, which operators should monitor with NTP or chrony. The 300-second backdate threshold is a display warning threshold, not a clock-health detector.

## API and CLI

`GET /api/transparency/{event_id}` returns the entry, inclusion path, root and signed Nostr checkpoint event, or a legacy/pending/missing state. The browser verifies the inclusion path and checkpoint event signature, saves its last checked head in localStorage, and requests a consistency proof from that tree size at `GET /api/transparency/head?from_size={size}`. If a newer signed head does not extend the saved one, or the relay reports a rollback or different root at the same size, the browser shows a visible split-view warning and keeps the previous head. The first head seen by a browser is its initial trust point; this check detects later changes to the view. Inclusion means the relay committed to this event; it does not establish that the post is true. A timestamp warning appears when relay first-seen time exceeds author time by more than `CHAUPAL_TRANSPARENCY_BACKDATE_SECONDS` (default 300 seconds). This discrepancy is not proof of malicious backdating.

Run from `server/`:

```sh
python -m chaupal.transparency audit
python -m chaupal.transparency checkpoint save
python -m chaupal.transparency checkpoint verify
```

`CHAUPAL_DB` selects the live database. `CHAUPAL_TRUSTED_CHECKPOINT` selects the independent checkpoint file (default `trusted-tree-head.json`). `checkpoint save` signs and saves the current head; keep that file outside the relay database and back it up independently. `checkpoint verify` never changes it and checks that the current log consistently extends it. Exit code 0 means the check passed, 1 reports an integrity problem, and 2 means the operation could not be completed (for example, missing checkpoint or signing configuration).

Proofs contain at most 17 hashes for 100,000 leaves, or 544 bytes of SHA-256 sibling hashes before JSON overhead. The relay clock and signing key remain trust assumptions. This log cannot prove author identity beyond Nostr key control, delivery to every client, factual correctness, or what happened before logging activation. Direct removal from the events table remains detectable even when the corresponding historical commitment is intact.

## Checks

The server tests include tree sizes 0 through 20, membership proof tampering, rollback, direct deletion, calendar replacement, NIP-09 deletion, and Nostr tree-head signature tampering. Run `cd server && pytest`, `ruff check .`, and `ruff format --check .`; run `cd web && npm test && npm run build && npm run lint` for the web app.
