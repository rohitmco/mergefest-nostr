"""Everything the relay saves, in one SQLite file: events and members."""

import hashlib
import json
import re
import sqlite3
import time

from .filters import matches
from .handles import lookalike
from .transparency import MerkleTree, canonical_entry

REPORT_KIND = 1984
REPORT_TYPES = {"nudity", "malware", "profanity", "illegal", "spam", "impersonation", "other"}

ROLES = ("student", "club", "bhawan", "department")
# NIP-05 allows a-z, 0-9, "-", "_" and "." before the @.
HANDLE = re.compile(r"^[a-z0-9._-]{3,30}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_created_at ON events (created_at);
CREATE INDEX IF NOT EXISTS events_pubkey ON events (pubkey);
CREATE INDEX IF NOT EXISTS events_kind ON events (kind);

CREATE TABLE IF NOT EXISTS hidden_posts (id TEXT PRIMARY KEY);

CREATE TABLE IF NOT EXISTS members (
    pubkey TEXT PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    joined_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reserved_handles (
    handle TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE IF NOT EXISTS scheduled_events (
    id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, publish_at INTEGER NOT NULL,
    raw TEXT NOT NULL, status TEXT NOT NULL, supersedes TEXT,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
    claim_token TEXT, lease_expires_at INTEGER
);
CREATE INDEX IF NOT EXISTS scheduled_due ON scheduled_events (status, publish_at);
CREATE INDEX IF NOT EXISTS scheduled_author ON scheduled_events (pubkey, status);
CREATE TABLE IF NOT EXISTS event_outbox (
    event_id TEXT PRIMARY KEY REFERENCES events(id), raw TEXT NOT NULL, created_at INTEGER NOT NULL,
    claim_token TEXT, lease_expires_at INTEGER
);
CREATE TABLE IF NOT EXISTS transparency_entries (
    entry_index INTEGER PRIMARY KEY, event_id TEXT NOT NULL, entry_json TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL, event_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS transparency_event ON transparency_entries(event_id);
CREATE TABLE IF NOT EXISTS transparency_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS signed_tree_heads (
    tree_size INTEGER NOT NULL, root_hash TEXT NOT NULL, timestamp INTEGER NOT NULL,
    key_id TEXT NOT NULL, signature TEXT NOT NULL, public_key TEXT NOT NULL,
    signature_scheme TEXT NOT NULL DEFAULT 'nostr',
    PRIMARY KEY(tree_size, root_hash, key_id, timestamp)
);
CREATE TABLE IF NOT EXISTS deleted_events (
    event_id TEXT PRIMARY KEY, deletion_event_id TEXT NOT NULL, author_pubkey TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_deletions (
    event_id TEXT NOT NULL, deletion_event_id TEXT NOT NULL, author_pubkey TEXT NOT NULL,
    PRIMARY KEY(event_id,deletion_event_id)
);
CREATE TABLE IF NOT EXISTS legacy_events (event_id TEXT PRIMARY KEY);
"""


def check_handle(handle: str) -> None:
    if not HANDLE.fullmatch(handle):
        raise ValueError("handle must be 3 to 30 characters: a-z, 0-9, '.', '_' or '-'")


def _replacement_key(event: dict) -> str | None:
    kind = event["kind"]
    if kind in (0, 3) or 10000 <= kind < 20000:
        return ""
    if 30000 <= kind < 40000:
        for tag in event["tags"]:
            if tag and tag[0] == "d":
                return tag[1] if len(tag) > 1 else ""
        return ""
    return None


class Store:
    def __init__(self, path: str):
        # The relay runs in one thread, so one connection is enough.
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.executescript(SCHEMA)
            outbox_columns = {r["name"] for r in self.db.execute("PRAGMA table_info(event_outbox)")}
            if "claim_token" not in outbox_columns:
                self.db.execute("ALTER TABLE event_outbox ADD COLUMN claim_token TEXT")
            if "lease_expires_at" not in outbox_columns:
                self.db.execute("ALTER TABLE event_outbox ADD COLUMN lease_expires_at INTEGER")
            self._upgrade_scheduled_events()
            self._index_replacements()
            head_columns = {
                r["name"] for r in self.db.execute("PRAGMA table_info(signed_tree_heads)")
            }
            if "public_key" not in head_columns:
                self.db.execute(
                    "ALTER TABLE signed_tree_heads ADD COLUMN public_key TEXT NOT NULL DEFAULT ''"
                )
            self._upgrade_tree_head_keys()
            head_columns = {
                r["name"] for r in self.db.execute("PRAGMA table_info(signed_tree_heads)")
            }
            if "signature_scheme" not in head_columns:
                # Preserve pre-Nostr checkpoints, but do not treat their signatures as current.
                self.db.execute(
                    "ALTER TABLE signed_tree_heads ADD COLUMN signature_scheme "
                    "TEXT NOT NULL DEFAULT 'legacy-ed25519'"
                )
            with self.db:
                activated = self.db.execute(
                    "INSERT OR IGNORE INTO transparency_state(key,value) VALUES('activated_at',?)",
                    (str(int(time.time())),),
                )
                if activated.rowcount:
                    self.db.execute(
                        "INSERT OR IGNORE INTO legacy_events(event_id) SELECT id FROM events"
                    )
        except Exception:
            self.db.close()
            raise

    def _index_replacements(self) -> None:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.db.execute("PRAGMA user_version").fetchone()[0] >= 1:
                return
            self.db.execute("ALTER TABLE events ADD COLUMN replacement_key TEXT")
            self.db.execute(
                "CREATE UNIQUE INDEX events_replacement ON events (pubkey, kind, replacement_key)"
                " WHERE replacement_key IS NOT NULL"
            )
            self.db.execute("DELETE FROM events WHERE kind BETWEEN 20000 AND 29999")
            rows = self.db.execute(
                "SELECT raw FROM events WHERE kind IN (0, 3) OR kind BETWEEN 10000 AND 39999"
                " ORDER BY created_at DESC, id ASC"
            ).fetchall()
            for row in rows:
                event = json.loads(row["raw"])
                cursor = self.db.execute(
                    "UPDATE OR IGNORE events SET replacement_key = ? WHERE id = ?",
                    (_replacement_key(event), event["id"]),
                )
                if not cursor.rowcount:
                    self.db.execute("DELETE FROM events WHERE id = ?", (event["id"],))
            self.db.execute("PRAGMA user_version = 1")

    def _upgrade_scheduled_events(self) -> None:
        columns = {row["name"] for row in self.db.execute("PRAGMA table_info(scheduled_events)")}
        with self.db:
            if "claim_token" not in columns:
                self.db.execute("ALTER TABLE scheduled_events ADD COLUMN claim_token TEXT")
            if "lease_expires_at" not in columns:
                self.db.execute("ALTER TABLE scheduled_events ADD COLUMN lease_expires_at INTEGER")

    def _upgrade_tree_head_keys(self) -> None:
        primary_key_columns = {
            row["name"]
            for row in self.db.execute("PRAGMA table_info(signed_tree_heads)")
            if row["pk"]
        }
        if {"tree_size", "root_hash", "key_id", "timestamp"} <= primary_key_columns:
            return
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("ALTER TABLE signed_tree_heads RENAME TO signed_tree_heads_old")
            self.db.execute(
                "CREATE TABLE signed_tree_heads ("
                "tree_size INTEGER NOT NULL, root_hash TEXT NOT NULL, "
                "timestamp INTEGER NOT NULL, key_id TEXT NOT NULL, signature TEXT NOT NULL, "
                "public_key TEXT NOT NULL,signature_scheme TEXT NOT NULL DEFAULT 'legacy-ed25519', "
                "PRIMARY KEY(tree_size,root_hash,key_id,timestamp))"
            )
            self.db.execute(
                "INSERT INTO signed_tree_heads "
                "SELECT tree_size,root_hash,timestamp,key_id,signature,public_key,'legacy-ed25519' "
                "FROM signed_tree_heads_old"
            )
            self.db.execute("DROP TABLE signed_tree_heads_old")

    def close(self) -> None:
        self.db.close()

    # ------------------------------------------------------------------ events

    def add_event(self, event: dict) -> bool:
        """Return whether this is a new event accepted by the store."""
        if 20000 <= event["kind"] < 30000:
            return True
        if self.db.in_transaction:
            return self._add_event_in_transaction(event)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            return self._add_event_in_transaction(event)

    def _add_event_in_transaction(self, event: dict) -> bool:
        pending = self.db.execute(
            "SELECT deletion_event_id,author_pubkey FROM pending_deletions WHERE event_id=?",
            (event["id"],),
        ).fetchall()
        if pending:
            for request in pending:
                if request["author_pubkey"] == event["pubkey"]:
                    self.db.execute(
                        "INSERT OR IGNORE INTO deleted_events "
                        "(event_id,deletion_event_id,author_pubkey) VALUES(?,?,?)",
                        (event["id"], request["deletion_event_id"], event["pubkey"]),
                    )
            self.db.execute("DELETE FROM pending_deletions WHERE event_id=?", (event["id"],))
        if self.db.execute(
            "SELECT 1 FROM deleted_events WHERE event_id=?", (event["id"],)
        ).fetchone():
            return False
        cursor = self.db.execute(
            """
                INSERT OR IGNORE INTO events (id, pubkey, created_at, kind, raw, replacement_key)
                VALUES (:id, :pubkey, :created_at, :kind, :raw, :key)
                ON CONFLICT(pubkey, kind, replacement_key) WHERE replacement_key IS NOT NULL
                DO UPDATE SET id = excluded.id, created_at = excluded.created_at, raw = excluded.raw
                WHERE excluded.created_at > events.created_at
                   OR (excluded.created_at = events.created_at AND excluded.id < events.id)
                """,
            {
                **event,
                "raw": json.dumps(event, ensure_ascii=False),
                "key": _replacement_key(event),
            },
        )
        if cursor.rowcount == 1:
            now = int(time.time())
            raw = json.dumps(event, ensure_ascii=False)
            if event["kind"] != REPORT_KIND:
                self.db.execute(
                    "INSERT OR IGNORE INTO event_outbox (event_id,raw,created_at) VALUES (?,?,?)",
                    (event["id"], raw, now),
                )
            member = self.member(event["pubkey"])
            kinds = (1, 5, 31922, 31923)
            if event["kind"] in kinds and (
                event["kind"] != 1 or member and member["role"] in ("club", "bhawan", "department")
            ):
                next_index = self.db.execute(
                    "SELECT COALESCE(MAX(entry_index)+1,0) FROM transparency_entries"
                ).fetchone()[0]
                entry = canonical_entry(next_index, event, now)
                entry_json = json.dumps(
                    entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                )
                self.db.execute(
                    "INSERT INTO transparency_entries "
                    "(entry_index,event_id,entry_json,first_seen_at,event_hash) "
                    "VALUES(?,?,?,?,?)",
                    (next_index, event["id"], entry_json, now, entry["event_commitment"]),
                )
            if event["kind"] == 5:
                for tag in event.get("tags", []):
                    if len(tag) >= 2 and tag[0] == "e":
                        target = self.db.execute(
                            "SELECT pubkey FROM events WHERE id=?", (tag[1],)
                        ).fetchone()
                        if target is None:
                            self.db.execute(
                                "INSERT OR IGNORE INTO pending_deletions "
                                "(event_id,deletion_event_id,author_pubkey) VALUES(?,?,?)",
                                (tag[1], event["id"], event["pubkey"]),
                            )
                        elif target["pubkey"] == event["pubkey"]:
                            self.db.execute(
                                "INSERT OR IGNORE INTO deleted_events "
                                "(event_id,deletion_event_id,author_pubkey) VALUES(?,?,?)",
                                (tag[1], event["id"], event["pubkey"]),
                            )
                            self.db.execute("DELETE FROM event_outbox WHERE event_id=?", (tag[1],))
                            self.db.execute("DELETE FROM events WHERE id=?", (tag[1],))
        return cursor.rowcount == 1

    def transparency_tree(self) -> MerkleTree:
        return MerkleTree(
            row["entry_json"]
            for row in self.db.execute(
                "SELECT entry_json FROM transparency_entries ORDER BY entry_index"
            )
        )

    def transparency_proof(self, event_id: str) -> dict | None:
        rows = self.db.execute(
            "SELECT entry_index,entry_json FROM transparency_entries ORDER BY entry_index"
        ).fetchall()
        index = next(
            (
                i
                for i, row in enumerate(rows)
                if row["entry_json"] and json.loads(row["entry_json"])["event_id"] == event_id
            ),
            None,
        )
        if index is None:
            return None
        heads = self.db.execute(
            "SELECT * FROM signed_tree_heads WHERE signature_scheme='nostr' AND tree_size<=? "
            "ORDER BY tree_size DESC,timestamp DESC,rowid DESC LIMIT 1",
            (len(rows),),
        ).fetchone()
        if not heads or index >= heads["tree_size"]:
            entry = json.loads(rows[index]["entry_json"])
            return {
                "status": "pending",
                "entry": entry,
                "first_seen_at": entry["first_seen_at"],
            }
        tree = MerkleTree(row["entry_json"] for row in rows[: heads["tree_size"]])
        event_row = self.db.execute("SELECT raw FROM events WHERE id=?", (event_id,)).fetchone()
        if event_row:
            canonical_event = json.dumps(
                json.loads(event_row["raw"]),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode()
            digest = hashlib.sha256(canonical_event).hexdigest()
            current_entry = json.loads(rows[index]["entry_json"])
            if digest != current_entry["event_commitment"]:
                return {"status": "invalid", "first_seen_at": current_entry["first_seen_at"]}
        if heads["root_hash"] != tree.root:
            return {"status": "inconsistent"}
        from .transparency import stored_tree_head

        return {
            "status": "included",
            "entry": json.loads(rows[index]["entry_json"]),
            "index": index,
            "tree_size": tree.size,
            "root": tree.root,
            "proof": tree.inclusion_proof(index),
            "checkpoint": stored_tree_head(dict(heads)),
        }

    def transparency_audit(self) -> list[str]:
        problems = []
        seen = set()
        rows = self.db.execute(
            "SELECT entry_index,event_id,event_hash,entry_json "
            "FROM transparency_entries ORDER BY entry_index"
        ).fetchall()
        for row in rows:
            entry = json.loads(row["entry_json"])
            if (
                entry.get("event_id") != row["event_id"]
                or entry.get("index") != row["entry_index"]
                or entry.get("event_commitment") != row["event_hash"]
            ):
                problems.append(f"LOG_ENTRY_MODIFIED index={row['entry_index']}")
            if entry.get("type", "event").startswith("moderation-"):
                continue
            seen.add(row["event_id"])
            event_row = self.db.execute(
                "SELECT raw FROM events WHERE id=?", (row["event_id"],)
            ).fetchone()
            if not event_row:
                deletion = self.db.execute(
                    "SELECT 1 FROM deleted_events WHERE event_id=?", (row["event_id"],)
                ).fetchone()
                if deletion:
                    problems.append(
                        f"AUTHORIZED_NIP09_DELETION {row['event_id']} "
                        "(database copy removed; historical commitment retained)"
                    )
                else:
                    entry = json.loads(row["entry_json"])
                    superseded = False
                    if entry.get("kind") in (31922, 31923):
                        old_entry = entry
                        for current in self.db.execute(
                            "SELECT raw FROM events WHERE pubkey=? AND kind=?",
                            (old_entry["pubkey"], old_entry["kind"]),
                        ):
                            candidate = json.loads(current["raw"])
                            new_d = next(
                                (t[1] for t in candidate["tags"] if len(t) > 1 and t[0] == "d"),
                                None,
                            )
                            if old_entry.get("d_tag") == (new_d or ""):
                                superseded = True
                    if superseded:
                        problems.append(
                            f"SUPERSEDED_CALENDAR_VERSION {row['event_id']} "
                            "(historical commitment retained)"
                        )
                    else:
                        problems.append(
                            f"MISSING_FROM_DATABASE {row['event_id']} "
                            "(log commitment remains; unexplained removal)"
                        )
            else:
                digest = hashlib.sha256(
                    json.dumps(
                        json.loads(event_row["raw"]),
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode()
                ).hexdigest()
                if digest != row["event_hash"]:
                    problems.append(f"EVENT_MODIFIED {row['event_id']}")
        for row in self.db.execute("SELECT id,kind FROM events WHERE kind IN (1,5,31922,31923)"):
            member = self.member(
                self.db.execute("SELECT pubkey FROM events WHERE id=?", (row["id"],)).fetchone()[0]
            )
            if (
                row["kind"] != 1 or member and member["role"] in ("club", "bhawan", "department")
            ) and row["id"] not in seen:
                problems.append(f"MISSING_LOG_ENTRY {row['id']}")
        indices = [
            r[0]
            for r in self.db.execute(
                "SELECT entry_index FROM transparency_entries ORDER BY entry_index"
            )
        ]
        if indices != list(range(len(indices))):
            problems.append("LOG_REORDERED_OR_MISSING_ENTRY")
        from .transparency import stored_tree_head, verify_tree_head

        previous = None
        for head in self.db.execute(
            "SELECT * FROM signed_tree_heads WHERE signature_scheme='nostr' "
            "ORDER BY tree_size,timestamp"
        ):
            data = dict(head)
            checkpoint = stored_tree_head(data)
            if not verify_tree_head(checkpoint):
                problems.append(f"INVALID_CHECKPOINT size={head['tree_size']}")
            prefix = MerkleTree(
                r["entry_json"]
                for r in self.db.execute(
                    "SELECT entry_json FROM transparency_entries ORDER BY entry_index LIMIT ?",
                    (head["tree_size"],),
                )
            )
            if prefix.size != head["tree_size"] or prefix.root != head["root_hash"]:
                problems.append(f"CHECKPOINT_ROOT_MISMATCH size={head['tree_size']}")
            if previous and head["tree_size"] >= previous["tree_size"]:
                prior_root = previous["root_hash"]
                proof = prefix.consistency_proof(previous["tree_size"])
                if not MerkleTree.verify_consistency(
                    previous["tree_size"], head["tree_size"], prior_root, prefix.root, proof
                ):
                    problems.append(
                        f"INCONSISTENT_CHECKPOINTS {previous['tree_size']}->{head['tree_size']}"
                    )
            previous = data
        return problems

    def save_tree_head(self, signing_key_hex: str) -> dict:
        from .transparency import sign_tree_head

        with self.db:
            # Serialize snapshot, signing, and insertion across processes.
            self.db.execute("BEGIN IMMEDIATE")
            tree = self.transparency_tree()
            head = sign_tree_head(tree.size, tree.root, int(time.time()), signing_key_hex)
            previous = self.latest_tree_head()
            if (
                previous
                and previous["tree_size"] == head["tree_size"]
                and previous["root_hash"] == head["root_hash"]
                and previous["event"]["pubkey"] == head["event"]["pubkey"]
            ):
                return previous
            self.db.execute(
                "INSERT OR IGNORE INTO signed_tree_heads "
                "(tree_size,root_hash,timestamp,key_id,signature,public_key,signature_scheme) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    head["tree_size"],
                    head["root_hash"],
                    head["timestamp"],
                    head["event"]["pubkey"],
                    head["event"]["sig"],
                    head["event"]["pubkey"],
                    "nostr",
                ),
            )
            if not self.add_event(head["event"]):
                raise RuntimeError("could not persist signed tree-head Nostr event")
        return head

    def latest_tree_head(self) -> dict | None:
        row = self.db.execute(
            "SELECT * FROM signed_tree_heads "
            "WHERE signature_scheme='nostr' "
            "ORDER BY tree_size DESC,timestamp DESC,rowid DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        from .transparency import stored_tree_head

        return stored_tree_head(dict(row))

    def tree_head_with_consistency_proof(self, old_size: int) -> dict | None:
        """Return the latest signed head and proof from the caller's saved tree size."""
        head = self.latest_tree_head()
        if not head:
            return None
        if old_size < 0:
            raise ValueError("old tree size must not be negative")
        if old_size > head["tree_size"]:
            proof = []
        else:
            prefix = MerkleTree(
                row["entry_json"]
                for row in self.db.execute(
                    "SELECT entry_json FROM transparency_entries ORDER BY entry_index LIMIT ?",
                    (head["tree_size"],),
                )
            )
            proof = prefix.consistency_proof(old_size)
        return {"head": head, "consistency_proof": proof}

    def has_event(self, event_id: str) -> bool:
        row = self.db.execute("SELECT 1 FROM events WHERE id = ?", (event_id,)).fetchone()
        return row is not None

    def was_deleted(self, event_id: str) -> bool:
        return (
            self.db.execute("SELECT 1 FROM deleted_events WHERE event_id=?", (event_id,)).fetchone()
            is not None
        )

    def pending_notifications(self) -> list[dict]:
        return [
            json.loads(row["raw"])
            for row in self.db.execute("SELECT raw FROM event_outbox ORDER BY created_at,event_id")
        ]

    def claim_notification(self, now: int, lease_seconds: int = 30) -> dict | None:
        import secrets

        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT * FROM event_outbox WHERE claim_token IS NULL OR lease_expires_at<=? "
                "ORDER BY created_at,event_id LIMIT 1",
                (now,),
            ).fetchone()
            if row is None:
                return None
            token = secrets.token_hex(16)
            self.db.execute(
                "UPDATE event_outbox SET claim_token=?,lease_expires_at=? WHERE event_id=?",
                (token, now + lease_seconds, row["event_id"]),
            )
            return {**dict(row), "claim_token": token, "lease_expires_at": now + lease_seconds}

    def renew_notification(self, event_id: str, token: str, now: int, lease_seconds: int) -> bool:
        with self.db:
            cursor = self.db.execute(
                "UPDATE event_outbox SET lease_expires_at=? WHERE event_id=? AND claim_token=? "
                "AND lease_expires_at>?",
                (now + lease_seconds, event_id, token, now),
            )
            return cursor.rowcount == 1

    def acknowledge_notification(self, event_id: str, claim_token: str) -> bool:
        with self.db:
            cursor = self.db.execute(
                "DELETE FROM event_outbox WHERE event_id=? AND claim_token=?",
                (event_id, claim_token),
            )
            return cursor.rowcount == 1

    def schedule_event(
        self,
        event: dict,
        publish_at: int,
        now: int,
        max_pending: int,
        supersedes: str | None = None,
    ) -> bool:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.db.execute(
                "SELECT 1 FROM scheduled_events WHERE id=?", (event["id"],)
            ).fetchone():
                return False
            if supersedes is not None:
                previous = self.db.execute(
                    "UPDATE scheduled_events SET status='cancelled',updated_at=? "
                    "WHERE id=? AND pubkey=? AND status='pending'",
                    (now, supersedes, event["pubkey"]),
                )
                if previous.rowcount != 1:
                    raise ValueError("previous schedule is no longer cancellable")
            count = self.db.execute(
                "SELECT count(*) FROM scheduled_events WHERE pubkey=? AND status='pending'",
                (event["pubkey"],),
            ).fetchone()[0]
            if count >= max_pending:
                raise ValueError("pending schedule limit reached")
            self.db.execute(
                "INSERT INTO scheduled_events "
                "(id,pubkey,publish_at,raw,status,supersedes,created_at,updated_at) "
                "VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
                (
                    event["id"],
                    event["pubkey"],
                    publish_at,
                    json.dumps(event, ensure_ascii=False),
                    supersedes,
                    now,
                    now,
                ),
            )
            return True

    def scheduled_for_author(self, pubkey: str) -> list[dict]:
        return [
            dict(row)
            for row in self.db.execute(
                "SELECT id,pubkey,publish_at,status,supersedes,created_at,updated_at "
                "FROM scheduled_events WHERE pubkey=? ORDER BY publish_at",
                (pubkey,),
            )
        ]

    def scheduled_events_for_author(self, pubkey: str) -> list[dict]:
        return [
            {**dict(row), "event": json.loads(row["raw"])}
            for row in self.db.execute(
                "SELECT id,pubkey,publish_at,raw,status,supersedes,created_at,updated_at "
                "FROM scheduled_events WHERE pubkey=? ORDER BY publish_at",
                (pubkey,),
            )
        ]

    def cancel_schedule(self, event_id: str, pubkey: str, now: int) -> str:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            cur = self.db.execute(
                "UPDATE scheduled_events SET status='cancelled',updated_at=? "
                "WHERE id=? AND pubkey=? AND status='pending'",
                (now, event_id, pubkey),
            )
            if cur.rowcount:
                return "cancelled"
            row = self.db.execute(
                "SELECT status FROM scheduled_events WHERE id=? AND pubkey=?", (event_id, pubkey)
            ).fetchone()
            return row["status"] if row else "missing"

    def claim_due_schedule(self, now: int, lease_seconds: int = 30) -> dict | None:
        """Atomically claim one due schedule and return its unique claim token."""
        import secrets

        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT * FROM scheduled_events WHERE status='pending' AND publish_at<=? "
                "ORDER BY publish_at LIMIT 1",
                (now,),
            ).fetchone()
            if not row:
                return None
            token = secrets.token_hex(16)
            self.db.execute(
                "UPDATE scheduled_events SET status='publishing',updated_at=?, "
                "claim_token=?,lease_expires_at=? "
                "WHERE id=? AND status='pending'",
                (now, token, now + lease_seconds, row["id"]),
            )
            return {
                **dict(row),
                "status": "publishing",
                "claim_token": token,
                "lease_expires_at": now + lease_seconds,
            }

    def recover_publishing_schedules(self, now: int) -> int:
        """Release only claims whose leases expired by the supplied UTC time."""
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            cursor = self.db.execute(
                "UPDATE scheduled_events SET status='pending',claim_token=NULL, "
                "lease_expires_at=NULL WHERE status='publishing' AND lease_expires_at<=?",
                (now,),
            )
            return cursor.rowcount

    def renew_schedule_claim(
        self, event_id: str, claim_token: str, now: int, lease_seconds: int
    ) -> bool:
        with self.db:
            cursor = self.db.execute(
                "UPDATE scheduled_events SET lease_expires_at=?,updated_at=? "
                "WHERE id=? AND status='publishing' AND claim_token=? AND lease_expires_at>?",
                (now + lease_seconds, now, event_id, claim_token, now),
            )
            return cursor.rowcount == 1

    def finish_schedule(self, event_id: str, status: str, now: int, claim_token: str) -> bool:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT raw,status FROM scheduled_events WHERE id=? AND claim_token=?",
                (event_id, claim_token),
            ).fetchone()
            if not row:
                return False
            if row["status"] != "publishing" or status not in ("published", "rejected"):
                return False
            if status == "published":
                self.add_event(json.loads(row["raw"]))
            self.db.execute(
                "UPDATE scheduled_events SET status=?,updated_at=? "
                "WHERE id=? AND status='publishing' AND claim_token=?",
                (status, now, event_id, claim_token),
            )
            return self.db.execute("SELECT changes()").fetchone()[0] == 1

    def query(self, filters: list[dict], max_limit: int) -> list[dict]:
        """Events matching any of the filters, newest first."""
        found: dict[str, dict] = {}
        for filter_ in filters:
            for event in self._query_one(filter_, max_limit):
                found[event["id"]] = event
        return sorted(found.values(), key=lambda e: e["created_at"], reverse=True)

    def _query_one(self, filter_: dict, max_limit: int) -> list[dict]:
        # SQL narrows things down by id, author, kind and time. Tag filters ("#t" and so on)
        # are checked in Python afterwards by matches().
        where = ["kind != ?", "id NOT IN (SELECT id FROM hidden_posts)"]
        params = [REPORT_KIND]
        for field, column in (("ids", "id"), ("authors", "pubkey"), ("kinds", "kind")):
            if field in filter_:
                if not filter_[field]:
                    return []
                where.append(f"{column} IN ({', '.join('?' for _ in filter_[field])})")
                params.extend(filter_[field])
        if "since" in filter_:
            where.append("created_at >= ?")
            params.append(filter_["since"])
        if "until" in filter_:
            where.append("created_at <= ?")
            params.append(filter_["until"])

        sql = "SELECT raw FROM events WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at DESC"

        limit = min(filter_.get("limit", max_limit), max_limit)
        results = []
        for row in self.db.execute(sql, params):
            if len(results) >= limit:
                break
            event = json.loads(row["raw"])
            if matches(filter_, event):
                results.append(event)
        return results

    # --------------------------------------------------------------- moderation

    def is_hidden(self, post_id: str) -> bool:
        return (
            self.db.execute("SELECT 1 FROM hidden_posts WHERE id = ?", (post_id,)).fetchone()
            is not None
        )

    def set_hidden(self, post_id: str, hidden: bool, actor: str = "unknown") -> bool:
        """Return False for unknown IDs and events that aren't posts."""
        with self.db:
            if not self.db.execute(
                "SELECT 1 FROM events WHERE id = ? AND kind = 1", (post_id,)
            ).fetchone():
                return False
            if hidden:
                self.db.execute("INSERT OR IGNORE INTO hidden_posts VALUES (?)", (post_id,))
            else:
                self.db.execute("DELETE FROM hidden_posts WHERE id = ?", (post_id,))
            index = self.db.execute(
                "SELECT COALESCE(MAX(entry_index)+1,0) FROM transparency_entries"
            ).fetchone()[0]
            control = {
                "schema": "chaupal-transparency-entry",
                "version": 1,
                "index": index,
                "type": "moderation-hide" if hidden else "moderation-unhide",
                "event_id": post_id,
                "kind": 1,
                "pubkey": actor,
                "created_at": int(time.time()),
                "first_seen_at": int(time.time()),
                "event_commitment": hashlib.sha256(
                    f"moderation:{actor}:{post_id}:{hidden}:{index}".encode()
                ).hexdigest(),
            }
            encoded = json.dumps(control, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            self.db.execute(
                "INSERT INTO transparency_entries "
                "(entry_index,event_id,entry_json,first_seen_at,event_hash) VALUES(?,?,?,?,?)",
                (
                    index,
                    f"moderation:{index}",
                    encoded,
                    control["first_seen_at"],
                    control["event_commitment"],
                ),
            )
        return True

    def reported_posts(self) -> list[dict]:
        """Newest reports first. Count a reporter once even across different reasons."""
        posts = {}
        reporters = {}
        reasons = {}
        rows = self.db.execute(
            "SELECT raw FROM events WHERE kind = ? ORDER BY created_at DESC, id",
            (REPORT_KIND,),
        )
        for row in rows:
            report = json.loads(row["raw"])
            tags = [tag for tag in report["tags"] if len(tag) >= 2]
            target = next((tag for tag in tags if tag[0] == "e"), None)
            author = next((tag for tag in tags if tag[0] == "p"), None)
            if not target or not author:
                continue
            post_id = target[1]
            reason = next(
                (tag[2] for tag in (target, author) if len(tag) >= 3 and tag[2] in REPORT_TYPES),
                None,
            )
            if not reason:
                continue
            if post_id not in posts:
                post = self.db.execute(
                    "SELECT raw FROM events WHERE id = ? AND kind = 1", (post_id,)
                ).fetchone()
                if not post:
                    continue
                posts[post_id] = json.loads(post["raw"])
            if posts[post_id]["pubkey"] != author[1]:
                continue
            reporters.setdefault(post_id, set()).add(report["pubkey"])
            reasons.setdefault(post_id, set()).add(reason)

        return [
            {
                "post": posts[post_id],
                "hidden": self.is_hidden(post_id),
                "reporter_count": len(keys),
                "reasons": sorted(reasons[post_id]),
            }
            for post_id, keys in reporters.items()
        ]

    # ----------------------------------------------------------------- members

    def add_member(
        self, pubkey: str, handle: str, role: str = "student", *, check_protected: bool = False
    ) -> None:
        """Raises ValueError if the handle or role is wrong, or the handle or key is taken."""
        check_handle(handle)
        if role not in ROLES:
            raise ValueError(f"role must be one of: {', '.join(ROLES)}")
        with self.db:
            # Take the write lock before reading names so a concurrent add or reserve
            # command cannot change the result between the check and the insert.
            self.db.execute("BEGIN IMMEDIATE")
            if self.member_by_handle(handle):
                raise ValueError("that handle is taken")
            if self.member(pubkey):
                raise ValueError("that key is already a member")
            if check_protected:
                self._check_protected_handle(handle)
            self.db.execute(
                "INSERT INTO members (pubkey, handle, role, joined_at) VALUES (?, ?, ?, ?)",
                (pubkey, handle, role, int(time.time())),
            )

    def _check_protected_handle(self, handle: str) -> None:
        rows = self.db.execute(
            "SELECT handle FROM reserved_handles UNION "
            "SELECT handle FROM members WHERE role IN ('club', 'bhawan', 'department')"
        )
        if any(lookalike(handle, row["handle"]) for row in rows):
            raise ValueError("that handle is reserved or looks too similar to a protected handle")

    def remove_member(self, handle: str) -> None:
        check_handle(handle)
        with self.db:
            cursor = self.db.execute("DELETE FROM members WHERE handle = ?", (handle,))
            if cursor.rowcount == 0:
                raise ValueError("no member has that handle")

    def reserve_handle(self, handle: str) -> None:
        check_handle(handle)
        with self.db:
            self.db.execute(
                "INSERT INTO reserved_handles (handle) VALUES (?) ON CONFLICT (handle) DO NOTHING",
                (handle,),
            )

    def reserved_handles(self) -> list[str]:
        rows = self.db.execute("SELECT handle FROM reserved_handles ORDER BY handle")
        return [row["handle"] for row in rows]

    def member(self, pubkey: str) -> dict | None:
        row = self.db.execute("SELECT * FROM members WHERE pubkey = ?", (pubkey,)).fetchone()
        return dict(row) if row else None

    def member_by_handle(self, handle: str) -> dict | None:
        row = self.db.execute("SELECT * FROM members WHERE handle = ?", (handle,)).fetchone()
        return dict(row) if row else None

    def members(self) -> list[dict]:
        rows = self.db.execute("SELECT * FROM members ORDER BY handle")
        return [dict(row) for row in rows]
