"""RFC 6962 style append-only transparency log primitives and CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass

from .events import check_event, event_id, sign_event

SCHEMA_VERSION = 1
TREE_HEAD_KIND = 30078
TREE_HEAD_TAG = "chaupal-transparency-head"


def canonical_entry(index: int, event: dict, first_seen_at: int) -> dict:
    """Stable privacy preserving leaf metadata; content is represented by event id/hash."""
    event_wire = json.dumps(
        event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    entry = {
        "schema": "chaupal-transparency-entry",
        "version": SCHEMA_VERSION,
        "index": index,
        "type": "deletion" if event["kind"] == 5 else "event",
        "event_id": event["id"],
        "kind": event["kind"],
        "pubkey": event["pubkey"],
        "created_at": event["created_at"],
        "first_seen_at": first_seen_at,
        "event_commitment": hashlib.sha256(event_wire).hexdigest(),
    }
    if event["kind"] in (31922, 31923):
        entry["d_tag"] = next(
            (tag[1] for tag in event.get("tags", []) if len(tag) > 1 and tag[0] == "d"), ""
        )
    return entry


def _bytes(value: bytes | str | dict) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def leaf_hash(value: bytes | str | dict) -> bytes:
    return hashlib.sha256(b"\x00" + _bytes(value)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise ValueError("Merkle nodes must be SHA-256 hashes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def sign_tree_head(size: int, root: str, timestamp: int, private_key_hex: str) -> dict:
    """Create a NIP-78 event carrying an append-only tree head."""
    content = json.dumps(
        {"version": 1, "tree_size": size, "root_hash": root, "timestamp": timestamp},
        sort_keys=True,
        separators=(",", ":"),
    )
    tag_id = f"{TREE_HEAD_TAG}:{size}:{root}"
    event = sign_event(
        private_key_hex,
        TREE_HEAD_KIND,
        content,
        [["d", tag_id], ["t", TREE_HEAD_TAG]],
        timestamp,
    )
    return {
        "tree_size": size,
        "root_hash": root,
        "timestamp": timestamp,
        "event": event,
    }


def verify_tree_head(head: dict) -> bool:
    try:
        event = head["event"]
        if check_event(event, max_future_seconds=10**12):
            return False
        content = json.loads(event["content"])
        return (
            event["kind"] == TREE_HEAD_KIND
            and event["created_at"] == head["timestamp"]
            and content
            == {
                "version": 1,
                "tree_size": head["tree_size"],
                "root_hash": head["root_hash"],
                "timestamp": head["timestamp"],
            }
            and event["tags"]
            == [
                ["d", f"{TREE_HEAD_TAG}:{head['tree_size']}:{head['root_hash']}"],
                ["t", TREE_HEAD_TAG],
            ]
        )
    except Exception:
        return False


def stored_tree_head(row: dict) -> dict:
    """Rebuild a Nostr tree-head event from its compact SQLite columns."""
    size, root, timestamp = row["tree_size"], row["root_hash"], row["timestamp"]
    content = json.dumps(
        {"version": 1, "tree_size": size, "root_hash": root, "timestamp": timestamp},
        sort_keys=True,
        separators=(",", ":"),
    )
    tags = [["d", f"{TREE_HEAD_TAG}:{size}:{root}"], ["t", TREE_HEAD_TAG]]
    pubkey = row["key_id"]
    event = {
        "id": event_id(pubkey, timestamp, TREE_HEAD_KIND, tags, content),
        "pubkey": pubkey,
        "created_at": timestamp,
        "kind": TREE_HEAD_KIND,
        "tags": tags,
        "content": content,
        "sig": row["signature"],
    }
    return {"tree_size": size, "root_hash": root, "timestamp": timestamp, "event": event}


def _split(size: int) -> int:
    return 1 << ((size - 1).bit_length() - 1)


def _root(hashes: list[bytes]) -> bytes:
    n = len(hashes)
    if not n:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = _split(n)
    return node_hash(_root(hashes[:k]), _root(hashes[k:]))


@dataclass
class MerkleTree:
    """Append-only RFC 6962 tree. Leaves are canonical entry byte strings."""

    entries: list[bytes]

    def __init__(self, entries=()):
        self.entries = []
        self._hashes = []
        self._frontier: list[bytes | None] = []
        for entry in entries:
            self.append(entry)

    def append(self, entry: bytes | str | dict) -> int:
        encoded = _bytes(entry)
        index = len(self._hashes)
        node = leaf_hash(encoded)
        self.entries.append(encoded)
        self._hashes.append(node)
        occupied = index
        level = 0
        while occupied & 1:
            left = self._frontier[level]
            assert left is not None
            node = node_hash(left, node)
            self._frontier[level] = None
            occupied >>= 1
            level += 1
        if level == len(self._frontier):
            self._frontier.append(node)
        else:
            self._frontier[level] = node
        return index

    @property
    def size(self) -> int:
        return len(self._hashes)

    @property
    def root_hash(self) -> bytes:
        root = None
        for node in self._frontier:
            if node is not None:
                root = node if root is None else node_hash(node, root)
        return root if root is not None else hashlib.sha256(b"").digest()

    @property
    def root(self) -> str:
        return self.root_hash.hex()

    def inclusion_proof(self, index: int) -> list[str]:
        if not 0 <= index < self.size:
            raise IndexError("leaf index out of range")

        def path(start: int, count: int, target: int) -> list[bytes]:
            if count == 1:
                return []
            k = _split(count)
            if target < k:
                return path(start, k, target) + [_root(self._hashes[start + k : start + count])]
            return path(start + k, count - k, target - k) + [_root(self._hashes[start : start + k])]

        return [h.hex() for h in path(0, self.size, index)]

    def consistency_proof(self, old_size: int) -> list[str]:
        if not 0 <= old_size <= self.size:
            raise ValueError("old tree size must be within current tree")

        def subproof(start: int, count: int, m: int, complete: bool) -> list[bytes]:
            if m == count:
                return [] if complete else [_root(self._hashes[start : start + count])]
            k = _split(count)
            if m <= k:
                return subproof(start, k, m, complete) + [
                    _root(self._hashes[start + k : start + count])
                ]
            return subproof(start + k, count - k, m - k, False) + [
                _root(self._hashes[start : start + k])
            ]

        if old_size in (0, self.size):
            return []
        return [h.hex() for h in subproof(0, self.size, old_size, True)]

    @staticmethod
    def verify_inclusion(
        entry: bytes | str | dict, index: int, size: int, proof, expected_root: str | bytes
    ) -> bool:
        try:
            if not 0 <= index < size:
                return False
            fn, sn = index, size - 1
            h = leaf_hash(entry)
            for item in proof:
                sibling = bytes.fromhex(item) if isinstance(item, str) else item
                if len(sibling) != 32:
                    return False
                if fn & 1 or fn == sn:
                    h = node_hash(sibling, h)
                    while fn and not (fn & 1):
                        fn >>= 1
                        sn >>= 1
                else:
                    h = node_hash(h, sibling)
                fn >>= 1
                sn >>= 1
            root = bytes.fromhex(expected_root) if isinstance(expected_root, str) else expected_root
            return sn == 0 and h == root
        except (ValueError, TypeError):
            return False

    @staticmethod
    def verify_consistency(old_size: int, new_size: int, old_root, new_root, proof) -> bool:
        try:
            old = bytes.fromhex(old_root) if isinstance(old_root, str) else old_root
            new = bytes.fromhex(new_root) if isinstance(new_root, str) else new_root
            p = [bytes.fromhex(x) if isinstance(x, str) else x for x in proof]
            if (
                old_size < 0
                or old_size > new_size
                or len(old) != 32
                or len(new) != 32
                or any(len(x) != 32 for x in p)
            ):
                return False
            if old_size == 0:
                if old != hashlib.sha256(b"").digest() or p:
                    return False
                return new == old if new_size == 0 else True
            if old_size == new_size:
                return not p and old == new
            fn, sn = old_size - 1, new_size - 1
            while fn & 1:
                fn >>= 1
                sn >>= 1
            if fn == 0:
                fr = sr = old
            else:
                if not p:
                    return False
                fr = sr = p.pop(0)
            for c in p:
                if sn == 0:
                    return False
                if fn & 1 or fn == sn:
                    fr = node_hash(c, fr)
                    sr = node_hash(c, sr)
                    while fn and not (fn & 1):
                        fn >>= 1
                        sn >>= 1
                else:
                    sr = node_hash(sr, c)
                fn >>= 1
                sn >>= 1
            return fr == old and sr == new and sn == 0
        except (ValueError, TypeError):
            return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m chaupal.transparency")
    parser.add_argument("--db", default=None)
    parser.add_argument("--checkpoint-file", default=None)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("audit")
    checkpoint = sub.add_parser("checkpoint")
    checkpoint_commands = checkpoint.add_subparsers(dest="checkpoint_command", required=True)
    checkpoint_commands.add_parser("save")
    checkpoint_commands.add_parser("verify")
    args = parser.parse_args(argv)
    import os
    from pathlib import Path

    from .store import Store

    db_path = args.db or os.getenv("CHAUPAL_DB", "chaupal.db")
    trusted_path = Path(
        args.checkpoint_file or os.getenv("CHAUPAL_TRUSTED_CHECKPOINT", "trusted-tree-head.json")
    )
    store = None
    try:
        store = Store(db_path)
        if args.command == "audit":
            problems = store.transparency_audit()
            if problems:
                for problem in problems:
                    print(f"FAIL {problem}")
                print("Database removals and log-history integrity are separate checks.")
                return 1
            print(f"PASS database matches {store.transparency_tree().size} transparency entries")
            return 0
        if args.checkpoint_command == "save":
            seed = os.getenv("CHAUPAL_TRANSPARENCY_SIGNING_KEY")
            if not seed:
                print(
                    "ERROR set CHAUPAL_TRANSPARENCY_SIGNING_KEY to a 32-byte "
                    "Nostr secret key in hex",
                    file=sys.stderr,
                )
                return 2
            head = store.save_tree_head(seed)
            trusted_path.write_text(
                json.dumps(head, sort_keys=True, indent=2) + "\n", encoding="utf-8"
            )
            print(f"Saved trusted checkpoint: size={head['tree_size']} root={head['root_hash']}")
            return 0
        try:
            trusted = json.loads(trusted_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print(
                f"ERROR trusted checkpoint unavailable or corrupted: {trusted_path}",
                file=sys.stderr,
            )
            return 2
        if not verify_tree_head(trusted):
            print("FAIL trusted checkpoint signature is invalid")
            return 1
        tree = store.transparency_tree()
        proof = (
            tree.consistency_proof(trusted["tree_size"])
            if trusted["tree_size"] <= tree.size
            else []
        )
        valid = MerkleTree.verify_consistency(
            trusted["tree_size"], tree.size, trusted["root_hash"], tree.root, proof
        )
        if not valid:
            print("FAIL current log is inconsistent with trusted checkpoint")
            return 1
        print(
            f"PASS current log extends trusted checkpoint "
            f"({trusted['tree_size']} -> {tree.size}); trusted file unchanged"
        )
        return 0
    except Exception as error:
        print(f"ERROR transparency operation failed: {error}", file=sys.stderr)
        return 2
    finally:
        if store:
            store.close()


if __name__ == "__main__":
    raise SystemExit(main())
