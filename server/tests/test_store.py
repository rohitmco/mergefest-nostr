import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from chaupal.events import sign_event
from chaupal.store import Store


@pytest.mark.parametrize("kind", [0, 3, 10000, 19999])
def test_replacement_is_per_author_and_kind(store, new_key, kind):
    key = new_key()
    old = sign_event(key, kind, "old", [["d", "a"]], 1000)
    new = sign_event(key, kind, "new", [["d", "b"]], 2000)
    other = sign_event(new_key(), kind, "other", created_at=1500)
    different_kind = sign_event(key, 10001, "different", created_at=1200)
    for event in (old, other, different_kind, new):
        assert store.add_event(event)
    assert not store.add_event(old)
    assert store.query([{}], 10) == [new, other, different_kind]
    assert store.query([{"ids": [old["id"]]}], 10) == []


@pytest.mark.parametrize("kind", [0, 30000])
def test_lowest_id_wins_a_tie(store, new_key, kind):
    key = new_key()
    events = [sign_event(key, kind, text, [["d", "club"]], 1000) for text in ("a", "b")]
    winner, loser = sorted(events, key=lambda event: event["id"])
    assert store.add_event(loser)
    assert store.add_event(winner)
    assert not store.add_event(loser)
    assert store.query([{}], 10) == [winner]


@pytest.mark.parametrize("kind", [30000, 39999])
def test_addressable_events_use_the_first_d_tag(store, new_key, kind):
    key = new_key()
    old = sign_event(key, kind, "old", [["t", "quiz"], ["d", "a"], ["d", "b"]], 1000)
    other = sign_event(key, kind, "other", [["d", "b"]], 1500)
    new = sign_event(key, kind, "new", [["d", "a"]], 2000)
    for event in (old, other, new):
        store.add_event(event)
    assert not store.add_event(old)
    assert store.query([{}], 10) == [new, other]


def test_missing_and_empty_d_tags_share_an_address(store, new_key):
    key = new_key()
    for i, tags in enumerate(([], [["d"]], [["d", ""]])):
        event = sign_event(key, 30000, "list", tags, i)
        store.add_event(event)
    assert store.query([{}], 10) == [event]


@pytest.mark.parametrize("kind", [1, 9999, 40000])
def test_regular_events_keep_both_versions(store, new_key, kind):
    key = new_key()
    events = [sign_event(key, kind, "note", created_at=t) for t in (2000, 1000)]
    for event in events:
        assert store.add_event(event)
    assert store.query([{}], 10) == events


@pytest.mark.parametrize("kind", [0, 3, 30000])
def test_existing_database_only_returns_current_events(tmp_path, new_key, kind):
    path = str(tmp_path / "old.db")
    key = new_key()
    old = sign_event(key, kind, "old", [["d", "a"]], 1000)
    new = sign_event(key, kind, "new", [["d", "a"]], 2000)
    note = sign_event(key, 1, "note", created_at=1500)
    ephemeral = sign_event(key, 20000, "typing")
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE events (id TEXT PRIMARY KEY, pubkey, created_at, kind, raw)")
    for event in (old, new, note, ephemeral):
        db.execute(
            "INSERT INTO events VALUES (:id, :pubkey, :created_at, :kind, :raw)",
            {**event, "raw": json.dumps(event)},
        )
    db.commit()
    db.close()

    store = Store(path)
    assert store.query([{}], 10) == [new, note]
    store.close()
    store = Store(path)
    assert not store.add_event(old)
    assert store.query([{}], 10) == [new, note]
    store.close()


def _race_two(connections, operation):
    barrier = threading.Barrier(len(connections))

    def run(connection):
        barrier.wait()
        return operation(connection)

    with ThreadPoolExecutor(max_workers=len(connections)) as pool:
        return list(pool.map(run, connections))


def test_outbox_claim_recovery_reuses_identical_signed_payload(store, settings, member_key):
    other = Store(settings.db_path)
    event = sign_event(member_key, 1, "outbox retry")
    store.add_event(event)
    first = store.claim_notification(1000, lease_seconds=5)
    try:
        assert other.claim_notification(1004) is None
        second = other.claim_notification(1005)
        assert second["event_id"] == first["event_id"] == event["id"]
        assert second["raw"] == first["raw"]
        assert not store.acknowledge_notification(event["id"], first["claim_token"])
        assert other.acknowledge_notification(event["id"], second["claim_token"])
    finally:
        other.close()


def test_concurrent_checkpoint_creation_uses_one_consistent_snapshot(store, settings):
    other = Store(settings.db_path)
    seed = "11" * 32
    try:
        heads = _race_two((store, other), lambda connection: connection.save_tree_head(seed))
        assert len({(head["tree_size"], head["root_hash"]) for head in heads}) == 1
        rows = store.db.execute("SELECT tree_size,root_hash FROM signed_tree_heads").fetchall()
        assert len(rows) == 1
        assert (rows[0][0], rows[0][1]) == (heads[0]["tree_size"], heads[0]["root_hash"])
    finally:
        other.close()
