"""Synthetic storage regressions; no running Elasticsearch service is needed."""
from contextlib import closing
import sqlite3
from unittest.mock import Mock

import pytest

from src.ingestion.schema import CanonicalEvent
from src.persistence import database


def _event(event_id, port=443):
    return CanonicalEvent(
        event_id=event_id,
        timestamp="2026-01-01T09:00:00.000000+00:00",
        log_source="demo",
        action_type="connection",
        destination_port=port,
        raw_log="{}",
    )


@pytest.fixture
def sqlite_store(monkeypatch, tmp_path):
    path = tmp_path / "events.db"
    monkeypatch.setattr(database.Config, "SQLITE_PATH", path)
    client = Mock()
    client.ping.return_value = False
    monkeypatch.setattr(database, "Elasticsearch", lambda *args, **kwargs: client)
    store = database.CyberGuardDB()
    try:
        yield store, path
    finally:
        store.close()


def test_failed_sqlite_batch_is_rolled_back_before_later_save(sqlite_store):
    store, path = sqlite_store
    assert store.save_event(_event("prior", port=80))

    # SQLite cannot bind an integer outside its signed 64-bit range. The
    # preceding REPLACE and INSERT must not survive this failed batch.
    assert not store.save_events([
        _event("prior", port=8443),
        _event("partial"),
        _event("invalid", port=2**63),
    ])
    assert not store.sqlite_conn.in_transaction
    assert [(e["event_id"], e["destination_port"]) for e in store.get_events()] == [
        ("prior", 80),
    ]

    assert store.save_event(_event("later"))
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute(
            "SELECT event_id, destination_port FROM events ORDER BY event_id"
        ).fetchall() == [("later", 443), ("prior", 80)]


@pytest.fixture
def elasticsearch_store(monkeypatch):
    client = Mock()
    client.ping.return_value = True
    monkeypatch.setattr(database, "Elasticsearch", lambda *args, **kwargs: client)
    store = database.CyberGuardDB()
    try:
        yield store, client
    finally:
        store.close()


def test_elasticsearch_bulk_item_failure_does_not_report_success(elasticsearch_store):
    store, client = elasticsearch_store
    client.bulk.return_value = {
        "errors": True,
        "items": [
            {"index": {"status": 201}},
            {"index": {"status": 400, "error": {"type": "mapper_parsing_exception"}}},
        ],
    }
    events = [_event("accepted"), _event("rejected")]
    assert not store.save_events(events)
    client.bulk.assert_called_once_with(operations=[
        {"index": {"_index": "cg-events", "_id": "accepted"}}, events[0].to_dict(),
        {"index": {"_index": "cg-events", "_id": "rejected"}}, events[1].to_dict(),
    ])


def test_successful_elasticsearch_bulk_and_empty_batch(elasticsearch_store):
    store, client = elasticsearch_store
    assert store.save_events([])
    client.bulk.assert_not_called()

    client.bulk.return_value = {"errors": False, "items": [{"index": {"status": 201}}]}
    assert store.save_event(_event("accepted"))
    client.bulk.assert_called_once()


def test_elasticsearch_transport_failure_still_reports_failure(elasticsearch_store):
    store, client = elasticsearch_store
    client.bulk.side_effect = RuntimeError("test transport failure")
    assert not store.save_event(_event("rejected"))
