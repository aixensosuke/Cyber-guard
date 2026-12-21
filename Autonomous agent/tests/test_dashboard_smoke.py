"""Offline smoke coverage for the local dashboard."""
import sqlite3
from contextlib import closing

from fastapi.testclient import TestClient

from dashboard import server


def test_dashboard_starts_without_a_database(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "_get_es_client", lambda: None)
    monkeypatch.setattr(server.Config, "SQLITE_PATH", tmp_path / "empty.db")

    with TestClient(server.app) as client:
        home = client.get("/")
        assert home.status_code == 200
        assert "CyberGuard" in home.text
        stats = client.get("/api/stats")
        assert stats.status_code == 200
        assert stats.json()["persistence_backend"] == "SQLite"
        assert stats.json()["total_incidents"] == 0
        assert stats.json()["total_events"] == 0
        incidents = client.get("/api/incidents")
        assert incidents.status_code == 200
        assert incidents.json() == []
        assert client.get("/api/incidents/demo-missing/playbook").status_code == 404


def test_dashboard_handles_uninitialized_sqlite(monkeypatch, tmp_path):
    db_path = tmp_path / "new storage #1.db"
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("CREATE TABLE metadata (stub INTEGER)")
    monkeypatch.setattr(server, "_get_es_client", lambda: None)
    monkeypatch.setattr(server.Config, "SQLITE_PATH", db_path)

    with TestClient(server.app) as client:
        incidents = client.get("/api/incidents")
        assert incidents.status_code == 200
        assert incidents.json() == []
        stats = client.get("/api/stats")
        assert stats.status_code == 200
        assert stats.json()["total_incidents"] == 0
        assert stats.json()["total_events"] == 0
        assert client.get("/api/incidents/demo-missing/playbook").status_code == 404

    with closing(sqlite3.connect(db_path)) as db:
        tables = db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        assert tables == [("metadata",)]


def test_dashboard_stats_falls_back_only_when_index_is_unavailable(monkeypatch, tmp_path):
    db_path = tmp_path / "events.db"
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("CREATE TABLE events (id INTEGER)")
        db.executemany("INSERT INTO events VALUES (?)", [(1,), (2,)])
        db.commit()
    monkeypatch.setattr(server.Config, "SQLITE_PATH", db_path)

    class FakeElasticsearch:
        fail_count = True
        fail_search = False

        def search(self, **kwargs):
            if self.fail_search:
                raise RuntimeError("Incident index unavailable")
            return {"hits": {"hits": []}}

        def count(self, **kwargs):
            if self.fail_count:
                raise RuntimeError("Event index unavailable")
            return {"count": 0}

    es = FakeElasticsearch()
    monkeypatch.setattr(server, "_get_es_client", lambda: es)
    with TestClient(server.app) as client:
        mixed = client.get("/api/stats").json()
        assert mixed["total_events"] == 2
        assert mixed["persistence_backend"] == "Elasticsearch + SQLite"

        es.fail_count = False
        elasticsearch = client.get("/api/stats").json()
        assert elasticsearch["total_events"] == 0
        assert elasticsearch["persistence_backend"] == "Elasticsearch"

        es.fail_search = True
        assert client.get("/api/stats").json()["persistence_backend"] == "Elasticsearch + SQLite"
        es.fail_count = True
        assert client.get("/api/stats").json()["persistence_backend"] == "SQLite"


def test_dashboard_stats_skips_unscored_incidents(monkeypatch, tmp_path):
    db_path = tmp_path / "incidents.db"
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("CREATE TABLE incidents (cfr_score REAL)")
        db.executemany("INSERT INTO incidents VALUES (?)", [(0.8,), (None,), (0.4,), (float("inf"),)])
        db.commit()
    monkeypatch.setattr(server, "_get_es_client", lambda: None)
    monkeypatch.setattr(server.Config, "SQLITE_PATH", db_path)
    with TestClient(server.app) as client:
        response = client.get("/api/stats")
        assert response.status_code == 200
        assert response.json()["total_incidents"] == 4
        assert response.json()["avg_cfr_score"] == 0.6



def test_dashboard_serves_the_requested_sqlite_playbook(monkeypatch, tmp_path):
    db_path = tmp_path / "playbooks.db"
    with closing(sqlite3.connect(db_path)) as db:
        db.execute(
            "CREATE TABLE playbooks (incident_id TEXT, mitigation_actions TEXT)"
        )
        db.executemany(
            "INSERT INTO playbooks VALUES (?, ?)",
            [
                ("demo-first", '["Review synthetic alert"]'),
                ("demo-second", '["Record analyst decision"]'),
            ],
        )
        db.commit()
    monkeypatch.setattr(server, "_get_es_client", lambda: None)
    monkeypatch.setattr(server.Config, "SQLITE_PATH", db_path)

    with TestClient(server.app) as client:
        response = client.get("/api/incidents/demo-second/playbook")
        assert response.status_code == 200
        assert response.json() == {
            "incident_id": "demo-second",
            "mitigation_actions": ["Record analyst decision"],
        }
        missing = client.get("/api/incidents/demo-missing/playbook")
        assert missing.status_code == 404
        assert missing.json() == {"detail": "Playbook not found"}
