"""Offline smoke coverage for the local dashboard."""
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
