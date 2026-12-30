"""
CyberGuard-IR Analyst Dashboard — FastAPI Backend
Serves the dashboard UI and exposes REST endpoints backed by Elasticsearch (SQLite fallback).
"""
import json
import math
import sqlite3
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
import uvicorn

from src.config import Config
from src.utils.logging import get_logger

logger = get_logger("dashboard")

app = FastAPI(title="CyberGuard-IR Dashboard", version="1.0.0")

# ── Database helpers ──────────────────────────────────────────────────────────

def _get_es_client():
    try:
        from elasticsearch import Elasticsearch
        es = Elasticsearch(Config.ELASTICSEARCH_URL, request_timeout=10)
        if es.ping():
            return es
    except Exception:
        pass
    return None


def _sqlite_rows(table: str, query: str, params=()) -> List[sqlite3.Row]:
    db_path = Path(Config.SQLITE_PATH)
    if not db_path.is_file():
        return []

    # Read-only mode avoids creating an empty file if storage disappears
    # between the existence check and connecting.
    try:
        conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.OperationalError:
        if not db_path.is_file():
            return []
        raise

    try:
        conn.row_factory = sqlite3.Row
        present = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        ).fetchone()
        return conn.execute(query, params).fetchall() if present else []
    finally:
        conn.close()


def _load_incidents(es) -> Tuple[List[Dict[str, Any]], str]:
    if es:
        try:
            res = es.search(
                index="cg-incidents",
                body={"query": {"match_all": {}}, "size": 100,
                      "sort": [{"cfr_score": {"order": "desc"}}]}
            )
            return [h["_source"] for h in res["hits"]["hits"]], "Elasticsearch"
        except Exception as e:
            logger.error("ES incidents query failed", error=str(e))

    # SQLite fallback
    rows = _sqlite_rows("incidents", "SELECT * FROM incidents ORDER BY cfr_score DESC")
    results = []
    for r in rows:
        d = dict(r)
        try:
            d["entities"] = json.loads(d.get("entities", "[]"))
        except Exception:
            d["entities"] = []
        try:
            details = json.loads(d.get("details", "{}"))
            d.update(details)
        except Exception:
            pass
        results.append(d)
    return results, "SQLite"


def _bounded_score(value: Any, maximum: float = 10) -> Optional[float]:
    # JSON booleans and numeric-looking strings are not measurements.
    if type(value) in (int, float) and 0 <= value <= maximum and math.isfinite(value):
        return value
    return None


def get_incidents() -> List[Dict[str, Any]]:
    incidents, _ = _load_incidents(_get_es_client())
    # Invalid persisted CFR values must not prevent the other incidents from
    # being serialized as JSON. Leave the stored records themselves unchanged.
    for incident in incidents:
        incident["cfr_score"] = _bounded_score(incident.get("cfr_score"))
        breakdown = incident.get("cfr_breakdown")
        if isinstance(breakdown, dict):
            incident["cfr_breakdown"] = {
                key: _bounded_score(value, 1) for key, value in breakdown.items()
            }
    return incidents


def get_playbook(incident_id: str) -> Optional[Dict[str, Any]]:
    es = _get_es_client()
    if es:
        try:
            res = es.search(
                index="cg-playbooks",
                body={"query": {"term": {"incident_id.keyword": incident_id}}, "size": 1}
            )
            hits = res["hits"]["hits"]
            if hits:
                return hits[0]["_source"]
        except Exception as e:
            logger.error("ES playbook query failed", error=str(e))

    # SQLite fallback
    rows = _sqlite_rows(
        "playbooks", "SELECT * FROM playbooks WHERE incident_id = ? LIMIT 1", (incident_id,)
    )
    if rows:
        row = rows[0]
        d = dict(row)
        try:
            d["mitigation_actions"] = json.loads(d.get("mitigation_actions", "[]"))
        except Exception:
            d["mitigation_actions"] = []
        return d
    return None


def get_stats() -> Dict[str, Any]:
    es = _get_es_client()
    incidents, incident_backend = _load_incidents(es)
    total = len(incidents)
    scores = [_bounded_score(inc.get("cfr_score")) for inc in incidents]
    valid_scores = [score for score in scores if score is not None]
    avg_cfr = round(sum(valid_scores) / len(valid_scores), 2) if valid_scores else None
    stages = {}
    for inc in incidents:
        stage = inc.get("highest_mitre_stage", "Unknown")
        stages[stage] = stages.get(stage, 0) + 1

    # Event data may fall back independently from the incident index.
    event_backend = "Elasticsearch"
    try:
        event_count = es.count(index="cg-events")["count"] if es else None
    except Exception:
        event_count = None

    if event_count is None:
        event_backend = "SQLite"
        rows = _sqlite_rows("events", "SELECT COUNT(*) FROM events")
        event_count = rows[0][0] if rows else 0

    return {
        "total_incidents": total,
        "avg_cfr_score": avg_cfr,
        "total_events": event_count,
        "mitre_stage_counts": stages,
        "persistence_backend": (
            incident_backend if incident_backend == event_backend else "Elasticsearch + SQLite"
        )
    }


# ── API Routes ─────────────────────────────────────────────────────────────────

@app.get("/api/stats")
def api_stats():
    return get_stats()


@app.get("/api/incidents")
def api_incidents():
    return get_incidents()


@app.get("/api/incidents/{incident_id}/playbook")
def api_playbook(incident_id: str):
    pb = get_playbook(incident_id)
    if not pb:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return pb


# ── Serve Dashboard HTML ───────────────────────────────────────────────────────

DASHBOARD_HTML = Path(__file__).parent / "index.html"

@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    if not DASHBOARD_HTML.exists():
        return HTMLResponse("<h1>Dashboard HTML not found</h1>", status_code=500)
    return HTMLResponse(DASHBOARD_HTML.read_text(encoding="utf-8"))


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  CyberGuard-IR Analyst Dashboard")
    print("  http://127.0.0.1:8080")
    print("=" * 60 + "\n")
    uvicorn.run(app, host="127.0.0.1", port=8080, log_level="warning")
