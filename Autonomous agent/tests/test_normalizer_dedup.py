"""Regression coverage for deduplication of synthetic log records."""
from src.ingestion.normalizer import LogNormalizer


def test_keeps_records_for_distinct_destinations():
    normalizer = LogNormalizer()
    event = {
        "timestamp": "2026-01-01T09:00:00Z",
        "log_source": "demo",
        "username": "example",
        "source_ip": "192.0.2.1",
        "action_type": "connection",
        "destination_ip": "192.0.2.2",
        "destination_port": 443,
    }
    result = normalizer.normalize_batch([
        event,
        dict(reversed(list(event.items()))),
        {**event, "destination_ip": "192.0.2.3"},
        {**event, "destination_port": 8443},
    ])
    assert [(e.destination_ip, e.destination_port) for e in result] == [
        ("192.0.2.2", 443),
        ("192.0.2.3", 443),
        ("192.0.2.2", 8443),
    ]
