"""Rejected events must not copy their contents into the audit logger."""
from unittest.mock import Mock

from src.ingestion import normalizer


def test_rejected_event_logs_only_error_type(monkeypatch):
    logger = Mock()
    monkeypatch.setattr(normalizer, "logger", logger)
    event = {
        "destination_port": "not-a-port",
        "command_line": "fictional-private-payload",
    }
    assert normalizer.LogNormalizer().normalize(event) is None
    logger.error.assert_called_once_with("Failed to normalize raw log", error_type="ValueError")
