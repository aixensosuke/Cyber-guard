"""Verify the real pipeline entrypoint does not continue after a failed save."""
from unittest.mock import Mock

import pytest

import run_pipeline


def test_pipeline_stops_when_events_cannot_be_persisted(monkeypatch):
    generator = Mock()
    generator.generate_baseline.return_value = [{
        "timestamp": "2026-01-01T09:00:00Z",
        "log_source": "demo",
        "action_type": "connection",
    }]
    generator.generate_attack_sequence.return_value = []
    monkeypatch.setattr(run_pipeline, "SecurityLogGenerator", lambda **kwargs: generator)

    store = Mock()
    store.save_events.return_value = False
    monkeypatch.setattr(run_pipeline, "CyberGuardDB", lambda: store)
    extractor = Mock(side_effect=AssertionError("Detection must not start after a failed save"))
    monkeypatch.setattr(run_pipeline, "LogFeatureExtractor", extractor)

    with pytest.raises(RuntimeError, match="Event persistence failed"):
        run_pipeline.main()

    store.initialize_storage.assert_called_once_with()
    store.save_events.assert_called_once()
    assert len(store.save_events.call_args.args[0]) == 1
    store.close.assert_called_once_with()
    extractor.assert_not_called()
