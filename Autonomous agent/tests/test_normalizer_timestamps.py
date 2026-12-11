"""Equivalent synthetic event timestamps share a UTC representation."""
from datetime import datetime, timezone

from src.ingestion.normalizer import LogNormalizer


def test_normalizes_offsets_epochs_and_naive_timestamps_to_utc():
    expect = "2026-01-01T09:00:00.000000+00:00"
    epoch = datetime.fromisoformat(expect).timestamp()
    normalizer = LogNormalizer()
    for timestamp in (
        "2026-01-01T14:30:00+05:30",
        "2026-01-01T09:00:00Z",
        "2026-01-01T09:00:00",
        epoch,
    ):
        event = normalizer.normalize({"timestamp": timestamp})
        assert event is not None
        assert event.timestamp == expect


def test_preserves_unix_epoch_zero():
    event = LogNormalizer().normalize({"timestamp": 0})
    assert event is not None
    assert datetime.fromisoformat(event.timestamp) == datetime(1970, 1, 1, tzinfo=timezone.utc)
