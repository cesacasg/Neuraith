from datetime import datetime, timezone

from core.common.time_utils import utc_now_iso


def test_utc_now_iso_devuelve_string_iso_utc():
    # El helper debe producir timestamps UTC con zona horaria explícita.
    timestamp = utc_now_iso()

    parsed = datetime.fromisoformat(timestamp)

    assert isinstance(timestamp, str)
    assert parsed.tzinfo is not None
    assert parsed.utcoffset() == timezone.utc.utcoffset(parsed)
