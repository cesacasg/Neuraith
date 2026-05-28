from datetime import datetime

from core.events.event_schema import build_event_payload


def test_build_event_payload_construye_contrato_estandar(monkeypatch):
    # El payload estándar centraliza los campos mínimos de eventos AUREON.
    monkeypatch.setenv("AUREON_PRIVACY_MODE", "strict")

    payload = build_event_payload(
        source="tests",
        event_type="telemetry.test",
        data={"risk_score": 0.25},
        quality={"errors": [], "partial": False, "capabilities": {"test": True}},
    )

    datetime.fromisoformat(payload["timestamp"])
    assert payload["source"] == "tests"
    assert payload["event_type"] == "telemetry.test"
    assert payload["privacy_level"] == "strict"
    assert payload["data"] == {"risk_score": 0.25}
    assert payload["quality"] == {
        "errors": [],
        "partial": False,
        "capabilities": {"test": True},
    }


def test_build_event_payload_usa_defaults_seguro(monkeypatch):
    # Si faltan datos opcionales, el evento mantiene estructura consistente.
    monkeypatch.setenv("AUREON_PRIVACY_MODE", "debug")

    payload = build_event_payload(source="tests", event_type="system.test")

    assert payload["privacy_level"] == "debug"
    assert payload["data"] == {}
    assert payload["quality"] == {
        "errors": [],
        "partial": False,
        "capabilities": {},
    }
