import pathlib
import subprocess
import sys

from core.events.event_bus import EVENT_BUS, EventBus
from core.telemetry.device_telemetry import DeviceTelemetry
from core.telemetry.runtime_telemetry import RuntimeTelemetry
from detection_core.basic_analyzer import BasicAnalyzer


def test_event_bus_subscribe_publish_funcionan():
    # Valida que un listener suscrito reciba el evento publicado.
    bus = EventBus()
    received = []

    def listener(event):
        received.append(event)

    bus.subscribe("test.event", listener)
    bus.publish("test.event", {"ok": True})

    assert len(received) == 1
    assert received[0]["event"] == "test.event"
    assert received[0]["data"] == {"ok": True}


def test_device_telemetry_collect_devuelve_estructura_valida(monkeypatch):
    # Fuerza modo estricto para confirmar que no expone hostname ni MAC directos.
    monkeypatch.setenv("AUREON_PRIVACY_MODE", "strict")
    monkeypatch.setenv("AUREON_SALT", "test-salt")

    payload = DeviceTelemetry().collect()

    assert payload["event_type"] == "telemetry.device"
    assert payload["source"] == "core.telemetry.device"
    assert payload["privacy_level"] == "strict"
    assert "timestamp" in payload
    assert "data" in payload
    assert "device_id" in payload["data"]
    assert "identifiers" in payload["data"]
    assert "hostname" not in payload["data"]
    assert "mac_node" not in payload["data"]


def test_runtime_telemetry_no_rompe_si_psutil_falla(monkeypatch):
    # Simula fallos de psutil para asegurar que collect() responde "unknown".
    runtime = RuntimeTelemetry()

    def fail(*args, **kwargs):
        raise RuntimeError("psutil no disponible")

    monkeypatch.setattr("core.telemetry.runtime_telemetry.psutil.cpu_percent", fail)
    monkeypatch.setattr("core.telemetry.runtime_telemetry.psutil.virtual_memory", fail)
    monkeypatch.setattr("core.telemetry.runtime_telemetry.psutil.disk_usage", fail)
    monkeypatch.setattr("core.telemetry.runtime_telemetry.psutil.pids", fail)
    monkeypatch.setattr("core.telemetry.runtime_telemetry.psutil.getloadavg", fail)

    payload = runtime.collect()
    data = payload["data"]

    assert payload["event_type"] == "telemetry.runtime"
    assert data["cpu_percent"] == "unknown"
    assert data["memory_percent"] == "unknown"
    assert data["memory_used_mb"] == "unknown"
    assert data["memory_total_mb"] == "unknown"
    assert data["disk_used_percent"] == "unknown"
    assert data["process_count"] == "unknown"
    assert data["load_average"] == "unknown"


def test_basic_analyzer_publica_risk_signal_desde_telemetry():
    # Aísla el Event Bus global para validar solo el analizador.
    EVENT_BUS._subscribers.clear()
    EVENT_BUS._events_log.clear()

    analyzer = BasicAnalyzer()
    analyzer.register()

    EVENT_BUS.publish(
        "telemetry.runtime",
        {
            "data": {
                "cpu_percent": 99,
                "memory_percent": 20,
                "disk_used_percent": 10,
            }
        },
    )

    risk_events = [event for event in EVENT_BUS.get_events() if event["event"] == "risk.signal"]

    assert len(risk_events) == 1
    assert risk_events[0]["data"]["event_type"] == "risk.signal"
    assert risk_events[0]["data"]["source_event"] == "telemetry.runtime"
    assert 0.0 <= risk_events[0]["data"]["risk_score"] <= 1.0


def test_bootstrap_main_termina_online():
    # Ejecuta el ciclo real de arranque y confirma estado final ONLINE.
    project_root = pathlib.Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "main.py"],
        cwd=project_root,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )

    output = result.stdout + result.stderr

    assert result.returncode == 0
    assert "System State: ONLINE" in output
