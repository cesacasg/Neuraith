"""main.py
system_bootstrap.py
(system_config.py)
(system_state.py)
"""
from datetime import datetime
from core.runtime.system_state import SYSTEM_STATE
from core.config.system_config import SYSTEM_CONFIG
from core.events.listeners import register_listeners
from core.events.event_bus import EVENT_BUS
from core.telemetry.device_telemetry import DeviceTelemetry
from core.telemetry.runtime_telemetry import RuntimeTelemetry
from core.telemetry.network_telemetry import NetworkTelemetry
from core.telemetry.security_telemetry import SecurityTelemetry
from core.telemetry.session_telemetry import SessionTelemetry
from detection_core.basic_analyzer import BasicAnalyzer
from core.reflex.reflex_engine import ReflexEngine
from core.memory.immune_memory import ImmuneMemory

def boot_system():
    register_listeners()

    #Registra el analizador básico antes de publicar telemetría para que reciba los eventos.
    try:
        basic_analyzer = BasicAnalyzer()
        basic_analyzer.register()
    except Exception as exc:
        #El arranque no debe detenerse si el analizador falla al registrarse.
        EVENT_BUS.publish(
            "system.event",
            {
                "event": "basic_analyzer_register_failed",
                "error_type": type(exc).__name__,
                "error": str(exc),
            },
        )

    #Registra el motor reflexivo antes de publicar telemetría para observar risk.signal.
    try:
        reflex_engine = ReflexEngine()
        reflex_engine.register()
    except Exception as exc:
        #El arranque no debe detenerse si el motor reflexivo falla.
        EVENT_BUS.publish(
            "system.event",
            {
                "event": "reflex_engine_register_failed",
                "error_type": type(exc).__name__,
                "error": str(exc),
            },
        )

    #Registra memoria inmune antes de telemetría para recordar riesgo y acciones reflexivas.
    try:
        immune_memory = ImmuneMemory()
        immune_memory.register()
    except Exception as exc:
        #El arranque no debe detenerse si la memoria inmune falla.
        EVENT_BUS.publish(
            "system.event",
            {
                "event": "immune_memory_register_failed",
                "error_type": type(exc).__name__,
                "error": str(exc),
            },
        )

    #Inicia telemetría de sesión con eventos abstractos, sin capturar contenido ni datos personales.
    try:
        session_telemetry = SessionTelemetry()
        session_telemetry.start_session()
        session_telemetry.record_event("system")
        session_telemetry.record_event("state_change")
        session_telemetry.record_event("navigation")
        session_telemetry.publish()
    except Exception as exc:
        #El arranque debe continuar aunque falle la telemetría de sesión.
        EVENT_BUS.publish(
            "system.event",
            {
                "event": "session_telemetry_failed",
                "error_type": type(exc).__name__,
                "error": str(exc),
            },
        )

    telemetry = DeviceTelemetry()
    telemetry.publish()

    runtime_telemetry = RuntimeTelemetry()
    runtime_telemetry.publish()

    network_telemetry = NetworkTelemetry()
    network_telemetry.publish()

    security_telemetry = SecurityTelemetry()
    security_telemetry.publish()

    SYSTEM_STATE.system_status = "BOOTING"
 
    print("\nAUREON - System boot sequence")
    print("=== System Config ===")
    print(f"system name:    {SYSTEM_CONFIG.system_name}")
    print(f"Environment:    {SYSTEM_CONFIG.environment})")
    print(f"Version:    {SYSTEM_CONFIG.version}")
    print(f"config boot time: {SYSTEM_CONFIG.boot_time}")

    print("\n=== SYSTEM STATE ===")
    print(SYSTEM_STATE.snapshot())
    print("\n")

 
    for layer in SYSTEM_CONFIG.boot_layers:
        SYSTEM_STATE.activate_layer(layer)

    SYSTEM_STATE.system_status = "ONLINE"
    print("\n System State:", SYSTEM_STATE.system_status)
