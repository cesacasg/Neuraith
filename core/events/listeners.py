from core.events.event_bus import EVENT_BUS
import json
registered = False

def system_event_listener(event: dict):
    print("\n === [BUS] System Event ===:")
    print(json.dumps(event, indent=4))

def on_device_telemetry(event: dict) -> None:
    print(" === [BUS] Device Telemetry ===")
    print(json.dumps(event, indent=4))

def on_runtime_telemetry(event: dict) -> None:
    print("=== [BUS] Runtime Telemetry ===")
    print(json.dumps(event, indent=4))

def on_network_telemetry(event:dict) -> None:
    print("===[BUS] Network Telemetry ===")
    print(json.dumps(event, indent=4))

def on_security_telemetry(event:dict) ->  None:
    print("===[BUS] Security Telemetry ===")
    print(json.dumps(event, indent=4))

def on_session_telemetry(event:dict) -> None:
    #Imprime la telemetría de sesión cognitiva sin capturar contenido.
    print("=== [BUS] Session Telemetry ===")
    print(json.dumps(event, indent=4))

def on_risk_signal(event:dict) -> None:
    #Imprime señales de riesgo generadas por los analizadores.
    print("=== [BUS] Risk Signal ===")
    print(json.dumps(event, indent=4))

def on_reflex_action(event:dict) -> None:
    #Imprime acciones reflexivas no destructivas propuestas por AUREON.
    print("=== [BUS] Reflex Action ===")
    print(json.dumps(event, indent=4))

def on_reflex_outcome(event:dict) -> None:
    #Imprime resultados provisionales de acciones reflexivas no destructivas.
    print("=== [BUS] Reflex Outcome ===")
    print(json.dumps(event, indent=4))

def on_immune_memory_recorded(event:dict) -> None:
    #Imprime episodios de memoria inmune sin datos personales.
    print("=== [BUS] Immune Memory Recorded ===")
    print(json.dumps(event, indent=4))

def on_immune_reflex_effectiveness(event:dict) -> None:
    #Imprime evaluación provisional de efectividad reflexiva.
    print("=== [BUS] Immune Reflex Effectiveness ===")
    print(json.dumps(event, indent=4))

def register_listeners():
    global registered
    if registered:
        print("warn listeners ya registrados")
        return

    EVENT_BUS.subscribe("system.event", system_event_listener)
    EVENT_BUS.subscribe("telemetry.device", on_device_telemetry)
    EVENT_BUS.subscribe("telemetry.runtime", on_runtime_telemetry)
    EVENT_BUS.subscribe("telemetry.network", on_network_telemetry)
    EVENT_BUS.subscribe("telemetry.security", on_security_telemetry)
    EVENT_BUS.subscribe("telemetry.session", on_session_telemetry)
    EVENT_BUS.subscribe("risk.signal", on_risk_signal)
    EVENT_BUS.subscribe("reflex.action", on_reflex_action)
    EVENT_BUS.subscribe("reflex.outcome", on_reflex_outcome)
    EVENT_BUS.subscribe("immune.memory.recorded", on_immune_memory_recorded)
    EVENT_BUS.subscribe("immune.reflex.effectiveness", on_immune_reflex_effectiveness)
    registered = True
