""" System Runtime State
es el estado en tiempo real de Neuraith"""
from datetime import datetime, timezone
from core.events.event_bus import EVENT_BUS

class SystemState:
    def __init__(self):
        self.boot_time = datetime.now(timezone.utc)
        self.system_status = "INITIALIZED"
        self.cognitive_grid_active = False
        self.reflex_layer_active = False
        self.lumina_active = False
        self.events = []
    def activate_layer(self, layer_name: str):
        setattr(self, f"{layer_name}_active", True)
        self._log_event(f"{layer_name} activated")
    def _log_event(self, message: str):
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": message
        }
        self.events.append(event)
        EVENT_BUS.publish("system.event", event)

    def snapshot(self) -> dict:
        return {
            "status": self.system_status,
            "cognitive_grid": self.cognitive_grid_active,
            "reflex_layer": self.reflex_layer_active,
            "Lumina": self.lumina_active,
            "events_count": len(self.events),
        }
SYSTEM_STATE = SystemState()
