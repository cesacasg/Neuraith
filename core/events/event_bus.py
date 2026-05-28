from datetime import datetime, timezone
from typing import Callable, Dict, List, Any

class EventBus:
    def __init__(self, max_events: int = 1000):
        self._subscribers: Dict[str, List[Callable[[Dict[str, Any]], None]]] = {}
        self._events_log: List[Dict[str,Any]] = []
        #Limita el historial interno para evitar crecimiento infinito en memoria.
        self._max_events = max(1, max_events)

    def subscribe(self, event_name:str, handler: Callable[[Dict[str, Any]], None]):
        #Valida que el nombre del evento sea texto no vacío.
        if not isinstance(event_name, str) or not event_name.strip():
            raise ValueError("event_name debe ser un string no vacío")

        #Valida que el listener pueda ejecutarse como función.
        if not callable(handler):
            raise ValueError("handler debe ser callable")

        if event_name not in self._subscribers:
            self._subscribers[event_name] = []
        if handler not in self._subscribers[event_name]:
            self._subscribers[event_name].append(handler)

    def publish(self, event_name:str, payload: Dict[str, Any] | None = None):
        """ publica un evento y notifica a los oyentes """
        #Valida que el nombre del evento sea texto no vacío.
        if not isinstance(event_name, str) or not event_name.strip():
            raise ValueError("event_name debe ser un string no vacío")

        event = {
            "event": event_name,
            "data": payload  or {},
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        # guardar historial
        self._append_event(event)

        # notificar suscriptores
        for handler in self._subscribers.get(event_name, []):
            try:
                handler(event)
            except Exception as exc:
                #Un listener no debe detener todo el sistema.
                self._append_event({
                    "event": "event_bus.listener_error",
                    "data": {
                        "source_event": event_name,
                        "handler": getattr(handler, "__name__", repr(handler)),
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    },
                    "timestamp": datetime.now(timezone.utc).isoformat()
                })

    def get_events(self) -> List[Dict[str, Any]]:
        return self._events_log

    def _append_event(self, event: Dict[str, Any]) -> None:
        #Agrega eventos manteniendo el límite máximo configurado.
        self._events_log.append(event)
        if len(self._events_log) > self._max_events:
            overflow = len(self._events_log) - self._max_events
            del self._events_log[:overflow]

EVENT_BUS = EventBus()

