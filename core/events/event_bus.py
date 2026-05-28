from datetime import datetime, timezone
from typing import Callable, Dict, List, Any

from core.events.event_schema import build_event_payload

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

        normalized_payload = self._normalize_payload(event_name, payload)

        event = {
            "event": event_name,
            "data": payload  or {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
            #Contrato estándar agregado de forma gradual sin romper el sobre legacy.
            "schema": normalized_payload,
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

    def _normalize_payload(self, event_name: str, payload: Dict[str, Any] | None) -> Dict[str, Any]:
        #Si el payload ya cumple el contrato estándar, se conserva sin cambios.
        if self._is_standard_payload(payload):
            return payload

        #Si el payload todavía es legacy, se envuelve para exponer el contrato v0.2
        #sin alterar event["data"], que siguen usando los módulos actuales.
        return build_event_payload(
            source="core.events.event_bus",
            event_type=event_name,
            data=payload or {},
        )

    def _is_standard_payload(self, payload: Dict[str, Any] | None) -> bool:
        #Validación mínima del contrato recomendado para eventos AUREON v0.2.
        if not isinstance(payload, dict):
            return False

        required_fields = {
            "timestamp",
            "source",
            "event_type",
            "privacy_level",
            "data",
        }
        return required_fields.issubset(payload.keys())

EVENT_BUS = EventBus()
