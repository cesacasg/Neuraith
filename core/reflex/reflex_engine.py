from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Optional

from core.events.event_schema import build_event_payload
from core.events.event_bus import EVENT_BUS


def _utc_now_iso() -> str:
    # Retorna timestamps UTC con zona horaria explícita.
    return datetime.now(timezone.utc).isoformat()


def _clamp01(value: float) -> float:
    # Mantiene el riesgo dentro del rango esperado 0.0 a 1.0.
    return float(max(0.0, min(1.0, value)))


class ReflexEngine:
    """
    Motor reflexivo mínimo de AUREON.
    Observa señales de riesgo y propone acciones no destructivas.
    """

    def __init__(self, memory_limit: int = 100) -> None:
        # Memoria corta en proceso para contexto reciente, sin persistir datos personales.
        self._memory: Deque[Dict[str, Any]] = deque(maxlen=max(1, memory_limit))
        self._registered = False

    def register(self) -> None:
        # Escucha señales de riesgo generadas por analizadores.
        if self._registered:
            return
        EVENT_BUS.subscribe("risk.signal", self.handle_risk_signal)
        self._registered = True

    def handle_risk_signal(self, event: Dict[str, Any]) -> None:
        # Procesa risk.signal sin bloquear usuarios ni tomar acciones destructivas.
        data = event.get("data", {})
        if not isinstance(data, dict):
            data = {}

        risk_score = self._safe_risk_score(data.get("risk_score"))
        selected_action = self._select_action(risk_score)
        context_id = self._extract_context_id(data)
        reason = self._build_reason(data, risk_score, selected_action)

        memory_item = {
            "timestamp": _utc_now_iso(),
            "source_event": data.get("source_event"),
            "risk_score": risk_score,
            "selected_action": selected_action,
            "context_id": context_id,
        }
        self._memory.append(memory_item)

        EVENT_BUS.publish(
            "reflex.action",
            {
                "timestamp": _utc_now_iso(),
                "source": "core.reflex.reflex_engine",
                "event_type": "reflex.action",
                "risk_score": risk_score,
                "selected_action": selected_action,
                "reason": reason,
                "non_destructive": True,
                "privacy_level": data.get("privacy_level", "strict"),
                "context_id": context_id,
            },
        )

        outcome = self._provisional_outcome(risk_score, selected_action)
        # Publica resultado provisional sin bloquear usuarios ni ejecutar acciones destructivas.
        EVENT_BUS.publish(
            "reflex.outcome",
            build_event_payload(
                source="core.reflex.reflex_engine",
                event_type="reflex.outcome",
                privacy_level=data.get("privacy_level", "strict"),
                data={
                    "context_id": context_id,
                    "selected_action": selected_action,
                    "risk_score": risk_score,
                    "outcome": outcome,
                    "reason": reason,
                    "non_destructive": True,
                    "privacy_level": data.get("privacy_level", "strict"),
                },
                quality={
                    "errors": [],
                    "partial": outcome != "observed",
                    "capabilities": {
                        "provisional_outcome": True,
                        "non_destructive": True,
                        "content_capture": False,
                    },
                },
            ),
        )

    def get_memory_snapshot(self) -> list[Dict[str, Any]]:
        # Expone una copia de la memoria corta para diagnóstico controlado.
        return list(self._memory)

    def _safe_risk_score(self, value: Any) -> float:
        # Si el riesgo falta o viene corrupto, se asume observación segura.
        try:
            return _clamp01(float(value))
        except (TypeError, ValueError):
            return 0.0

    def _select_action(self, risk_score: float) -> str:
        # Acciones reflexivas no destructivas, orientadas a observar y medir adaptación.
        if risk_score < 0.30:
            return "observe_only"
        if risk_score < 0.60:
            return "increase_sampling"
        if risk_score < 0.80:
            return "friction_probe"
        return "escalate_observation"

    def _provisional_outcome(self, risk_score: float, selected_action: str) -> str:
        # Outcome inicial basado solo en señales abstractas disponibles.
        if selected_action == "observe_only" and risk_score < 0.30:
            return "observed"
        if selected_action in {"increase_sampling", "friction_probe", "escalate_observation"}:
            return "needs_more_signal"
        return "unknown"

    def _extract_context_id(self, data: Dict[str, Any]) -> Optional[str]:
        # Usa un identificador de contexto solo si ya existe en la señal recibida.
        details = data.get("details", {})
        if not isinstance(details, dict):
            details = {}

        for key in ("context_id", "session_id", "device_id"):
            value = data.get(key) or details.get(key)
            if isinstance(value, str) and value:
                return value
        return None

    def _build_reason(
        self,
        data: Dict[str, Any],
        risk_score: float,
        selected_action: str,
    ) -> Dict[str, Any]:
        # Explica por qué se eligió la acción sin incluir contenido del usuario.
        reasons = data.get("reasons", [])
        if not isinstance(reasons, list):
            reasons = []

        return {
            "source_event": data.get("source_event"),
            "severity": data.get("severity", "unknown"),
            "risk_score_band": self._risk_band(risk_score),
            "risk_reasons": reasons[:10],
            "policy": "non_destructive_reflex_v0",
            "selected_action": selected_action,
        }

    def _risk_band(self, risk_score: float) -> str:
        # Etiqueta simple para trazabilidad de política.
        if risk_score < 0.30:
            return "low"
        if risk_score < 0.60:
            return "moderate"
        if risk_score < 0.80:
            return "high"
        return "critical"
