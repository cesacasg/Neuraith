from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import uuid
from typing import Any, Deque, Dict, Optional

from core.events.event_schema import build_event_payload
from core.events.event_bus import EVENT_BUS


def _utc_now_iso() -> str:
    # Retorna timestamps UTC con zona horaria explícita.
    return datetime.now(timezone.utc).isoformat()


def _clamp01(value: float) -> float:
    # Mantiene confianza y puntajes dentro del rango 0.0 a 1.0.
    return float(max(0.0, min(1.0, value)))


class ImmuneMemory:
    """
    Memoria inmunológica mínima de AUREON.
    Recuerda episodios de conflicto y respuesta, no perfiles personales.
    """

    def __init__(self) -> None:
        # Memoria episódica temporal sin base de datos y con límite fijo.
        self._episodes: Deque[Dict[str, Any]] = deque(maxlen=500)
        self._registered = False
        self._last_risk: Optional[Dict[str, Any]] = None
        self._last_session: Optional[Dict[str, Any]] = None

    def register(self) -> None:
        # Escucha solo eventos necesarios para memoria inmune inicial.
        if self._registered:
            return
        EVENT_BUS.subscribe("risk.signal", self.handle_risk_signal)
        EVENT_BUS.subscribe("reflex.action", self.handle_reflex_action)
        EVENT_BUS.subscribe("reflex.outcome", self.handle_reflex_outcome)
        EVENT_BUS.subscribe("telemetry.session", self.handle_session_telemetry)
        self._registered = True

    def handle_risk_signal(self, event: Dict[str, Any]) -> None:
        # Conserva un resumen abstracto del último riesgo observado.
        data = self._event_data(event)
        self._last_risk = {
            "risk_score": self._safe_float(data.get("risk_score")),
            "context_id": self._extract_context_id(data),
            "confidence": self._safe_float(data.get("confidence")),
            "source_event": data.get("source_event"),
        }

    def handle_reflex_action(self, event: Dict[str, Any]) -> None:
        # Registra un episodio cuando una acción reflexiva responde a riesgo previo.
        data = self._event_data(event)
        risk_before = self._safe_float(data.get("risk_score"))
        if risk_before is None and self._last_risk:
            risk_before = self._last_risk.get("risk_score")

        context_id = self._extract_context_id(data)
        if context_id is None and self._last_risk:
            context_id = self._last_risk.get("context_id")

        episode = {
            "memory_id": self._new_memory_id(),
            "timestamp": _utc_now_iso(),
            "context_id": context_id,
            "risk_before": risk_before,
            "reflex_action": data.get("selected_action"),
            "outcome": "provisional_observed",
            "signal_bands": self._signal_bands(risk_before, self._last_session),
            "confidence": self._confidence(risk_before),
        }

        self._episodes.append(episode)
        self._publish_recorded(episode)

    def handle_reflex_outcome(self, event: Dict[str, Any]) -> None:
        # Evalúa efectividad provisional usando solo señales abstractas.
        payload = self._event_data(event)
        data = payload.get("data", {})
        if not isinstance(data, dict):
            data = {}

        risk_score = self._safe_float(data.get("risk_score"))
        selected_action = data.get("selected_action")
        outcome = data.get("outcome")
        context_id = self._extract_context_id(data)
        signal_bands = self._latest_signal_bands(risk_score)
        effectiveness = self._evaluate_effectiveness(
            risk_score=risk_score,
            selected_action=selected_action,
            outcome=outcome,
            signal_bands=signal_bands,
        )

        EVENT_BUS.publish(
            "immune.reflex.effectiveness",
            build_event_payload(
                source="core.memory.immune_memory",
                event_type="immune.reflex.effectiveness",
                privacy_level=payload.get("privacy_level", "strict"),
                data={
                    "context_id": context_id,
                    "risk_score": risk_score,
                    "selected_action": selected_action,
                    "outcome": outcome,
                    "effectiveness": effectiveness,
                    "signal_bands": signal_bands,
                    "non_personal": True,
                },
                quality={
                    "errors": [],
                    "partial": effectiveness in {"needs_more_signal", "unknown"},
                    "capabilities": {
                        "rule_based": True,
                        "in_memory_only": True,
                        "ml_used": False,
                        "personal_data_stored": False,
                    },
                },
            ),
        )

    def handle_session_telemetry(self, event: Dict[str, Any]) -> None:
        # Guarda solo bandas abstractas de sesión, nunca contenido ni texto.
        data = self._event_data(event)
        session_data = data.get("data", {})
        if not isinstance(session_data, dict):
            session_data = {}

        self._last_session = {
            "burstiness": self._safe_float(session_data.get("burstiness")),
            "friction_score": self._safe_float(session_data.get("friction_score")),
            "continuity_score": self._safe_float(session_data.get("continuity_score")),
            "entropy_score": self._safe_float(session_data.get("entropy_score")),
            "error_ratio": self._safe_float(session_data.get("error_ratio")),
        }

    def get_memory_snapshot(self) -> list[Dict[str, Any]]:
        # Expone copia controlada para diagnóstico local.
        return list(self._episodes)

    def _publish_recorded(self, episode: Dict[str, Any]) -> None:
        # Publica confirmación de memoria sin datos personales.
        EVENT_BUS.publish(
            "immune.memory.recorded",
            {
                "timestamp": _utc_now_iso(),
                "source": "core.memory.immune_memory",
                "event_type": "immune.memory.recorded",
                "privacy_level": "strict",
                "data": episode,
                "quality": {
                    "memory_size": len(self._episodes),
                    "max_memory_size": self._episodes.maxlen,
                    "storage": "in_memory_deque",
                    "personal_data_stored": False,
                },
            },
        )

    def _event_data(self, event: Dict[str, Any]) -> Dict[str, Any]:
        data = event.get("data", {})
        return data if isinstance(data, dict) else {}

    def _new_memory_id(self) -> str:
        # Identificador aleatorio del episodio, no derivado de persona o dispositivo.
        return uuid.uuid4().hex

    def _safe_float(self, value: Any) -> Optional[float]:
        try:
            return _clamp01(float(value))
        except (TypeError, ValueError):
            return None

    def _band(self, value: Optional[float]) -> str:
        # Convierte valores numéricos a bandas abstractas.
        if value is None:
            return "low"
        if value < 0.30:
            return "low"
        if value < 0.70:
            return "medium"
        return "high"

    def _signal_bands(
        self,
        risk_before: Optional[float],
        session_summary: Optional[Dict[str, Optional[float]]],
    ) -> Dict[str, str]:
        session_summary = session_summary or {}
        return {
            "risk": self._band(risk_before),
            "burstiness": self._band(session_summary.get("burstiness")),
            "friction": self._band(session_summary.get("friction_score")),
            "continuity": self._band(session_summary.get("continuity_score")),
            "entropy": self._band(session_summary.get("entropy_score")),
            "error_ratio": self._band(session_summary.get("error_ratio")),
        }

    def _latest_signal_bands(self, risk_score: Optional[float]) -> Dict[str, str]:
        # Reusa el resumen abstracto de sesión más reciente si existe.
        if self._episodes:
            last_bands = self._episodes[-1].get("signal_bands")
            if isinstance(last_bands, dict):
                return dict(last_bands)
        return self._signal_bands(risk_score, self._last_session)

    def _evaluate_effectiveness(
        self,
        *,
        risk_score: Optional[float],
        selected_action: Any,
        outcome: Any,
        signal_bands: Dict[str, str],
    ) -> str:
        # Evaluación mínima, explicable y sin ML.
        if outcome not in {"observed", "needs_more_signal", "unknown"}:
            return "unknown"
        if risk_score is None or not isinstance(selected_action, str):
            return "unknown"
        if outcome == "needs_more_signal":
            return "needs_more_signal"
        if outcome == "observed" and risk_score < 0.30 and selected_action == "observe_only":
            return "neutral"
        if outcome == "observed" and risk_score >= 0.60:
            return "potentially_effective"
        if signal_bands.get("risk") == "high" and selected_action == "observe_only":
            return "potential_adaptation"
        return "neutral"

    def _confidence(self, risk_before: Optional[float]) -> float:
        # La confianza inicial sube si existe riesgo y resumen de sesión reciente.
        confidence = 0.45
        if risk_before is not None:
            confidence += 0.25
        if self._last_session:
            confidence += 0.20
        return _clamp01(confidence)

    def _extract_context_id(self, data: Dict[str, Any]) -> Optional[str]:
        # Solo usa context_id si ya existe; no deriva identidad personal.
        details = data.get("details", {})
        if not isinstance(details, dict):
            details = {}

        for key in ("context_id", "session_id"):
            value = data.get(key) or details.get(key)
            if isinstance(value, str) and value:
                return value
        return None
