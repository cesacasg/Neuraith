from __future__ import annotations

from collections import Counter, deque
import os
import time
import uuid
from typing import Any, Deque, Dict, List, Optional

from core.common.privacy import stable_hash
from core.common.signals import band, clamp01, safe_float
from core.common.time_utils import utc_now_iso
from core.events.event_schema import build_event_payload
from core.events.event_bus import EVENT_BUS


class SessionTelemetry:
    """
    Telemetría de sesión cognitiva de AUREON.
    Este módulo mide patrones abstractos de interacción, no contenido.
    """

    def __init__(self) -> None:
        # Usa variables oficiales de AUREON para privacidad y hashing.
        self._salt = os.environ.get("AUREON_SALT")
        self.privacy_mode = os.environ.get("AUREON_PRIVACY_MODE", "strict").lower().strip()

        # Normaliza el modo para evitar exposiciones por configuración inválida.
        if self.privacy_mode not in {"strict", "debug"}:
            self.privacy_mode = "strict"

        self.session_id: Optional[str] = None
        self.started_at_utc: Optional[str] = None
        self.started_at_mono: Optional[float] = None
        self.last_event_mono: Optional[float] = None

        # Solo se guardan patrones abstractos; no teclas, texto ni contenido.
        self.total_events = 0
        self.error_events = 0
        self.friction_events = 0
        self.timing_anomalies_count = 0
        self.event_types: Counter[str] = Counter()
        self.intervals_ms: Deque[float] = deque(maxlen=250)
        self.event_times: Deque[float] = deque(maxlen=500)
        self.observations: List[str] = []

    def start_session(self) -> str:
        # Crea una sesión nueva con identificador hasheado y no reversible.
        raw_id = f"{uuid.uuid4().hex}:{time.time_ns()}"
        self.session_id = stable_hash(raw_id, salt=self._salt)
        self.started_at_utc = utc_now_iso()
        self.started_at_mono = time.monotonic()
        self.last_event_mono = None

        self.total_events = 0
        self.error_events = 0
        self.friction_events = 0
        self.timing_anomalies_count = 0
        self.event_types.clear()
        self.intervals_ms.clear()
        self.event_times.clear()
        self.observations = ["session_started"]

        return self.session_id

    def record_event(
        self,
        event_type: str = "interaction",
        *,
        is_error: bool = False,
        friction: bool = False,
    ) -> None:
        """
        Registra un evento abstracto de sesión.
        No captura contenido, teclas, texto escrito ni información personal.
        """
        if self.session_id is None:
            self.start_session()

        now = time.monotonic()

        if self.last_event_mono is not None:
            delta_ms = max(0.0, (now - self.last_event_mono) * 1000.0)
            self.intervals_ms.append(delta_ms)

            # Intervalos demasiado rápidos pueden indicar automatización o ruido instrumental.
            if delta_ms < 50.0:
                self.timing_anomalies_count += 1

        self.last_event_mono = now
        self.event_times.append(now)
        self.total_events += 1

        safe_event_type = self._safe_event_type(event_type)
        self.event_types[safe_event_type] += 1

        if is_error:
            self.error_events += 1
        if friction:
            self.friction_events += 1

    def collect(self) -> Dict[str, Any]:
        # Si nadie inició la sesión explícitamente, se crea una sesión vacía segura.
        if self.session_id is None:
            self.start_session()

        duration = self._duration_seconds()
        events_per_second = safe_float(self.total_events) / max(duration, 0.001)
        burstiness = self._burstiness()
        error_ratio = clamp01(safe_float(self.error_events) / max(self.total_events, 1))
        friction_score = self._friction_score(error_ratio)
        continuity_score = self._continuity_score()
        entropy_score = self._entropy_score()
        timing_anomalies = self._timing_anomalies()
        behavior_hints = self._behavior_hints(
            events_per_second=events_per_second,
            burstiness=burstiness,
            error_ratio=error_ratio,
            friction_score=friction_score,
            continuity_score=continuity_score,
            entropy_score=entropy_score,
            timing_anomalies=timing_anomalies,
        )
        signal_quality = self._signal_quality()
        confidence = self._confidence(signal_quality)
        observations = self._observations(
            signal_quality=signal_quality,
            confidence=confidence,
            behavior_hints=behavior_hints,
        )

        payload = build_event_payload(
            source="core.telemetry.session",
            event_type="telemetry.session",
            privacy_level=self.privacy_mode,
            data={
                "session_id": self.session_id,
                "session_duration_seconds": round(duration, 3),
                "total_events": self.total_events,
                "events_per_second": round(events_per_second, 3),
                "burstiness": burstiness,
                "error_ratio": error_ratio,
                "friction_score": friction_score,
                "continuity_score": continuity_score,
                "entropy_score": entropy_score,
                "timing_anomalies": timing_anomalies,
                "behavior_hints": behavior_hints,
                "signal_bands": {
                    "burstiness": band(burstiness),
                    "error_ratio": band(error_ratio),
                    "friction_score": band(friction_score),
                    "continuity_score": band(continuity_score),
                    "entropy_score": band(entropy_score),
                },
            },
            quality={
                "signal_quality": signal_quality,
                "partial": False,
                "errors": [],
                "capabilities": {
                    "session_started": self.started_at_mono is not None,
                    "abstract_events_only": True,
                    "content_capture": False,
                },
            },
        )
        # Campos extendidos que BasicAnalyzer ya consume para señales cognitivas.
        payload["confidence"] = confidence
        payload["observations"] = observations
        # Mantiene timestamp UTC explícito usando el helper común.
        payload["timestamp"] = utc_now_iso()
        return payload

    def publish(self) -> None:
        # Publica la telemetría de sesión exclusivamente mediante el Event Bus.
        EVENT_BUS.publish("telemetry.session", self.collect())

    def _safe_event_type(self, event_type: str) -> str:
        # Solo conserva una categoría abstracta; evita contenido o texto arbitrario.
        allowed = {
            "interaction",
            "navigation",
            "error",
            "retry",
            "auth_step",
            "state_change",
            "system",
        }
        normalized = str(event_type or "interaction").lower().strip()
        return normalized if normalized in allowed else "interaction"

    def _duration_seconds(self) -> float:
        if self.started_at_mono is None:
            return 0.0
        return max(0.0, time.monotonic() - self.started_at_mono)

    def _burstiness(self) -> float:
        # Mide concentración de eventos en ventanas cortas sin analizar contenido.
        if len(self.event_times) < 2:
            return 0.0

        now = time.monotonic()
        recent_1s = sum(1 for stamp in self.event_times if now - stamp <= 1.0)
        recent_10s = sum(1 for stamp in self.event_times if now - stamp <= 10.0)

        if recent_10s <= 0:
            return 0.0
        return clamp01(recent_1s / max(recent_10s, 1))

    def _friction_score(self, error_ratio: float) -> float:
        # Combina errores y fricción abstracta para estimar dificultad de sesión.
        friction_ratio = safe_float(self.friction_events) / max(self.total_events, 1)
        return clamp01((error_ratio * 0.6) + (friction_ratio * 0.4))

    def _continuity_score(self) -> float:
        # Penaliza pausas muy largas o intervalos extremadamente irregulares.
        if not self.intervals_ms:
            return 1.0 if self.total_events <= 1 else 0.7

        intervals = list(self.intervals_ms)
        avg = sum(intervals) / len(intervals)
        if avg <= 0:
            return 0.5

        variance = sum((value - avg) ** 2 for value in intervals) / len(intervals)
        variation = (variance ** 0.5) / avg
        return clamp01(1.0 - min(1.0, variation / 2.0))

    def _entropy_score(self) -> float:
        # Estima diversidad de tipos abstractos de eventos, no contenido.
        if self.total_events <= 0 or not self.event_types:
            return 0.0

        unique_types = len(self.event_types)
        return clamp01(unique_types / 7.0)

    def _timing_anomalies(self) -> Dict[str, Any]:
        # Resume anomalías temporales sin capturar acciones específicas.
        return {
            "count": self.timing_anomalies_count,
            "ratio": clamp01(safe_float(self.timing_anomalies_count) / max(self.total_events, 1)),
            "min_interval_ms": None if not self.intervals_ms else round(min(self.intervals_ms), 3),
        }

    def _behavior_hints(
        self,
        *,
        events_per_second: float,
        burstiness: float,
        error_ratio: float,
        friction_score: float,
        continuity_score: float,
        entropy_score: float,
        timing_anomalies: Dict[str, Any],
    ) -> List[str]:
        # Genera observaciones abstractas para análisis cognitivo inicial.
        hints: List[str] = []

        if self.total_events == 0:
            hints.append("session_idle")
        if events_per_second > 6.0:
            hints.append("high_event_rate")
        if burstiness > 0.75 and self.total_events >= 5:
            hints.append("bursty_interaction_pattern")
        if error_ratio > 0.25:
            hints.append("elevated_error_ratio")
        if friction_score > 0.30:
            hints.append("high_friction_session")
        if continuity_score < 0.45:
            hints.append("low_continuity")
        if entropy_score < 0.20 and self.total_events >= 5:
            hints.append("low_behavior_diversity")
        if timing_anomalies.get("ratio", 0.0) > 0.20:
            hints.append("timing_anomalies_present")

        return hints or ["baseline_session_pattern"]

    def _signal_quality(self) -> float:
        # Más eventos abstractos aumentan calidad hasta un límite razonable.
        if self.total_events <= 0:
            return 0.35
        if self.total_events < 3:
            return 0.55
        if self.total_events < 10:
            return 0.75
        return 0.9

    def _confidence(self, signal_quality: float) -> float:
        # La confianza se basa en calidad de señal y estabilidad temporal.
        anomaly_penalty = min(0.25, self.timing_anomalies_count * 0.03)
        return clamp01(signal_quality - anomaly_penalty)

    def _observations(
        self,
        *,
        signal_quality: float,
        confidence: float,
        behavior_hints: List[str],
    ) -> List[str]:
        # Explica el estado de la señal sin revelar contenido del usuario.
        observations = list(self.observations)
        observations.append(f"signal_quality:{round(signal_quality, 3)}")
        observations.append(f"confidence:{round(confidence, 3)}")
        observations.extend(behavior_hints)

        if self.privacy_mode == "strict":
            observations.append("privacy_strict_no_content_capture")

        return observations
