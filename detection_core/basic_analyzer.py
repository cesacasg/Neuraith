from __future__ import annotations

# Importa fecha y zona horaria para generar timestamps UTC explícitos.
from datetime import datetime, timezone

# Importa tipos para documentar estructuras de eventos y payloads.
from typing import Any, Dict, List, Tuple

# Importa el bus global de eventos. Todo riesgo debe salir por este canal.
from core.events.event_bus import EVENT_BUS


def _utc_now_iso() -> str:
    # Retorna fecha/hora actual en UTC para trazabilidad del analizador.
    return datetime.now(timezone.utc).isoformat()


def _clamp01(value: float) -> float:
    # Mantiene el riesgo dentro del rango estándar 0.0 a 1.0.
    return float(max(0.0, min(1.0, value)))


def _severity(score: float) -> str:
    # Traduce el puntaje numérico a una severidad simple y legible.
    if score >= 0.75:
        return "high"
    if score >= 0.45:
        return "medium"
    if score >= 0.20:
        return "low"
    return "info"


def _event_data(event: Dict[str, Any]) -> Dict[str, Any]:
    # Extrae data de forma defensiva para evitar romper con eventos incompletos.
    data = event.get("data", {})
    return data if isinstance(data, dict) else {}


def _nested_dict(value: Any) -> Dict[str, Any]:
    # Normaliza estructuras esperadas como diccionario.
    return value if isinstance(value, dict) else {}


class BasicAnalyzer:
    """
    Analizador básico de AUREON.
    Responsabilidad:
    - Recibir eventos de telemetría.
    - Calcular un riesgo inicial entre 0.0 y 1.0.
    - Publicar risk.signal mediante Event Bus.
    """

    def __init__(self) -> None:
        # Nombre y versión ayudan a auditar qué lógica generó el riesgo.
        self.analyzer_name = "AUREON Basic Analyzer"
        self.version = "0.1.0"

    def register(self) -> None:
        # Cada suscripción conserva compatibilidad con el Event Bus actual.
        EVENT_BUS.subscribe("telemetry.device", self.handle_device)
        EVENT_BUS.subscribe("telemetry.runtime", self.handle_runtime)
        EVENT_BUS.subscribe("telemetry.network", self.handle_network)
        EVENT_BUS.subscribe("telemetry.security", self.handle_security)
        EVENT_BUS.subscribe("telemetry.session", self.handle_session)

    def _publish_risk(
        self,
        source_event: str,
        risk_score: float,
        reasons: List[str],
        details: Dict[str, Any],
    ) -> None:
        # Publica una señal de riesgo normalizada para futuros módulos.
        score = _clamp01(risk_score)
        EVENT_BUS.publish(
            "risk.signal",
            {
                "timestamp": _utc_now_iso(),
                "source": "detection_core.basic_analyzer",
                "event_type": "risk.signal",
                "analyzer": self.analyzer_name,
                "version": self.version,
                "source_event": source_event,
                "risk_score": score,
                "severity": _severity(score),
                "reasons": reasons,
                "details": details,
            },
        )

    def handle_device(self, event: Dict[str, Any]) -> None:
        # Telemetría de dispositivo estable y en modo strict baja el riesgo.
        data = _event_data(event)
        telemetry_data = _nested_dict(data.get("data"))
        privacy_level = data.get("privacy_level", data.get("privacy_mode", "unknown"))

        score = 0.05
        reasons: List[str] = ["device_telemetry_received"]

        # Si no hay device_id, sube el riesgo porque falta trazabilidad técnica.
        if not telemetry_data.get("device_id"):
            score += 0.20
            reasons.append("missing_device_id")

        # Si el evento no declara privacidad strict, sube levemente por menor protección.
        if privacy_level != "strict":
            score += 0.10
            reasons.append("non_strict_privacy_level")

        self._publish_risk(
            source_event="telemetry.device",
            risk_score=score,
            reasons=reasons,
            details={"privacy_level": privacy_level},
        )

    def handle_runtime(self, event: Dict[str, Any]) -> None:
        # Uso alto de CPU, memoria o disco puede indicar presión anómala del sistema.
        data = _event_data(event)
        runtime_data = _nested_dict(data.get("data"))
        score = 0.05
        reasons: List[str] = ["runtime_telemetry_received"]

        cpu = runtime_data.get("cpu_percent")
        memory = runtime_data.get("memory_percent")
        disk = runtime_data.get("disk_used_percent")

        score, runtime_reasons = self._score_runtime_pressure(score, cpu, memory, disk)
        reasons.extend(runtime_reasons)

        self._publish_risk(
            source_event="telemetry.runtime",
            risk_score=score,
            reasons=reasons,
            details={
                "cpu_percent": cpu,
                "memory_percent": memory,
                "disk_used_percent": disk,
            },
        )

    def handle_network(self, event: Dict[str, Any]) -> None:
        # Errores parciales de red suben riesgo bajo: pueden ser permisos o entorno limitado.
        data = _event_data(event)
        quality = _nested_dict(data.get("quality"))
        capabilities = _nested_dict(quality.get("capabilities"))
        errors = quality.get("errors", [])
        errors = errors if isinstance(errors, list) else []

        score = 0.05
        reasons: List[str] = ["network_telemetry_received"]

        if quality.get("partial"):
            score += 0.10
            reasons.append("network_partial_data")

        # Si no se pudo medir conectividad primaria, sube levemente por baja visibilidad.
        if capabilities.get("primary_ip") is False:
            score += 0.05
            reasons.append("primary_ip_unavailable")

        if len(errors) >= 3:
            score += 0.10
            reasons.append("multiple_network_errors")

        self._publish_risk(
            source_event="telemetry.network",
            risk_score=score,
            reasons=reasons,
            details={"errors_count": len(errors), "capabilities": capabilities},
        )

    def handle_security(self, event: Dict[str, Any]) -> None:
        # Señales de root, hooking o puertos escuchando elevan riesgo más que métricas normales.
        data = _event_data(event)
        signals = _nested_dict(data.get("signals"))
        score = 0.05
        reasons: List[str] = ["security_telemetry_received"]

        root_level = self._extract_root_level(signals)
        hooking_count = self._extract_signal_count(signals, "hooking_tools_indicators")
        open_ports_count = self._extract_signal_count(signals, "listening_ports")

        # Root incrementa fuerte porque puede reducir garantías de integridad del dispositivo.
        if root_level > 0:
            score += 0.30 if root_level == 1 else 0.50
            reasons.append("root_indicators_detected")

        # Herramientas de hooking elevan riesgo por posible manipulación del runtime.
        if hooking_count > 0:
            score += min(0.30, 0.10 * hooking_count)
            reasons.append("hooking_tools_detected")

        # Puertos escuchando no son maliciosos por sí solos, pero aumentan superficie.
        if open_ports_count > 0:
            score += min(0.15, 0.01 * open_ports_count)
            reasons.append("listening_ports_detected")

        self._publish_risk(
            source_event="telemetry.security",
            risk_score=score,
            reasons=reasons,
            details={
                "root_suspicious_level": root_level,
                "hooking_count": hooking_count,
                "open_ports_count": open_ports_count,
            },
        )

    def handle_session(self, event: Dict[str, Any]) -> None:
        # Señales cognitivas abstractas elevan riesgo sin capturar contenido personal.
        data = _event_data(event)
        session_data = _nested_dict(data.get("data"))
        quality = _nested_dict(data.get("quality"))
        timing_anomalies = _nested_dict(session_data.get("timing_anomalies"))
        behavior_hints = session_data.get("behavior_hints", [])
        behavior_hints = behavior_hints if isinstance(behavior_hints, list) else []

        score = 0.05
        reasons: List[str] = ["session_telemetry_received"]

        burstiness = self._safe_float(session_data.get("burstiness")) or 0.0
        error_ratio = self._safe_float(session_data.get("error_ratio")) or 0.0
        friction_score = self._safe_float(session_data.get("friction_score")) or 0.0
        continuity_score = self._safe_float(session_data.get("continuity_score"))
        entropy_score = self._safe_float(session_data.get("entropy_score"))
        anomaly_ratio = self._safe_float(timing_anomalies.get("ratio")) or 0.0
        confidence = self._safe_float(data.get("confidence"))
        signal_quality = self._safe_float(quality.get("signal_quality"))

        # Ráfagas altas pueden indicar automatización o interacción no humana.
        if burstiness > 0.75:
            score += 0.12
            reasons.append("high_session_burstiness")

        # Errores y fricción elevan riesgo porque sugieren una sesión degradada.
        if error_ratio > 0.25:
            score += 0.15
            reasons.append("high_session_error_ratio")
        if friction_score > 0.30:
            score += 0.15
            reasons.append("high_session_friction")

        # Baja continuidad puede indicar pausas anómalas o patrón fragmentado.
        if continuity_score is not None and continuity_score < 0.45:
            score += 0.10
            reasons.append("low_session_continuity")

        # Baja diversidad repetida puede indicar patrón rígido o automatizado.
        if entropy_score is not None and entropy_score < 0.20 and int(session_data.get("total_events", 0) or 0) >= 5:
            score += 0.08
            reasons.append("low_session_entropy")

        # Anomalías temporales frecuentes elevan riesgo cognitivo.
        if anomaly_ratio > 0.20:
            score += 0.12
            reasons.append("session_timing_anomalies")

        # Baja confianza o baja calidad reducen fiabilidad y agregan incertidumbre.
        if confidence is not None and confidence < 0.50:
            score += 0.08
            reasons.append("low_session_confidence")
        if signal_quality is not None and signal_quality < 0.50:
            score += 0.05
            reasons.append("low_session_signal_quality")

        # Los hints ya vienen abstraídos desde SessionTelemetry y no contienen contenido.
        if "high_event_rate" in behavior_hints:
            score += 0.08
            reasons.append("high_session_event_rate")
        if "timing_anomalies_present" in behavior_hints and "session_timing_anomalies" not in reasons:
            score += 0.08
            reasons.append("session_timing_anomalies")

        self._publish_risk(
            source_event="telemetry.session",
            risk_score=score,
            reasons=reasons,
            details={
                "burstiness": burstiness,
                "error_ratio": error_ratio,
                "friction_score": friction_score,
                "continuity_score": continuity_score,
                "entropy_score": entropy_score,
                "timing_anomaly_ratio": anomaly_ratio,
                "confidence": confidence,
                "signal_quality": signal_quality,
                "behavior_hints": behavior_hints,
            },
        )

    def _score_runtime_pressure(
        self,
        base_score: float,
        cpu: Any,
        memory: Any,
        disk: Any,
    ) -> Tuple[float, List[str]]:
        # Métricas desconocidas no rompen; solo agregan una razón de baja visibilidad.
        score = base_score
        reasons: List[str] = []

        for name, value, warning, critical in (
            ("cpu", cpu, 85.0, 95.0),
            ("memory", memory, 85.0, 95.0),
            ("disk", disk, 90.0, 98.0),
        ):
            numeric = self._safe_float(value)
            if numeric is None:
                score += 0.03
                reasons.append(f"{name}_unknown")
                continue

            # Valores críticos suben más que advertencias porque indican saturación.
            if numeric >= critical:
                score += 0.20
                reasons.append(f"{name}_critical")
            elif numeric >= warning:
                score += 0.10
                reasons.append(f"{name}_high")

        return score, reasons

    def _extract_root_level(self, signals: Dict[str, Any]) -> int:
        # Extrae root_suspicious_level tolerando estructuras incompletas.
        root = _nested_dict(signals.get("root"))
        level_block = _nested_dict(root.get("root_suspicious_level"))
        try:
            return int(level_block.get("value", 0))
        except (TypeError, ValueError):
            return 0

    def _extract_signal_count(self, signals: Dict[str, Any], key: str) -> int:
        # Extrae value.count de señales como hooking_tools_indicators o listening_ports.
        signal = _nested_dict(signals.get(key))
        value = _nested_dict(signal.get("value"))
        try:
            return int(value.get("count", 0))
        except (TypeError, ValueError):
            return 0

    def _safe_float(self, value: Any) -> float | None:
        # Convierte métricas a número solo si es seguro hacerlo.
        try:
            return float(value)
        except (TypeError, ValueError):
            return None
