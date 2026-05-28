from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
import socket
import sys
from typing import Any, Dict, List, Optional, Tuple

import psutil

from core.events.event_bus import EVENT_BUS


def _utc_now_iso() -> str:
    # Retorna timestamps UTC con zona horaria explícita.
    return datetime.now(timezone.utc).isoformat()


def _stable_hash(value: str, salt: Optional[str] = None) -> str:
    # Hash estable no reversible para proteger identificadores y textos sensibles.
    raw = (salt or "") + value
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _clamp01(value: float) -> float:
    # Mantiene la confianza entre 0.0 y 1.0.
    return float(max(0.0, min(1.0, value)))


def _signal(
    value: Any,
    method: str,
    confidence: float,
    evidence: Optional[Dict[str, Any]] = None,
    limitations: str = "",
) -> Dict[str, Any]:
    # Estructura estándar para señales de seguridad analizables por AUREON.
    return {
        "value": value,
        "method": method,
        "confidence": _clamp01(confidence),
        "evidence": evidence or {},
        "limitations": limitations,
    }


class SecurityTelemetry:
    def __init__(self) -> None:
        # Usa variables oficiales de AUREON para privacidad y hashing.
        self.platform = sys.platform
        self._salt = os.environ.get("AUREON_SALT")
        self.privacy_mode = os.environ.get("AUREON_PRIVACY_MODE", "strict").lower().strip()

        # Normaliza el modo para evitar exposiciones por configuración inválida.
        if self.privacy_mode not in {"strict", "debug"}:
            self.privacy_mode = "strict"

        hostname = self._safe_hostname()
        self.device_id = _stable_hash(hostname, salt=self._salt)

    def _safe_hostname(self) -> str:
        # Obtiene hostname solo para derivar un identificador hasheado.
        try:
            return socket.gethostname()
        except Exception:
            return "unknown"

    def _mask_text(self, text: str) -> str:
        # En strict no se exponen nombres completos de procesos ni cmdline.
        if self.privacy_mode == "debug":
            return text
        return _stable_hash(text, salt=self._salt)

    def _check_root_indicators(self) -> Tuple[Dict[str, Any], List[str]]:
        errors: List[str] = []

        su_paths = [
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/app/Superuser.apk",
            "/system/app/SuperSU.apk",
        ]

        su_found_paths = [path for path in su_paths if os.path.exists(path)]
        su_exists = len(su_found_paths) > 0

        is_uid0 = False
        try:
            is_uid0 = os.getuid() == 0
        except AttributeError:
            is_uid0 = False
        except Exception as exc:
            errors.append(f"getuid_error:{type(exc).__name__}")

        suspicious_points = 0
        if su_exists:
            suspicious_points += 1
        if is_uid0:
            suspicious_points += 1

        value = {
            "su_binary_found": su_exists,
            "running_as_root_uid0": is_uid0,
            "root_suspicious_level": suspicious_points,
        }

        evidence = {
            # En strict solo se expone cantidad; en debug se permite detalle técnico de rutas.
            "paths_found": su_found_paths if self.privacy_mode == "debug" else len(su_found_paths),
            "max_score": 2,
        }

        return (
            _signal(
                value=value,
                method="filesystem_path_check_plus_os_getuid",
                confidence=0.75 if suspicious_points else 0.9,
                evidence=evidence,
                limitations="Heurístico. No prueba compromiso; solo indica condiciones posibles.",
            ),
            errors,
        )

    def _suspicious_process_hints(self) -> Tuple[Dict[str, Any], List[str]]:
        watch_list = ["frida", "xposed", "magisk", "substrate"]
        found: List[Dict[str, str]] = []
        errors: List[str] = []

        try:
            for proc in psutil.process_iter(attrs=["name", "cmdline"]):
                name = (proc.info.get("name") or "").lower()
                cmdline = " ".join(proc.info.get("cmdline") or []).lower()

                for pattern in watch_list:
                    if pattern in name or pattern in cmdline:
                        raw_label = name or cmdline or "unknown"
                        found.append(
                            {
                                "pattern": pattern,
                                # En strict se guarda hash del indicio, no nombre/cmdline completo.
                                "process_hint": self._mask_text(raw_label),
                            }
                        )
                        break
        except (psutil.AccessDenied, psutil.ZombieProcess):
            errors.append("process_iter_access_limited")
        except Exception as exc:
            errors.append(f"process_iter_error:{type(exc).__name__}")

        return (
            _signal(
                value={
                    "count": len(found),
                    "items": found[:25],
                },
                method="process_name_cmdline_pattern_match",
                confidence=0.6 if found else 0.85,
                evidence={"watch_list": watch_list},
                limitations="Coincidencias de texto pueden dar falsos positivos; no confirma malware.",
            ),
            errors,
        )

    def _listening_ports_summary(self) -> Tuple[Dict[str, Any], List[str]]:
        opened: List[Dict[str, Any]] = []
        errors: List[str] = []

        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.laddr and conn.status == psutil.CONN_LISTEN:
                    if hasattr(conn.laddr, "ip"):
                        ip = conn.laddr.ip
                        port = conn.laddr.port
                    else:
                        ip = conn.laddr[0]
                        port = conn.laddr[1]

                    opened.append(
                        {
                            "ip": ip,
                            "port": port,
                            "family": str(conn.family),
                            "type": str(conn.type),
                        }
                    )
        except psutil.AccessDenied:
            errors.append("net_connections_access_limited")
        except Exception as exc:
            errors.append(f"net_connections_error:{type(exc).__name__}")

        if self.privacy_mode == "debug":
            value = {"count": len(opened), "items": opened[:50]}
        else:
            # En strict no se exponen IPs locales de listeners, solo puertos y conteo.
            value = {"count": len(opened), "ports": sorted({item["port"] for item in opened})[:50]}

        return (
            _signal(
                value=value,
                method="psutil_net_connections_listen",
                confidence=0.65 if opened else 0.85,
                limitations="En móviles o sandboxes puede ser incompleto por permisos.",
            ),
            errors,
        )

    def _security_risk_hints(
        self,
        root_signal: Dict[str, Any],
        process_signal: Dict[str, Any],
        ports_signal: Dict[str, Any],
        errors: List[str],
    ) -> Dict[str, Any]:
        root_value = root_signal.get("value") if isinstance(root_signal.get("value"), dict) else {}
        process_value = process_signal.get("value") if isinstance(process_signal.get("value"), dict) else {}
        ports_value = ports_signal.get("value") if isinstance(ports_signal.get("value"), dict) else {}

        root_level = int(root_value.get("root_suspicious_level", 0) or 0)
        suspicious_processes = int(process_value.get("count", 0) or 0)
        listening_ports = int(ports_value.get("count", 0) or 0)

        hints: List[str] = []
        if root_level > 0:
            hints.append("root_indicators_present")
        if suspicious_processes > 0:
            hints.append("suspicious_process_hints_present")
        if listening_ports > 0:
            hints.append("listening_ports_present")
        if errors:
            hints.append("security_visibility_limited")

        score = 0.0
        score += min(0.5, root_level * 0.25)
        score += min(0.3, suspicious_processes * 0.1)
        score += min(0.1, listening_ports * 0.01)
        if errors:
            score += 0.05

        return _signal(
            value={
                "score_hint": _clamp01(score),
                "hints": hints,
                "root_suspicious_level": root_level,
                "suspicious_processes": suspicious_processes,
                "listening_ports": listening_ports,
            },
            method="simple_security_hint_aggregation",
            confidence=0.7,
            limitations="Puntaje orientativo para priorización; no es decisión final de riesgo.",
        )

    def _legacy_root_alias(self, root_signal: Dict[str, Any]) -> Dict[str, Any]:
        # Mantiene compatibilidad con BasicAnalyzer actual mientras se normaliza todo el core.
        value = root_signal.get("value") if isinstance(root_signal.get("value"), dict) else {}
        return {
            "root_suspicious_level": {
                "value": int(value.get("root_suspicious_level", 0) or 0),
                "method": root_signal.get("method", "unknown"),
                "confidence": root_signal.get("confidence", 0.0),
                "evidence": root_signal.get("evidence", {}),
                "limitations": root_signal.get("limitations", ""),
            }
        }

    def _legacy_count_alias(self, signal: Dict[str, Any]) -> Dict[str, Any]:
        # Mantiene shape anterior value.count para consumidores existentes.
        value = signal.get("value") if isinstance(signal.get("value"), dict) else {}
        return {
            "value": {"count": int(value.get("count", 0) or 0)},
            "method": signal.get("method", "unknown"),
            "confidence": signal.get("confidence", 0.0),
            "evidence": signal.get("evidence", {}),
            "limitations": signal.get("limitations", ""),
        }

    def collect(self) -> Dict[str, Any]:
        root_signal, root_errors = self._check_root_indicators()
        process_signal, process_errors = self._suspicious_process_hints()
        ports_signal, ports_errors = self._listening_ports_summary()

        errors = root_errors + process_errors + ports_errors
        risk_hints_signal = self._security_risk_hints(root_signal, process_signal, ports_signal, errors)

        signals = {
            "root_indicators": root_signal,
            "suspicious_process_hints": process_signal,
            "listening_ports_summary": ports_signal,
            "security_risk_hints": risk_hints_signal,
            # Alias temporales para no romper consumidores existentes.
            "root": self._legacy_root_alias(root_signal),
            "hooking_tools_indicators": self._legacy_count_alias(process_signal),
            "listening_ports": self._legacy_count_alias(ports_signal),
        }

        return {
            "timestamp": _utc_now_iso(),
            "source": "core.telemetry.security",
            "event_type": "telemetry.security",
            "privacy_level": self.privacy_mode,
            "data": {
                "device_id": self.device_id,
                "platform": self.platform,
                "signals": signals,
            },
            # Alias temporal para compatibilidad con BasicAnalyzer actual.
            "signals": signals,
            "quality": {
                "errors": errors,
                "partial": len(errors) > 0,
                "capabilities": {
                    "root_indicators": True,
                    "suspicious_process_hints": "process_iter_access_limited" not in errors,
                    "listening_ports_summary": "net_connections_access_limited" not in errors,
                },
            },
        }

    def publish(self) -> None:
        # Publica la telemetría de seguridad exclusivamente mediante el Event Bus.
        EVENT_BUS.publish("telemetry.security", self.collect())
