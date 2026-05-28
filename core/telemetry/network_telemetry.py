from __future__ import annotations

import os
import socket
import time
from typing import Any, Dict, List, Optional, Tuple

import psutil

from core.common.privacy import redact_if_strict, stable_hash
from core.common.signals import band, clamp01, safe_float
from core.common.time_utils import utc_now_iso
from core.events.event_schema import build_event_payload
from core.events.event_bus import EVENT_BUS


def _signal(
    value: Any,
    method: str,
    confidence: float,
    evidence: Optional[Dict[str, Any]] = None,
    limitations: str = "",
) -> Dict[str, Any]:
    # Estructura estándar para señales analizables por AUREON.
    return {
        "value": value,
        "method": method,
        "confidence": clamp01(confidence),
        "evidence": evidence or {},
        "limitations": limitations,
    }


class NetworkTelemetry:
    def __init__(self) -> None:
        # Usa las variables oficiales de AUREON para privacidad y hashing.
        self._salt = os.environ.get("AUREON_SALT")
        self.privacy_mode = os.environ.get("AUREON_PRIVACY_MODE", "strict").lower().strip()

        # Normaliza el modo para evitar exposiciones por configuración inválida.
        if self.privacy_mode not in {"strict", "debug"}:
            self.privacy_mode = "strict"

        hostname = self._safe_hostname()
        self.device_id = stable_hash(hostname, salt=self._salt)

        # La prueba de latencia es opcional para evitar tráfico externo obligatorio.
        self.probe_enabled = os.environ.get("AUREON_NETWORK_PROBE_ENABLED", "false").lower().strip() == "true"
        self.probe_host = os.environ.get("AUREON_NETWORK_PROBE_HOST", "127.0.0.1")
        self.probe_port = self._safe_int(os.environ.get("AUREON_NETWORK_PROBE_PORT"), 80)

    def _safe_hostname(self) -> str:
        # Obtiene hostname solo para derivar un hash estable.
        try:
            return socket.gethostname()
        except Exception:
            return "unknown"

    def _safe_int(self, value: Optional[str], default: int) -> int:
        # Convierte puertos configurados sin romper por valores inválidos.
        try:
            return int(value) if value is not None else default
        except (TypeError, ValueError):
            return default

    def _mask_ip(self, ip: Optional[str]) -> Optional[str]:
        # En strict no se exponen IPs directas.
        if not ip:
            return None
        if self.privacy_mode == "debug":
            return ip
        redacted = redact_if_strict(ip, label="ip")
        return redacted["hash"]

    def _mask_text(self, text: str) -> str:
        # En strict no se exponen nombres de interfaces o destinos.
        if self.privacy_mode == "debug":
            return text
        redacted = redact_if_strict(text, label="network_text")
        return redacted["hash"]

    def _primary_ip(self) -> Tuple[Dict[str, Any], List[str]]:
        errors: List[str] = []
        ip: Optional[str] = None

        try:
            hostname = socket.gethostname()
            candidate = socket.gethostbyname(hostname)
            if candidate and not candidate.startswith("127."):
                ip = candidate
        except Exception as exc:
            errors.append(f"primary_ip_error:{type(exc).__name__}")

        return (
            _signal(
                value=self._mask_ip(ip),
                method="socket_gethostbyname_local_hostname",
                confidence=0.75 if ip else 0.35,
                evidence={"present": bool(ip)},
                limitations="Puede devolver None si el hostname resuelve a loopback o el sistema restringe la resolución local.",
            ),
            errors,
        )

    def _collect_totals(self) -> Tuple[Dict[str, Any], List[str]]:
        errors: List[str] = []

        try:
            io = psutil.net_io_counters()
            value = {
                "bytes_sent": int(safe_float(io.bytes_sent)),
                "bytes_recv": int(safe_float(io.bytes_recv)),
                "packets_sent": int(safe_float(io.packets_sent)),
                "packets_recv": int(safe_float(io.packets_recv)),
                "errin": int(safe_float(io.errin)),
                "errout": int(safe_float(io.errout)),
                "dropin": int(safe_float(io.dropin)),
                "dropout": int(safe_float(io.dropout)),
            }
            return (
                _signal(
                    value=value,
                    method="psutil_net_io_counters",
                    confidence=0.85,
                    limitations="En móviles o sandboxes puede ser parcial por permisos o implementación del sistema.",
                ),
                errors,
            )
        except Exception as exc:
            errors.append(f"net_io_counters_error:{type(exc).__name__}")
            return (
                _signal(
                    value={},
                    method="psutil_net_io_counters",
                    confidence=0.0,
                    evidence={"error": type(exc).__name__},
                    limitations="No se pudo obtener net_io_counters.",
                ),
                errors,
            )

    def _collect_interfaces(self) -> Tuple[Dict[str, Any], List[str]]:
        errors: List[str] = []
        items: List[Dict[str, Any]] = []

        try:
            addrs = psutil.net_if_addrs()
        except Exception as exc:
            errors.append(f"net_if_addrs_error:{type(exc).__name__}")
            addrs = {}

        try:
            stats = psutil.net_if_stats()
        except Exception as exc:
            errors.append(f"net_if_stats_error:{type(exc).__name__}")
            stats = {}

        for name, addr_list in addrs.items():
            ipv4: Optional[str] = None
            for addr in addr_list:
                if getattr(addr, "family", None) == socket.AF_INET:
                    ipv4 = getattr(addr, "address", None)
                    break

            st = stats.get(name)
            items.append(
                {
                    "name": self._mask_text(name),
                    "is_up": getattr(st, "isup", None) if st else None,
                    "speed_mbps": int(safe_float(getattr(st, "speed", 0))) if st else None,
                    "mtu": int(safe_float(getattr(st, "mtu", 0))) if st else None,
                    "ipv4": self._mask_ip(ipv4),
                }
            )

        # Fingerprint derivado para detectar cambios de forma no identificadora.
        fp_raw = "|".join(
            [
                str(len(items)),
                ",".join(sorted([str(item.get("is_up")) for item in items])),
                ",".join(sorted([str(item.get("mtu")) for item in items])),
            ]
        )

        value = {
            "count": len(items),
            "items": items[:25],
            "derived_fingerprint": stable_hash(fp_raw, salt=self._salt),
        }

        return (
            _signal(
                value=value,
                method="psutil_net_if_addrs_plus_stats",
                confidence=0.8 if items else 0.5,
                evidence={"items_capped": 25},
                limitations="En Android/Termux o sandboxes puede fallar por permisos.",
            ),
            errors,
        )

    def _dns_config(self) -> Tuple[Dict[str, Any], List[str]]:
        errors: List[str] = []
        servers: List[str] = []

        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as file:
                for line in file:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2:
                            servers.append(parts[1])
        except Exception as exc:
            errors.append(f"dns_read_error:{type(exc).__name__}")

        servers_out = servers if self.privacy_mode == "debug" else [stable_hash(server, salt=self._salt) for server in servers]

        return (
            _signal(
                value={"count": len(servers), "servers": servers_out[:5]},
                method="read_/etc/resolv.conf",
                confidence=0.7 if servers else 0.4,
                evidence={"source": "/etc/resolv.conf"},
                limitations="En algunos sistemas puede no existir o no representar el DNS real usado por el sistema.",
            ),
            errors,
        )

    def _simple_latency_probe(self) -> Tuple[Dict[str, Any], List[str]]:
        errors: List[str] = []

        if not self.probe_enabled:
            return (
                _signal(
                    value={"enabled": False, "target": None, "connect_ms": None},
                    method="disabled_by_AUREON_NETWORK_PROBE_ENABLED",
                    confidence=1.0,
                    evidence={"enabled": False},
                    limitations="La prueba de latencia está desactivada para evitar tráfico externo obligatorio.",
                ),
                errors,
            )

        ms: Optional[float] = None
        target = f"{self.probe_host}:{self.probe_port}"

        try:
            start = time.monotonic()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.8)
                sock.connect((self.probe_host, self.probe_port))
            ms = (time.monotonic() - start) * 1000.0
        except Exception as exc:
            errors.append(f"latency_probe_error:{type(exc).__name__}")

        return (
            _signal(
                value={
                    "enabled": True,
                    "target": target if self.privacy_mode == "debug" else self._mask_text(target),
                    "connect_ms": None if ms is None else round(ms, 3),
                    "latency_band": None if ms is None else band(safe_float(ms) / 1000.0),
                },
                method="tcp_connect_probe",
                confidence=0.85 if ms is not None else 0.35,
                evidence={"present": ms is not None},
                limitations="Puede fallar por firewall, DNS, captive portal o redes restringidas.",
            ),
            errors,
        )

    def collect(self) -> Dict[str, Any]:
        # Cada bloque se protege internamente para que la telemetría nunca rompa el arranque.
        primary_ip_signal, e1 = self._primary_ip()
        totals_signal, e2 = self._collect_totals()
        interfaces_signal, e3 = self._collect_interfaces()
        dns_signal, e4 = self._dns_config()
        latency_signal, e5 = self._simple_latency_probe()

        errors = e1 + e2 + e3 + e4 + e5
        capabilities = {
            "primary_ip": primary_ip_signal.get("value") is not None,
            "net_totals": totals_signal.get("confidence", 0.0) > 0.0,
            "interfaces": interfaces_signal.get("confidence", 0.0) > 0.0,
            "dns": dns_signal.get("confidence", 0.0) > 0.0,
            "latency_probe": (latency_signal.get("value") or {}).get("connect_ms") is not None,
            "latency_probe_enabled": self.probe_enabled,
        }

        payload = build_event_payload(
            source="core.telemetry.network",
            event_type="telemetry.network",
            privacy_level=self.privacy_mode,
            data={
                "device_id": self.device_id,
                "signals": {
                    "primary_ip": primary_ip_signal,
                    "net_totals": totals_signal,
                    "interfaces": interfaces_signal,
                    "dns": dns_signal,
                    "latency": latency_signal,
                },
            },
            quality={
                "errors": errors,
                "partial": len(errors) > 0,
                "capabilities": capabilities,
            },
        )
        # Mantiene timestamp UTC explícito usando el helper común.
        payload["timestamp"] = utc_now_iso()
        return payload

    def publish(self) -> None:
        # Publica la telemetría de red exclusivamente mediante el Event Bus.
        EVENT_BUS.publish("telemetry.network", self.collect())
