import os
import psutil

from core.common.signals import clamp01, safe_float
from core.common.time_utils import utc_now_iso
from core.events.event_schema import build_event_payload
from core.events.event_bus import EVENT_BUS

class RuntimeTelemetry:
    def __init__(self) -> None:
        #Lee el modo de privacidad de AUREON y usa strict por defecto.
        self.privacy_mode = os.environ.get("AUREON_PRIVACY_MODE", "strict").lower().strip()

        #Normaliza el modo para evitar configuraciones inesperadas.
        if self.privacy_mode not in {"strict", "debug"}:
            self.privacy_mode = "strict"

    def collect(self) -> dict:
        #uso de cpu %
        try:
            psutil.cpu_percent(interval=0.1)
            cpu_percent = round(clamp01(safe_float(psutil.cpu_percent(interval=None)) / 100.0) * 100.0, 2)
        except Exception:
            cpu_percent = "unknown"

        # memoria
        try:
            mem = psutil.virtual_memory()
            memory_percent = round(clamp01(safe_float(mem.percent) / 100.0) * 100.0, 2)
            memory_used_mb = round(mem.used / (1024*1024), 2)
            memory_total_mb = round(mem.total / (1024*1024), 2)
        except Exception:
            memory_percent = "unknown"
            memory_used_mb = "unknown"
            memory_total_mb = "unknown"

        #disco
        try:
            disk = psutil.disk_usage('/')
            disk_used_percent = round(clamp01(safe_float(disk.percent) / 100.0) * 100.0, 2)
        except Exception:
            disk_used_percent = "unknown"

        # procesos
        try:
            process_count = len(psutil.pids())
        except Exception:
            process_count = "unknown"

        # carga media del sistema
        try:
            load1, load5, load15 = psutil.getloadavg()
            load_avg = {
                "1m": round(load1, 2),
                "5m": round(load5, 2),
                "15m": round(load15, 2),
            }
        except (AttributeError, OSError):
            load_avg = "unknown"
        except Exception:
            load_avg = "unknown"

        #Payload normalizado de telemetría runtime sin datos personales.
        payload = build_event_payload(
            source="core.telemetry.runtime",
            event_type="telemetry.runtime",
            privacy_level=self.privacy_mode,
            data={
                "cpu_percent": cpu_percent,
                "memory_percent": memory_percent,
                "memory_used_mb": memory_used_mb,
                "memory_total_mb": memory_total_mb,
                "disk_used_percent": disk_used_percent,
                "process_count": process_count,
                "load_average": load_avg,
            },
            quality={
                "errors": [],
                "partial": any(
                    value == "unknown"
                    for value in (
                        cpu_percent,
                        memory_percent,
                        memory_used_mb,
                        memory_total_mb,
                        disk_used_percent,
                        process_count,
                        load_avg,
                    )
                ),
                "capabilities": {
                    "cpu": cpu_percent != "unknown",
                    "memory": memory_percent != "unknown",
                    "disk": disk_used_percent != "unknown",
                    "process_count": process_count != "unknown",
                    "load_average": load_avg != "unknown",
                },
            },
        )
        #Mantiene timestamp UTC explícito usando el helper común.
        payload["timestamp"] = utc_now_iso()
        return payload

    def publish(self) -> None:
        """publica um snapshot de runtime en el bus"""
        telemetry = self.collect()
        EVENT_BUS.publish("telemetry.runtime", telemetry)
