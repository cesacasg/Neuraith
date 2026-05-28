"""AUREON - TELEMETRÍA DE DISPOSITIVO
Este módulo recolecta señales seguras del dispositivo donde corre AUREON.
Objetivo:
- identificar el entorno de ejecución
- Generar contexto técnico del dispositivo
- Proteger privacidad usando hash
- Publicar el evento "telemetry.device" en el EventBus"""

#Importa locale para obtener idioma/región del sistema
import locale
#Importa os para leer variables de entorno
import os
#]Importa platform para obtener información del sistema operativo
import platform
#Importa socket para obtener el hostname del equipo
import socket
#Importa uuid para obtener un identificador de instalación/dispositivo
import uuid
#Importa tipos para documentar mejor las estructuras de datos
from typing import Any, Dict, Optional
#Importa utilidades comunes de AUREON para evitar duplicar contratos y privacidad.
from core.common.privacy import redact_if_strict, stable_hash
from core.common.signals import clamp01
from core.common.time_utils import utc_now_iso
from core.events.event_schema import build_event_payload
#Importa el bus de eventos global de AUREON
from core.events.event_bus import EVENT_BUS

#Define una estructura estándar para señales de telemetría
def _signal(
    value: Any,
    method: str,
    confidence: float,
    evidence: Optional[Dict[str, Any]] = None,
    limitations: str = "",
) -> Dict[str, Any]:
    #retorna una señal normalizada para que otros módulos la puedan analizar
    return {
        "value": value,
        "method": method,
        "confidence": clamp01(confidence),
        "evidence": evidence or {},
        "limitations": limitations,
    }

#Clase principal encargada de recoletar la telemetría del dispositivo
class DeviceTelemetry:
    """
    Telemetría de dispositivo de AUREON
    Responsabilidad:
    -Recolectar señales del entorno
    -Proteger identificadores sensibles
    -Publicar un evento estructurado en el EventBus
    """
    #Constructor de la clase
    def __init__(self) -> None:
        #Lee un salt opcional desde variables de entorno.
        self._salt = os.environ.get("AUREON_SALT")

        #Lee el modo de privacidad, por defecto es estricto
        self.privacy_mode = os.environ.get("AUREON_PRIVACY_MODE", "strict").lower().strip()

        #Normaliza el modo para evitar valores inesperados.
        if self.privacy_mode not in {"strict", "debug"}:
            self.privacy_mode = "strict"

    def _collect_hostname(self) -> str:
        #Obtiene el hostname local sin publicarlo directamente en modo estricto.
        try:
            return socket.gethostname()
        except Exception:
            return "unknown"

    def _collect_mac_node(self) -> Optional[str]:
        #Obtiene el identificador de red local solo para derivar hashes o debug controlado.
        try:
            return str(uuid.getnode())
        except Exception:
            return None

    def _collect_locale(self) -> Optional[str]:
        #Obtiene idioma/región sin leer datos personales del usuario.
        try:
            loc = locale.getlocale()
            return loc[0] or locale.getencoding()
        except Exception:
            return None

    def collect(self) -> Dict[str, Any]:
        """
        Recolecta telemetría segura del dispositivo.
        En modo estricto no expone hostname ni MAC; solo publica hashes estables.
        """
        hostname = self._collect_hostname()
        mac_node = self._collect_mac_node()

        #Identificador estable del dispositivo derivado de señales locales protegidas.
        device_fingerprint_raw = f"{hostname}:{mac_node or 'no-mac'}"
        device_id = stable_hash(device_fingerprint_raw, salt=self._salt)

        data: Dict[str, Any] = {
            "device_id": device_id,
            "os": _signal(
                value=platform.system(),
                method="platform.system",
                confidence=0.95,
            ),
            "os_version": _signal(
                value=platform.version(),
                method="platform.version",
                confidence=0.90,
            ),
            "machine": _signal(
                value=platform.machine(),
                method="platform.machine",
                confidence=0.90,
            ),
            "python_version": _signal(
                value=platform.python_version(),
                method="platform.python_version",
                confidence=0.95,
            ),
            "locale": _signal(
                value=self._collect_locale(),
                method="locale.getlocale_plus_getencoding",
                confidence=0.70,
                limitations="Puede no estar disponible o depender del sistema operativo.",
            ),
        }

        if self.privacy_mode == "debug":
            #En debug se entrega más contexto técnico, evitando secretos y credenciales.
            data["debug"] = {
                "hostname": hostname,
                "mac_node": mac_node,
                "hostname_hash": stable_hash(hostname, salt=self._salt),
                "mac_node_hash": stable_hash(mac_node, salt=self._salt) if mac_node else None,
            }
        else:
            #redact_if_strict conserva solo hash estable y evita exponer valores directos.
            hostname_redacted = redact_if_strict(hostname, label="hostname")
            mac_node_redacted = redact_if_strict(mac_node, label="mac_node") if mac_node else None

            #En strict solo se publican derivados no reversibles.
            data["identifiers"] = {
                "hostname_hash": hostname_redacted["hash"],
                "mac_node_hash": mac_node_redacted["hash"] if mac_node_redacted else None,
            }

        payload = build_event_payload(
            source="core.telemetry.device",
            event_type="telemetry.device",
            data=data,
            privacy_level=self.privacy_mode,
            quality={
                "errors": [],
                "partial": False,
                "capabilities": {
                    "device_context": True,
                    "privacy_hashing": True,
                    "direct_identifiers": self.privacy_mode == "debug",
                },
            },
        )
        #Mantiene timestamp UTC explícito usando el helper común de tiempo.
        payload["timestamp"] = utc_now_iso()
        return payload

    def publish(self) -> None:
        #Publica la telemetría de dispositivo exclusivamente mediante el Event Bus.
        EVENT_BUS.publish("telemetry.device", self.collect())
