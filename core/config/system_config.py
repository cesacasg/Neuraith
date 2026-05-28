"""
system_config.py
configuracion central del sistema AUREON
define como se comporta el sistema segun el entorno

"""

from dataclasses import dataclass, field
from datetime import datetime, timezone

@dataclass
class SystemConfig:
    system_name: str = "AUREON"
    environment: str = "DEV"
    debug: bool = True
    version: str = "0.1.0"
    boot_time: str = datetime.now(timezone.utc).isoformat()
    boot_layers: list[str] = field(default_factory=lambda: ["cognitive_grid", "reflex_layer"])

def load_system_config() -> SystemConfig:
    """carga la configuracion del sistema. en el futuro esto podra leer variables de entorno o archivos extrenos"""
    return SystemConfig()

SYSTEM_CONFIG = load_system_config()
"""SystemConfig es el estado de identidad del sisiema
environment permite saber donde corre AUREON
boot_time marca cuándo nació esta instancia
load_system_config es el ounto oficial de entrada a la configuracion
"""
