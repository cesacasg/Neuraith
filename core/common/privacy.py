from __future__ import annotations

import hashlib
import os
from typing import Optional


def get_privacy_mode() -> str:
    # Lee el modo de privacidad oficial de AUREON y normaliza valores inválidos.
    privacy_mode = os.environ.get("AUREON_PRIVACY_MODE", "strict").lower().strip()
    if privacy_mode not in {"strict", "debug"}:
        return "strict"
    return privacy_mode


def get_aureon_salt() -> Optional[str]:
    # Lee el salt oficial de AUREON usado para hashing estable.
    return os.environ.get("AUREON_SALT")


def stable_hash(value: object, salt: Optional[str] = None) -> str:
    # Genera hash estable no reversible para proteger identificadores.
    raw = (salt or "") + str(value)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def redact_if_strict(value: object, label: str = "value") -> object:
    # En modo strict reemplaza el valor por un hash etiquetado; en debug retorna el valor original.
    if get_privacy_mode() == "debug":
        return value
    return {
        "redacted": True,
        "label": label,
        "hash": stable_hash(value, salt=get_aureon_salt()),
    }
