from __future__ import annotations

from typing import Any, Dict, Optional

from core.common.privacy import get_privacy_mode
from core.common.time_utils import utc_now_iso


def build_event_payload(
    source: str,
    event_type: str,
    data: Optional[Dict[str, Any]] = None,
    privacy_level: Optional[str] = None,
    quality: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    # Construye el contrato estándar recomendado para eventos internos de AUREON.
    return {
        "timestamp": utc_now_iso(),
        "source": source,
        "event_type": event_type,
        "privacy_level": privacy_level or get_privacy_mode(),
        "data": data or {},
        "quality": quality or {
            "errors": [],
            "partial": False,
            "capabilities": {},
        },
    }
