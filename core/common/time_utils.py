from __future__ import annotations

from datetime import datetime, timezone


def utc_now_iso() -> str:
    # Retorna fecha/hora UTC con zona horaria explícita para eventos AUREON.
    return datetime.now(timezone.utc).isoformat()
