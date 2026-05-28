from __future__ import annotations

from typing import Any


def clamp01(value: float) -> float:
    # Limita cualquier valor numérico al rango estándar 0.0 a 1.0.
    return float(max(0.0, min(1.0, value)))


def safe_float(value: Any, default: float = 0.0) -> float:
    # Convierte valores a float sin romper el flujo si vienen incompletos o corruptos.
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def band(value: Any) -> str:
    # Convierte una señal numérica en banda abstracta para memoria y análisis.
    numeric = clamp01(safe_float(value, default=0.0))
    if numeric < 0.30:
        return "low"
    if numeric < 0.70:
        return "medium"
    return "high"
