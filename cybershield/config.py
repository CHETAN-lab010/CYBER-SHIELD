"""Input validation helpers."""
import math
from .auditor import normalize_url

def validate_timeout(value) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError):
        raise ValueError("Timeout must be numeric.")
    if not math.isfinite(result) or not 0 < result <= 60:
        raise ValueError("Timeout must be greater than 0 and at most 60.")
    return result

def validate_target(value: str) -> str:
    return normalize_url(value)
