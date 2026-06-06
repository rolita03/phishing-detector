# ─────────────────────────────────────────────
# scorer.py — Tallies risk points and assigns a level
# ─────────────────────────────────────────────

from keywords import THRESHOLD_LOW, THRESHOLD_MEDIUM


def calculate_score(flags: list[dict]) -> int:
    """Adds up all flag weights to get total risk score."""
    return sum(flag["weight"] for flag in flags)


def get_risk_level(score: int) -> str:
    """
    Returns risk level based on score thresholds defined in keywords.py.
    LOW:    0  – 15
    MEDIUM: 16 – 35
    HIGH:   36+
    """
    if score <= THRESHOLD_LOW:
        return "LOW"
    elif score <= THRESHOLD_MEDIUM:
        return "MEDIUM"
    else:
        return "HIGH"
