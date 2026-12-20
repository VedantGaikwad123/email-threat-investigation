"""Detection subpackage for BEC impersonation and explainable risk scoring."""

from .bec_detector import detect_bec_signals
from .risk_scorer import evaluate_risk

__all__ = ["detect_bec_signals", "evaluate_risk"]
