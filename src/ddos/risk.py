"""Risk scoring and the controlled mitigation decision.

A model probability becomes:
  - a class label (BENIGN / SUSPICIOUS / DDoS),
  - a 0-100 risk score,
  - a recommended action (MONITOR / RATE_LIMIT / BLOCK).

The mitigation step here only *decides and logs*. Actually touching a firewall is
deliberately out of this function so the demo stays controlled and authorised.
"""

from __future__ import annotations

from dataclasses import dataclass

from .config import RiskConfig


@dataclass
class RiskAssessment:
    probability: float      # 0-1 from the model
    risk_score: int         # 0-100
    classification: str     # BENIGN | SUSPICIOUS | DDoS
    recommended_action: str  # MONITOR | RATE_LIMIT | BLOCK
    confidence: float       # 0-1, distance of prob from the 0.5 decision line


def assess(probability: float, cfg: RiskConfig) -> RiskAssessment:
    probability = float(max(0.0, min(1.0, probability)))
    risk_score = round(probability * 100)

    if probability >= cfg.attack_threshold:
        classification = "DDoS"
    elif probability >= cfg.suspicious_threshold:
        classification = "SUSPICIOUS"
    else:
        classification = "BENIGN"

    if probability >= cfg.mitigate_threshold:
        action = "BLOCK"
    elif probability >= cfg.suspicious_threshold:
        action = "RATE_LIMIT"
    else:
        action = "MONITOR"

    # Confidence: how far from the undecided middle (0.5), rescaled to 0-1.
    confidence = abs(probability - 0.5) * 2.0

    return RiskAssessment(
        probability=probability,
        risk_score=risk_score,
        classification=classification,
        recommended_action=action,
        confidence=round(confidence, 3),
    )
