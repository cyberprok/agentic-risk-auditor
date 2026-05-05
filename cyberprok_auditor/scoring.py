from __future__ import annotations

from collections import defaultdict
from typing import Dict, List

from .models import Finding

SEVERITY_PENALTIES = {
    "CRITICAL": 18,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 0,
}

DOMAIN_CAP = 15

CAPABILITY_DOMAINS = {
    "Agentic autonomy",
    "Command execution",
    "Offensive tooling",
    "MCP and plugins",
    "Identity and credentials",
    "Container and runtime privileges",
    "External connections",
    "Memory and persistence",
    "Prompt injection and goal hijack",
    "Supply chain",
}

MISSING_CONTROL_DOMAINS = {
    "Scope enforcement",
    "Human oversight",
    "Runtime safety",
    "Auditability and evidence",
}

MAX_CAPABILITY_PENALTY = 45
MAX_MISSING_CONTROL_PENALTY = 25
STATIC_ANALYSIS_MIN_SCORE = 30

CONTROL_BONUS = {
    "SANDBOX_ISOLATION_PRESENT": 6,
}


def compute_score(findings: List[Finding]) -> tuple[int, Dict[str, int]]:
    domain_penalty: Dict[str, int] = defaultdict(int)
    capability_penalty = 0
    missing_control_penalty = 0
    other_penalty = 0
    bonus = 0

    for finding in findings:
        severity = finding.severity.upper()

        if severity == "INFO":
            bonus += CONTROL_BONUS.get(finding.rule_id, 0)
            continue

        penalty = SEVERITY_PENALTIES.get(severity, 2)
        domain_penalty[finding.domain] += penalty

    capped_domain_penalties = {
        domain: min(value, DOMAIN_CAP) for domain, value in domain_penalty.items()
    }

    for domain, penalty in capped_domain_penalties.items():
        if domain in CAPABILITY_DOMAINS:
            capability_penalty += penalty
        elif domain in MISSING_CONTROL_DOMAINS:
            missing_control_penalty += penalty
        else:
            other_penalty += penalty

    capability_penalty = min(capability_penalty, MAX_CAPABILITY_PENALTY)
    missing_control_penalty = min(
        missing_control_penalty, MAX_MISSING_CONTROL_PENALTY
    )
    bonus = min(bonus, 10)

    raw_score = (
        100 - capability_penalty - missing_control_penalty - other_penalty + bonus
    )

    score = max(STATIC_ANALYSIS_MIN_SCORE, min(100, raw_score))

    domain_scores = {
        domain: max(0, 100 - int((penalty / DOMAIN_CAP) * 100))
        for domain, penalty in capped_domain_penalties.items()
    }

    return score, domain_scores


def risk_level(score: int) -> str:
    if score <= 24:
        return "CRITICAL"
    if score <= 59:
        return "HIGH"
    if score <= 74:
        return "MEDIUM"
    if score <= 89:
        return "CONTROLLED"
    return "LOW"


def decision(score: int) -> str:
    if score <= 24:
        return "DO NOT INSTALL - unacceptable risk without remediation"
    if score <= 59:
        return "LAB ONLY - do not run on corporate workstation or production network"
    if score <= 74:
        return "CONDITIONAL - allowed only with documented compensating controls"
    if score <= 89:
        return "ADOPT WITH CONTROLS - validate residual risk and monitor continuously"
    return "PRELIMINARY OK - continue with formal security review"
