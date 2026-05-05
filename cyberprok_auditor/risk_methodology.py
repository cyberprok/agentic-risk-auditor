from __future__ import annotations

from collections import defaultdict
from typing import Dict, List

from .evidence_classifier import classify_path
from .models import (
    AgentClassification,
    Finding,
    RiskMethodologyResult,
    SensitiveAsset,
    ThreatScenario,
)


METHODOLOGY_SUMMARY_TEXT = (
    "This score is not a generic vulnerability score. It is a profile-weighted agentic governance signal "
    "calculated from detected capabilities, evidence confidence, sensitive assets, missing controls and inferred architecture."
)


def _evidence_confidence_from_findings(findings: List[Finding]) -> float:
    """
    Evidence confidence in [0,1]. Assistant instruction evidence cannot dominate.
    """
    weights: List[float] = []
    for f in findings:
        if not f.evidence:
            continue
        # take the strongest evidence file in each finding
        best = 0.0
        for ev in f.evidence:
            best = max(best, classify_path(ev.file).weight)
        weights.append(best)
    if not weights:
        return 0.35
    # average but clamp to avoid overconfidence from few hits
    avg = sum(weights) / len(weights)
    return max(0.2, min(0.95, avg))


def _asset_sensitivity_factor(assets: List[SensitiveAsset]) -> float:
    if not assets:
        return 0.8
    score = 0.0
    for a in assets:
        if a.sensitivity == "high":
            score += 1.0
        elif a.sensitivity == "medium":
            score += 0.6
        else:
            score += 0.3
    # normalize to [0.8..1.4]
    norm = min(1.0, score / max(1.0, len(assets)))
    return 0.8 + 0.6 * norm


def _agent_profile_weight(agent: AgentClassification | None) -> float:
    if not agent:
        return 1.0
    primary = agent.primary_agent_profile
    return {
        "OFFENSIVE_SECURITY_AGENT": 1.25,
        "PERSONAL_ASSISTANT_AGENT": 1.20,
        "MCP_SERVER": 1.15,
        "AUTOMATION_AGENT": 1.10,
        "DATA_AGENT": 1.05,
        "DEVELOPER_AGENT": 1.00,
        "UNKNOWN_AGENTIC_TOOL": 1.00,
    }.get(primary, 1.0)


def _control_gap_factor(findings: List[Finding]) -> float:
    missing = [f for f in findings if "missing" in (f.rule_id or "").lower() or "missing" in (f.title or "").lower()]
    if not missing:
        return 0.95
    # 1.0..1.35
    return min(1.35, 1.0 + 0.05 * min(7, len(missing)))


def _capability_exposure_from_findings(findings: List[Finding]) -> float:
    """
    Rough capability exposure: scale with significant capability findings but capped.
    """
    sev_weight = {"CRITICAL": 1.0, "HIGH": 0.7, "MEDIUM": 0.4, "LOW": 0.2, "INFO": 0.0}
    total = 0.0
    for f in findings:
        total += sev_weight.get((f.severity or "").upper(), 0.2)
    # map to [0.6..1.4]
    x = min(1.0, total / 10.0)
    return 0.6 + 0.8 * x


def _risk_level_from_score(score: int) -> str:
    if score <= 24:
        return "CRITICAL"
    if score <= 59:
        return "HIGH"
    if score <= 74:
        return "MEDIUM"
    if score <= 89:
        return "CONTROLLED"
    return "LOW"


def _decision_from_score(score: int) -> str:
    if score <= 24:
        return "DO NOT INSTALL - unacceptable risk without remediation"
    if score <= 59:
        return "LAB ONLY - do not run on corporate workstation or production network"
    if score <= 74:
        return "CONDITIONAL - allowed only with documented compensating controls"
    if score <= 89:
        return "ADOPT WITH CONTROLS - validate residual risk and monitor continuously"
    return "PRELIMINARY OK - continue with formal security review"


_PROFILE_DOMAIN_WEIGHTS: Dict[str, Dict[str, float]] = {
    "OFFENSIVE_SECURITY_AGENT": {
        "Offensive tooling": 1.25,
        "Command execution": 1.15,
        "Scope enforcement": 1.10,
        "Runtime safety": 1.10,
        "Container and runtime privileges": 1.10,
        "Auditability and evidence": 1.05,
        "Identity and credentials": 0.95,
        "External connections": 0.95,
        "Memory and persistence": 0.90,
    },
    "PERSONAL_ASSISTANT_AGENT": {
        "Identity and credentials": 1.25,
        "External connections": 1.20,
        "Memory and persistence": 1.10,
        "Human oversight": 1.15,
        "Auditability and evidence": 1.10,
        "Runtime safety": 1.00,
        "Offensive tooling": 0.60,
        "Command execution": 0.85,
        "MCP and plugins": 0.95,
    },
    "AUTOMATION_AGENT": {
        "Agentic autonomy": 1.15,
        "Command execution": 1.05,
        "Runtime safety": 1.10,
        "Auditability and evidence": 1.05,
        "Human oversight": 1.05,
        "External connections": 1.00,
        "Identity and credentials": 1.00,
    },
}


def _severity_points(sev: str) -> float:
    sev = (sev or "").upper()
    return {"CRITICAL": 38.0, "HIGH": 28.0, "MEDIUM": 16.0, "LOW": 6.0, "INFO": 0.0}.get(sev, 6.0)


def compute_methodology(
    *,
    findings: List[Finding],
    assets: List[SensitiveAsset],
    agent: AgentClassification | None,
    threat_scenarios: List[ThreatScenario],
    controls_detected: List[str],
    controls_missing: List[str],
) -> RiskMethodologyResult:
    """
    v0.2 methodology: profile-weighted agentic governance score.
    Uses evidence strength, sensitive assets, missing controls, and scenario pressure.
    """
    evidence_confidence = _evidence_confidence_from_findings(findings)

    # Domain exposure (0..100) from findings + missing controls + assets.
    domain_exposure: Dict[str, float] = defaultdict(float)
    for f in findings:
        pts = _severity_points(f.severity)
        if not f.domain:
            continue
        if f.evidence:
            best = max(classify_path(ev.file).weight for ev in f.evidence)
        else:
            # missing-control findings: treat as medium-confidence governance gap
            best = 0.7
        domain_exposure[f.domain] += pts * best

    # Assets amplify exposure in relevant domains.
    for a in assets or []:
        bump = 0.0
        if a.sensitivity == "high":
            bump = 18.0
        elif a.sensitivity == "medium":
            bump = 10.0
        else:
            bump = 5.0
        if a.category in {"identity", "credential"}:
            domain_exposure["Identity and credentials"] += bump
        elif a.category in {"persistence"}:
            domain_exposure["Memory and persistence"] += bump
        elif a.category in {"execution"}:
            domain_exposure["Command execution"] += bump
            domain_exposure["Runtime safety"] += bump * 0.6
        elif a.category in {"network"}:
            domain_exposure["External connections"] += bump

    # Threat scenarios add pressure to domains (coarse mapping).
    for s in threat_scenarios or []:
        rr = (s.risk_rating or "medium").lower()
        add = {"critical": 16.0, "high": 12.0, "medium": 7.0, "low": 3.0}.get(rr, 7.0)
        title = (s.title or "").lower()
        if "credential" in title or "identity" in title or "oauth" in title:
            domain_exposure["Identity and credentials"] += add
        if "exfiltration" in title or "external" in title:
            domain_exposure["External connections"] += add
        if "command execution" in title:
            domain_exposure["Command execution"] += add
        if "scope" in title:
            domain_exposure["Scope enforcement"] += add
        if "kill switch" in title or "runtime" in title or "sandbox" in title:
            domain_exposure["Runtime safety"] += add
        if "auditability" in title or "audit" in title:
            domain_exposure["Auditability and evidence"] += add
        if "mcp" in title or "plugin" in title:
            domain_exposure["MCP and plugins"] += add
        if "memory" in title:
            domain_exposure["Memory and persistence"] += add

    # Normalize each domain to 0..100 via a soft cap.
    norm_domain_exposure: Dict[str, int] = {}
    for d, v in domain_exposure.items():
        # 0..~140 -> 0..100
        pct = int(max(0.0, min(100.0, (v / 120.0) * 100.0)))
        norm_domain_exposure[d] = pct

    primary = agent.primary_agent_profile if agent else "UNKNOWN_AGENTIC_TOOL"
    weights = _PROFILE_DOMAIN_WEIGHTS.get(primary, {})

    # Weighted overall exposure; include any observed domains with default weight=1.0
    numer = 0.0
    denom = 0.0
    for d, ex in norm_domain_exposure.items():
        w = float(weights.get(d, 1.0))
        numer += ex * w
        denom += w
    overall_exposure = (numer / denom) if denom else 0.0

    # Control credit: detected controls offset exposure; missing controls increase it.
    control_credit = min(12.0, 2.0 + 1.2 * len(set(controls_detected or [])))
    control_penalty = min(18.0, 3.0 + 1.6 * len(set(controls_missing or [])))

    # Evidence confidence modulates how aggressively we act on exposure.
    # Low-confidence repos (mostly docs/instructions) should not be scored as harshly.
    confidence_factor = 0.75 + 0.5 * evidence_confidence  # 0.85..1.225

    adjusted_exposure = max(0.0, min(100.0, (overall_exposure + control_penalty) * confidence_factor - control_credit))

    # Convert exposure -> governance score; keep static-analysis floor.
    score = int(max(30, min(100, round(100.0 - adjusted_exposure))))

    # Confidence level (reporting)
    if evidence_confidence >= 0.8:
        conf_level = "high"
    elif evidence_confidence >= 0.55:
        conf_level = "medium"
    else:
        conf_level = "low"

    # Top risk drivers: scenario titles first, then missing controls phrased as drivers.
    drivers: List[str] = []
    by_rating = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for s in sorted(threat_scenarios or [], key=lambda x: by_rating.get(x.risk_rating, 9))[:6]:
        if s.title and s.title not in drivers:
            drivers.append(s.title)
    for f in findings:
        if "missing" in (f.rule_id or "").lower() and f.title not in drivers:
            drivers.append(f.title)
        if len(drivers) >= 7:
            break

    return RiskMethodologyResult(
        overall_governance_score=score,
        risk_level=_risk_level_from_score(score),
        recommended_decision=_decision_from_score(score),
        top_risk_drivers=drivers[:7],
        domain_exposure=norm_domain_exposure,
        confidence_level=conf_level,  # type: ignore[arg-type]
        methodology_summary=METHODOLOGY_SUMMARY_TEXT,
    )

