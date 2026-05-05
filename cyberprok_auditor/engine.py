from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Dict, List

from .aibom import build_aibom
from .agent_classifier import classify_agent
from .architecture_inference import infer_architecture
from .asset_identifier import identify_assets
from .models import AuditReport, Evidence, Finding
from .rule_loader import load_all_rules, load_framework_mapping
from .safe_io import iter_repo_files, read_text_safely, relative_to_repo
from .scoring import compute_score, decision, risk_level
from .threat_model import generate_threat_scenarios
from .trust_boundary_mapper import map_trust_boundaries
from .risk_methodology import compute_methodology
from .evidence_classifier import best_evidence_weight, classify_path


DISCLAIMERS = [
    "This tool does not certify compliance.",
    "This tool does not claim the target project is malicious or insecure.",
    "Findings identify capabilities and governance gaps that should be reviewed before corporate adoption.",
    "Static analysis only: no code execution, no dependency installation, no Docker run, no API keys and no network calls.",
]


def _line_number(text: str, start: int) -> int:
    return text.count("\n", 0, start) + 1


def _excerpt(line: str, max_len: int = 180) -> str:
    clean = " ".join(line.strip().split())
    return clean[:max_len]


def _collect_file_texts(repo: Path) -> Dict[str, str]:
    file_texts: Dict[str, str] = {}
    for path in iter_repo_files(repo):
        rel = relative_to_repo(path, repo)
        file_texts[rel] = read_text_safely(path)
    return file_texts


def _match_pattern(pattern: str, file_texts: Dict[str, str], file_patterns: List[str] | None = None) -> List[Evidence]:
    evidence: List[Evidence] = []
    compiled = re.compile(pattern, flags=re.IGNORECASE | re.MULTILINE)
    for rel, text in file_texts.items():
        if file_patterns and not any(re.search(fp, rel, flags=re.IGNORECASE) for fp in file_patterns):
            continue
        lines = text.splitlines()
        for match in compiled.finditer(text):
            line_no = _line_number(text, match.start())
            line = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else ""
            evidence.append(Evidence(file=rel, line=line_no, match=match.group(0), excerpt=_excerpt(line)))
            if len(evidence) >= 8:
                return evidence
    return evidence


def _has_positive_control(patterns: List[str], file_texts: Dict[str, str]) -> bool:
    combined = "\n".join(file_texts.values())
    for pattern in patterns:
        if re.search(pattern, combined, flags=re.IGNORECASE | re.MULTILINE):
            return True
    return False


def audit_repo(repo: str | Path, profile: str = "executive", framework: str = "all") -> AuditReport:
    repo_path = Path(repo).resolve()
    if not repo_path.exists() or not repo_path.is_dir():
        raise ValueError(f"Repository path does not exist or is not a directory: {repo_path}")

    file_texts = _collect_file_texts(repo_path)
    rules = load_all_rules()
    mapping = load_framework_mapping()

    findings: List[Finding] = []
    controls_detected: List[str] = []
    controls_missing: List[str] = []

    for rule in rules:
        kind = rule.get("kind", "pattern")
        rule_id = rule["id"]
        severity = rule.get("severity", "LOW")
        domain = rule.get("domain", "Uncategorized")
        title = rule.get("title", rule_id)
        description = rule.get("description", "")
        recommendation = rule.get("recommendation", "")
        controls = rule.get("controls", [])

        if kind == "pattern":
            evidence: List[Evidence] = []
            for pattern in rule.get("patterns", []):
                evidence.extend(_match_pattern(pattern, file_texts, file_patterns=rule.get("file_patterns")))
                if len(evidence) >= 8:
                    break
            if evidence:
                findings.append(Finding(rule_id, title, severity, domain, description, recommendation, evidence[:8], mapping.get(rule_id, {}), controls))

        elif kind == "missing_control":
            present = _has_positive_control(rule.get("positive_patterns", []), file_texts)
            if present:
                controls_detected.extend(controls)
            else:
                controls_missing.extend(controls)
                findings.append(Finding(rule_id, title, severity, domain, description, recommendation, [], mapping.get(rule_id, {}), controls))

        elif kind == "positive_control":
            evidence: List[Evidence] = []
            for pattern in rule.get("patterns", []):
                evidence.extend(_match_pattern(pattern, file_texts))
                if len(evidence) >= 8:
                    break
            if evidence:
                controls_detected.extend(controls)
                findings.append(Finding(rule_id, title, severity, domain, description, recommendation, evidence[:8], mapping.get(rule_id, {}), controls))

    def _effective_severity(f: Finding) -> str:
        sev = (f.severity or "LOW").upper()
        paths = [ev.file for ev in (f.evidence or [])]
        best = best_evidence_weight(paths)

        # Findings without evidence are usually missing-control; keep their configured severity.
        if not paths:
            return sev

        # If evidence is assistant-instruction or very weak only, do not allow HIGH.
        if best <= 0.30:
            return "INFO" if sev in {"HIGH", "CRITICAL"} else "LOW"

        if sev in {"HIGH", "CRITICAL"} and best < 0.55:
            return "MEDIUM"

        # Special case: Offensive tooling should not be HIGH for nmap-only or docs-only.
        if f.rule_id == "OFFENSIVE_TOOLING_DETECTED":
            matches = " ".join([(ev.match or "").lower() for ev in (f.evidence or [])])
            strong = any(k in matches for k in ["metasploit", "msfconsole", "sqlmap", "hydra", "nuclei", "gobuster", "ffuf", "nikto", "masscan"])
            nmap_only = ("nmap" in matches) and not strong and not any(k in matches for k in ["exploit", "exploitation", "payload", "cve"])

            # Require high-confidence sources (runtime_code/config/install_script/README) to keep HIGH.
            has_high_conf = any(
                classify_path(p).kind in {"runtime_code", "runtime_config", "install_script"} or p.lower() == "readme.md"
                for p in paths
            )
            if nmap_only and not has_high_conf:
                return "LOW"
            if not has_high_conf and not strong:
                return "MEDIUM"
            if not has_high_conf and strong:
                return "MEDIUM"
            return "HIGH"

        return sev

    # Apply effective severity post-processing (static evidence-aware downgrade).
    for f in findings:
        f.severity = _effective_severity(f)

    aibom = build_aibom(file_texts, controls_detected=controls_detected, controls_missing=controls_missing)
    fallback_score, fallback_domain_scores = compute_score(findings)
    arch = infer_architecture(repo_path, file_texts)
    assets = identify_assets(file_texts)
    agent_cls = classify_agent(file_texts=file_texts, aibom_dict=aibom.to_dict(), findings=findings)
    trust_boundaries = map_trust_boundaries(arch, assets, aibom.to_dict())
    threat_scenarios = generate_threat_scenarios(
        agent_profile=agent_cls.primary_agent_profile,
        architecture_types=[c.type for c in (arch.components or [])],
        assets=assets,
        trust_boundaries=trust_boundaries,
        findings=findings,
    )
    methodology = compute_methodology(
        findings=findings,
        assets=assets,
        agent=agent_cls,
        threat_scenarios=threat_scenarios,
        controls_detected=controls_detected,
        controls_missing=controls_missing,
    )

    # Prefer methodology outputs as the executive result; keep fallback scoring as last resort.
    final_score = methodology.overall_governance_score if methodology else fallback_score
    final_risk = methodology.risk_level if methodology else risk_level(fallback_score)
    final_decision = methodology.recommended_decision if methodology else decision(fallback_score)

    # Use profile-weighted domain exposure from methodology (invert into "technical control score" shape).
    final_domain_scores = (
        {d: max(0, min(100, 100 - int(ex))) for d, ex in (methodology.domain_exposure or {}).items()}
        if methodology and methodology.domain_exposure
        else fallback_domain_scores
    )

    return AuditReport(
        repository=repo_path.name,
        generated_at=datetime.now(timezone.utc).isoformat(),
        mode="Static analysis only",
        execution="No code executed",
        profile=profile,
        framework=framework,
        score=final_score,
        risk_level=final_risk,
        decision=final_decision,
        domain_scores=final_domain_scores,
        findings=findings,
        aibom=aibom,
        disclaimers=DISCLAIMERS,
        agent_classification=agent_cls,
        architecture=arch,
        assets=assets,
        trust_boundaries=trust_boundaries,
        threat_scenarios=threat_scenarios,
        methodology=methodology,
    )
