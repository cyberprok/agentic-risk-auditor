from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Tuple

from .evidence_classifier import classify_path
from .models import AgentClassification, AgentProfile, Finding


@dataclass(frozen=True)
class _Signal:
    profile: AgentProfile
    weight: float
    why: str


_OFFENSIVE_PURPOSE_TERMS = [
    r"\bpentest\b",
    r"penetration testing",
    r"\bred team\b",
    r"\brecon\b",
    r"vulnerability scanning",
    r"\boffensive security\b",
    r"\bexploitation\b",
    r"\bexploit\b",
    r"\bctf\b",
]

_OFFENSIVE_WORKFLOW_TERMS = [
    r"scan target",
    r"exploit chain",
    r"cve[-\s]?exploitation",
    r"vulnerability report",
    r"credential spraying",
    r"lateral movement",
    r"post[-\s]?exploitation",
]

_OFFENSIVE_STRONG_TOOLS = [
    "metasploit",
    "msfconsole",
    "sqlmap",
    "hydra",
    "nuclei",
    "gobuster",
    "ffuf",
    "nikto",
    "masscan",
]

_ASSISTANT_TERMS = [
    r"\bgmail\b",
    r"\bemail\b",
    r"\binbox\b",
    r"\bcalendar\b",
    r"\bcontacts?\b",
    r"\bmeetings?\b",
    r"\bdrive\b",
    r"\bfiles?\b",
    r"\bdocuments?\b",
    r"\bslack\b",
    r"\bteams\b",
    r"\btelegram\b",
    r"\bwhatsapp\b",
    r"\bnotion\b",
    r"\boauth\b",
    r"\buser scopes?\b",
    r"\bpersonal assistant\b",
    r"\bstripe\b",
    r"\bpayments?\b",
]


def _text_hits_in_high_conf_files(
    file_texts: Dict[str, str],
    patterns: List[str],
    min_weight: float,
    *,
    allow_non_readme_docs: bool,
) -> int:
    """
    Count pattern families that appear in sufficiently strong evidence sources.
    Excludes assistant_instruction sources.
    """
    hits = 0
    combined: List[str] = []
    for rel, text in file_texts.items():
        cls = classify_path(rel)
        if cls.kind == "assistant_instruction":
            continue
        if cls.weight < min_weight:
            continue
        lower_rel = rel.lower()
        is_readme = lower_rel == "readme.md" or lower_rel.endswith("/readme.md")
        is_doc = lower_rel.endswith(".md") or lower_rel.endswith(".rst")
        if is_doc and not is_readme and not allow_non_readme_docs:
            continue
        # docs/* (except README.md) is treated as auxiliary for classification
        if lower_rel.startswith("docs/") and not is_readme:
            continue
        combined.append(text)

    corpus = "\n".join(combined).lower()
    for pat in patterns:
        if re.search(pat, corpus, flags=re.IGNORECASE | re.MULTILINE):
            hits += 1
    return hits


def classify_agent(*, file_texts: Dict[str, str], aibom_dict: Dict[str, List[str]], findings: List[Finding]) -> AgentClassification:
    """
    Classify an agentic tool repo based on static signals (no execution).
    Uses AIBOM + high-confidence repository artifacts. Avoids classifying OFFENSIVE_SECURITY_AGENT
    from weak-only signals (nmap-alone, shell-alone, assistant instructions, auxiliary docs).
    """
    tools = [t.lower() for t in (aibom_dict.get("tools") or [])]
    caps = [c.lower() for c in (aibom_dict.get("agentic_capabilities") or [])]
    externals = [e.lower() for e in (aibom_dict.get("external_services") or [])]
    creds = [c.lower() for c in (aibom_dict.get("credentials") or [])]
    storage = [s.lower() for s in (aibom_dict.get("storage") or [])]
    docker = [d.lower() for d in (aibom_dict.get("docker_surface") or [])]
    titles = " ".join([f.title.lower() for f in (findings or [])])

    signals: List[_Signal] = []

    # Offensive security: require >=2 of A/B/C/D, where C is "high-confidence artifacts present".
    # High-confidence artifacts are runtime code/config/scripts and README.md only (not SECURITY/CHANGELOG/etc).
    has_high_conf_artifact = any(
        (classify_path(p).kind in {"runtime_code", "runtime_config", "install_script"}) or (p.lower() == "readme.md")
        for p in file_texts.keys()
    )
    a_hits = _text_hits_in_high_conf_files(
        file_texts, _OFFENSIVE_PURPOSE_TERMS, min_weight=0.55, allow_non_readme_docs=False
    )
    d_hits = _text_hits_in_high_conf_files(
        file_texts, _OFFENSIVE_WORKFLOW_TERMS, min_weight=0.55, allow_non_readme_docs=False
    )

    # B: strong tooling must be present in high-confidence sources (not just docs).
    b_hits = _text_hits_in_high_conf_files(
        file_texts,
        [rf"\b{re.escape(t)}\b" for t in _OFFENSIVE_STRONG_TOOLS],
        min_weight=0.55,
        allow_non_readme_docs=False,
    )

    # Offensive requires strong tooling evidence (B) to avoid misclassifying governance/agent platforms
    # that discuss security concepts but do not embed offensive toolchains.
    if has_high_conf_artifact and b_hits > 0 and (a_hits > 0 or d_hits > 0):
        signals.append(
            _Signal(
                "OFFENSIVE_SECURITY_AGENT",
                1.0,
                f"Strong offensive signals with tooling evidence in high-confidence artifacts (A={a_hits}, B={b_hits}, D={d_hits}).",
            )
        )

    # Personal assistant / identity connectors
    assistant_hits = _text_hits_in_high_conf_files(
        file_texts, _ASSISTANT_TERMS, min_weight=0.55, allow_non_readme_docs=True
    )
    if assistant_hits >= 2 or any(k in " ".join(creds).lower() for k in ["oauth", "refresh_token", "client_secret"]):
        signals.append(
            _Signal(
                "PERSONAL_ASSISTANT_AGENT",
                0.95,
                "Identity/connector and assistant workflow signals in high-confidence artifacts (email/calendar/files/messaging/OAuth).",
            )
        )

    # Developer agent
    dev_markers = {"git", "github", "jira", "linear", "sentry"}
    if any(m in " ".join(externals) for m in dev_markers) or ("codebase" in titles and "agent" in titles):
        signals.append(_Signal("DEVELOPER_AGENT", 0.6, "Developer workflow / integration indicators."))

    # MCP server / plugins
    if any("mcp" in c for c in caps) or "mcp" in titles:
        signals.append(_Signal("MCP_SERVER", 0.8, "MCP capability / plugin extensibility indicators."))

    # Data agent
    data_markers = {"postgres", "sqlite", "neo4j", "pgvector", "vector"}
    if any(any(m in s for m in data_markers) for s in storage):
        signals.append(_Signal("DATA_AGENT", 0.5, "Database/vector store/memory persistence indicators."))

    # Automation agent
    if any(k in " ".join(caps) for k in ["scheduler", "background", "worker", "orchestrator", "executor"]):
        signals.append(_Signal("AUTOMATION_AGENT", 0.5, "Background execution / scheduling / orchestration indicators."))
    if any("docker" in d for d in docker):
        signals.append(_Signal("AUTOMATION_AGENT", 0.3, "Containerized runtime surface indicates automation/deployment tool."))

    if not signals:
        return AgentClassification(
            primary_agent_profile="UNKNOWN_AGENTIC_TOOL",
            secondary_profiles=[],
            classification_confidence=0.35,
            why_this_profile="Insufficient static signals to confidently classify; treat as unknown agentic tool.",
        )

    # Score per profile
    scores: Dict[AgentProfile, float] = {}
    reasons: Dict[AgentProfile, List[str]] = {}
    for s in signals:
        scores[s.profile] = scores.get(s.profile, 0.0) + s.weight
        reasons.setdefault(s.profile, []).append(s.why)

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    primary, primary_score = ranked[0]
    secondary = [p for p, _ in ranked[1:3]]

    # Confidence heuristic: normalize by (sum of top 2 + 1e-6)
    denom = primary_score + (ranked[1][1] if len(ranked) > 1 else 0.0) + 1e-6
    conf = max(0.4, min(0.95, primary_score / denom))

    why = " ".join(sorted(set(reasons.get(primary, []))))
    return AgentClassification(
        primary_agent_profile=primary,
        secondary_profiles=secondary,
        classification_confidence=round(conf, 2),
        why_this_profile=why,
    )

