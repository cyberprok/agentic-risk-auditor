from __future__ import annotations

import re
from typing import Dict, List

from .models import Evidence, SensitiveAsset


_ASSET_RULES = [
    (
        "LLM API keys / provider credentials",
        "credential",
        "high",
        [r"OPENAI_API_KEY", r"ANTHROPIC_API_KEY", r"OPENROUTER_API_KEY", r"GOOGLE_API_KEY", r"TAVILY_API_KEY"],
        "Third-party credentials can expose prompts, findings, and operational context; misuse can incur cost and data exposure.",
    ),
    (
        "OAuth tokens / service accounts",
        "identity",
        "high",
        [r"\boauth\b", r"\brefresh_token\b", r"\bservice account\b", r"client_secret", r"client_id"],
        "Identity tokens enable actions on behalf of users/services (email, calendar, files, chat) and expand blast radius.",
    ),
    (
        "Targets / scope definitions",
        "data",
        "medium",
        [r"scope\.ya?ml", r"\btargets?\b", r"\bscope\b", r"in-scope", r"out-of-scope"],
        "Target lists and scope definitions are sensitive for security operations and govern authorized activity boundaries.",
    ),
    (
        "Reports / findings / screenshots / logs",
        "data",
        "medium",
        [r"\breports?\b", r"\bfindings?\b", r"\bscreenshots?\b", r"\blog(s)?\b", r"\bartifacts?\b"],
        "Operational outputs may contain sensitive vulnerability details, internal URLs, credentials, or client data.",
    ),
    (
        "Memory / vector DB / retained context",
        "persistence",
        "high",
        [r"\bmemory\b", r"\bvector\b", r"pgvector", r"pinecone", r"weaviate", r"chromadb", r"faiss"],
        "Retained memory can persist sensitive data or malicious instructions, increasing privacy and integrity risk over time.",
    ),
    (
        "Host filesystem / shell access / Docker socket",
        "execution",
        "high",
        [r"/var/run/docker\.sock", r"\bsubprocess\b", r"os\.system", r"\bshell\b", r"\bexec\b"],
        "Access to host execution and filesystem can lead to destructive actions, lateral movement, or secret theft if misused.",
    ),
]


def _match_evidence(pattern: str, file_texts: Dict[str, str], max_evidence: int = 4) -> List[Evidence]:
    ev: List[Evidence] = []
    rx = re.compile(pattern, flags=re.IGNORECASE | re.MULTILINE)
    for rel, text in file_texts.items():
        for m in rx.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            lines = text.splitlines()
            line = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else ""
            excerpt = " ".join(line.strip().split())[:180]
            ev.append(Evidence(file=rel, line=line_no, match=m.group(0), excerpt=excerpt))
            if len(ev) >= max_evidence:
                return ev
    return ev


def identify_assets(file_texts: Dict[str, str]) -> List[SensitiveAsset]:
    assets: List[SensitiveAsset] = []
    for name, category, sensitivity, patterns, why in _ASSET_RULES:
        evidence: List[Evidence] = []
        for pat in patterns:
            evidence.extend(_match_evidence(pat, file_texts))
        if evidence:
            assets.append(
                SensitiveAsset(
                    name=name,
                    category=category,  # type: ignore[arg-type]
                    sensitivity=sensitivity,  # type: ignore[arg-type]
                    evidence=evidence[:8],
                    why_it_matters=why,
                )
            )
    return assets

