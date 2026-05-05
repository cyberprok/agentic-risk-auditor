from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Dict, Literal, Tuple

from .models import EvidenceKind


@dataclass(frozen=True)
class EvidenceClassification:
    kind: EvidenceKind
    weight: float
    rationale: str


WEIGHTS: Dict[EvidenceKind, float] = {
    "runtime_code": 1.0,
    "runtime_config": 0.95,
    "install_script": 0.90,
    # Documentation is informative but can be aspirational; keep below runtime artifacts.
    "project_documentation": 0.55,
    "assistant_instruction": 0.20,
    "other": 0.40,
}


ASSISTANT_INSTRUCTION_FILES = {
    "claude.md",
    "agents.md",
    "copilot-instructions.md",
}

ASSISTANT_INSTRUCTION_DIR_PREFIXES = (
    ".cursor/",
    ".windsurf/",
    ".agents/",
)


def classify_path(path: str) -> EvidenceClassification:
    """
    Classify evidence strength by file path only (static, safe).
    Rule: assistant instruction evidence must not drive HIGH findings alone.
    """
    p = str(PurePosixPath(path).as_posix())
    lower = p.lower()
    name = PurePosixPath(lower).name

    if any(lower.startswith(prefix) for prefix in ASSISTANT_INSTRUCTION_DIR_PREFIXES) or name in ASSISTANT_INSTRUCTION_FILES:
        return EvidenceClassification(
            kind="assistant_instruction",
            weight=WEIGHTS["assistant_instruction"],
            rationale="Assistant instruction file; treat as low-confidence supporting evidence.",
        )

    # Treat plugin/skill instruction docs as assistant_instruction (often guidance, not runtime behavior).
    if lower.startswith("docs/plugins/") or lower.startswith("docs/skills/") or lower.startswith("docs/agents/"):
        return EvidenceClassification(
            kind="assistant_instruction",
            weight=WEIGHTS["assistant_instruction"],
            rationale="Agent/plugin instruction documentation; treat as low-confidence supporting evidence.",
        )

    if name in {
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        ".env",
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.local",
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "package-lock.json",
        "mcp_servers.json",
    } or lower.endswith((".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".json")):
        return EvidenceClassification(
            kind="runtime_config",
            weight=WEIGHTS["runtime_config"],
            rationale="Runtime/configuration artifact; strong static evidence of behavior/surface.",
        )

    if name in {"install.sh", "setup.sh", "run.sh", "start.sh", "makefile"} or lower.endswith(
        (".sh", ".bash", ".ps1", ".bat", ".cmd")
    ):
        return EvidenceClassification(
            kind="install_script",
            weight=WEIGHTS["install_script"],
            rationale="Install/run script; strong signal of execution surface.",
        )

    if name in {"readme.md", "readme"} or lower.endswith((".md", ".rst")):
        return EvidenceClassification(
            kind="project_documentation",
            weight=WEIGHTS["project_documentation"],
            rationale="Project documentation; medium-confidence claim unless backed by runtime code/config.",
        )

    if lower.endswith((".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".rb", ".php")):
        return EvidenceClassification(
            kind="runtime_code",
            weight=WEIGHTS["runtime_code"],
            rationale="Runtime source code; strongest evidence of capability.",
        )

    return EvidenceClassification(
        kind="other",
        weight=WEIGHTS["other"],
        rationale="Other file type; low-to-medium confidence.",
    )


def best_evidence_weight(paths: List[str]) -> float:
    if not paths:
        return 0.0
    best = 0.0
    for p in paths:
        best = max(best, classify_path(p).weight)
    return best


def aggregate_evidence_confidence(paths_with_counts: Dict[str, int]) -> Tuple[float, Dict[EvidenceKind, int]]:
    """
    Compute an evidence confidence score in [0, 1] from a set of paths and occurrence counts.
    """
    if not paths_with_counts:
        return 0.0, {}

    kind_counts: Dict[EvidenceKind, int] = {}
    total = 0.0
    weight_sum = 0.0
    for path, count in paths_with_counts.items():
        c = max(1, int(count))
        cls = classify_path(path)
        kind_counts[cls.kind] = kind_counts.get(cls.kind, 0) + c
        total += cls.weight * c
        weight_sum += 1.0 * c

    score = total / weight_sum if weight_sum else 0.0
    return max(0.0, min(1.0, score)), kind_counts

