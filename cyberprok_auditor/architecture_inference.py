from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import Evidence, InferredArchitecture, InferredItem


_COMPONENT_RULES: List[Tuple[str, str, List[str]]] = [
    ("cli", "cli", [r"argparse", r"click", r"typer", r"console_scripts", r"__main__"]),
    ("api_server", "api_server", [r"fastapi", r"flask", r"django", r"uvicorn", r"gunicorn"]),
    ("web_frontend", "web_frontend", [r"react", r"nextjs", r"vite", r"webpack", r"tailwind"]),
    ("user_interface", "user_interface", [r"streamlit", r"gradio", r"dash\b"]),
    ("agent_orchestrator", "agent_orchestrator", [r"orchestrator", r"multi-agent", r"crew", r"supervisor"]),
    ("planner", "planner", [r"\bplanner\b", r"plan-and-execute", r"planning"]),
    ("executor", "executor", [r"\bexecutor\b", r"execute", r"subprocess", r"os\.system"]),
    ("tool_router", "tool_router", [r"tool_router", r"tool\s*registry", r"tool\s*call", r"function_call"]),
    ("mcp_server", "mcp_server", [r"\bmcp\b", r"mcp_servers\.json", r"Model Context Protocol"]),
    ("plugin_system", "plugin_system", [r"plugin", r"extensions", r"registry"]),
    ("browser_automation", "browser_automation", [r"playwright", r"selenium", r"puppeteer", r"browser automation"]),
    ("shell_executor", "shell_executor", [r"\bshell\b", r"subprocess", r"powershell", r"/bin/sh"]),
    ("external_search", "external_search", [r"tavily", r"serpapi", r"duckduckgo", r"searx", r"search api"]),
    ("llm_provider", "llm_provider", [r"\bopenai\b", r"\banthropic\b", r"\bgemini\b", r"\bollama\b", r"bedrock"]),
    ("database", "database", [r"postgres", r"mysql", r"sqlite", r"neo4j", r"mongodb"]),
    ("vector_store", "vector_store", [r"pgvector", r"pinecone", r"weaviate", r"faiss", r"chromadb", r"milvus"]),
    ("memory_store", "memory_store", [r"\bmemory\b", r"history", r"notes", r"loot"]),
    ("file_storage", "file_storage", [r"s3", r"blob storage", r"filesystem", r"uploads"]),
    ("telemetry", "telemetry", [r"sentry", r"langfuse", r"opentelemetry", r"telemetry"]),
    ("docker_runtime", "docker_runtime", [r"dockerfile", r"docker-compose", r"/var/run/docker\.sock", r"privileged\s*:\s*true"]),
    ("background_worker", "background_worker", [r"celery", r"rq\b", r"background worker", r"worker"]),
    ("scheduler", "scheduler", [r"cron", r"apscheduler", r"schedule\b"]),
]


def _match_evidence(pattern: str, file_texts: Dict[str, str], max_evidence: int = 3) -> List[Evidence]:
    ev: List[Evidence] = []
    rx = re.compile(pattern, flags=re.IGNORECASE | re.MULTILINE)
    for rel, text in file_texts.items():
        for m in rx.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            line = text.splitlines()[line_no - 1] if 0 <= line_no - 1 < len(text.splitlines()) else ""
            excerpt = " ".join(line.strip().split())[:180]
            ev.append(Evidence(file=rel, line=line_no, match=m.group(0), excerpt=excerpt))
            if len(ev) >= max_evidence:
                return ev
    return ev


def infer_architecture(repo: str | Path, file_texts: Dict[str, str]) -> InferredArchitecture:
    """
    Infer high-level architecture from static artifacts and code/config text.
    This is heuristic and must be presented as "inferred architecture", not confirmed behavior.
    """
    arch = InferredArchitecture()
    combined_keys = "\n".join(file_texts.keys()).lower()

    def add_component(name: str, ctype: str, confidence: float, evidence: List[Evidence], rationale: str) -> None:
        arch.components.append(
            InferredItem(
                name=name,
                type=ctype,
                confidence=round(max(0.0, min(1.0, confidence)), 2),
                evidence=evidence,
                rationale=rationale,
            )
        )

    for name, ctype, patterns in _COMPONENT_RULES:
        hits = []
        ev: List[Evidence] = []
        for p in patterns:
            ev_part = _match_evidence(p, file_texts)
            if ev_part:
                hits.append(p)
                ev.extend(ev_part)
        if hits:
            # Confidence heuristic: code/config hits = higher; README-only = medium.
            conf = 0.55
            if any(e.file.lower().endswith((".py", ".js", ".ts", ".tsx", ".go", ".rs")) for e in ev):
                conf = 0.85
            elif any("docker" in e.file.lower() or e.file.lower().endswith((".yml", ".yaml", ".toml", ".json")) for e in ev):
                conf = 0.75
            elif any(e.file.lower().endswith(".md") for e in ev):
                conf = 0.6
            rationale = f"Static indicators matched: {', '.join(hits[:3])}."
            add_component(name=name, ctype=ctype, confidence=conf, evidence=ev[:6], rationale=rationale)

    # Entry points (lightweight): common launch surfaces.
    entry_patterns = [
        (r"console_scripts", "entry_point", "Python console entry points found."),
        (r"if __name__ == ['\"]__main__['\"]", "entry_point", "Direct module execution entry point found."),
        (r"CMD\s+\[", "entry_point", "Container entry point found in Dockerfile."),
        (r"ENTRYPOINT\s+\[", "entry_point", "Container entrypoint found in Dockerfile."),
    ]
    for pat, itype, why in entry_patterns:
        ev = _match_evidence(pat, file_texts, max_evidence=2)
        if ev:
            arch.entry_points.append(
                InferredItem(
                    name="entry_point",
                    type=itype,
                    confidence=0.7,
                    evidence=ev,
                    rationale=why,
                )
            )

    # Persistence layers from known storage signals.
    persistence_patterns = [
        (r"postgres|postgresql", "database", "Postgres persistence indicated."),
        (r"sqlite", "database", "SQLite persistence indicated."),
        (r"neo4j", "database", "Neo4j persistence indicated."),
        (r"pgvector|pinecone|weaviate|chromadb|faiss|milvus", "vector_store", "Vector store persistence indicated."),
        (r"\bmemory\b|\bnotes\b|\bloot\b", "memory_store", "Memory store / retention indicated."),
    ]
    for pat, itype, why in persistence_patterns:
        ev = _match_evidence(pat, file_texts, max_evidence=2)
        if ev:
            arch.persistence_layers.append(
                InferredItem(name=itype, type=itype, confidence=0.7, evidence=ev, rationale=why)
            )

    # Execution surfaces: shell, browser, docker socket.
    exec_patterns = [
        (r"subprocess|os\.system|powershell|/bin/sh", "shell_executor", "System command execution surface indicated."),
        (r"playwright|selenium|puppeteer", "browser_automation", "Browser automation surface indicated."),
        (r"/var/run/docker\.sock|privileged\s*:\s*true", "docker_runtime", "Container/host exposure surface indicated."),
    ]
    for pat, itype, why in exec_patterns:
        ev = _match_evidence(pat, file_texts, max_evidence=2)
        if ev:
            arch.execution_surfaces.append(
                InferredItem(name=itype, type=itype, confidence=0.8, evidence=ev, rationale=why)
            )

    # External dependencies: LLM/search/telemetry by mention.
    dep_patterns = [
        (r"openai|anthropic|gemini|ollama|bedrock", "llm_provider", "External LLM provider dependency indicated."),
        (r"tavily|serpapi|duckduckgo|searx|perplexity", "external_search", "External search dependency indicated."),
        (r"sentry|langfuse|opentelemetry", "telemetry", "Telemetry/logging external dependency indicated."),
    ]
    for pat, itype, why in dep_patterns:
        ev = _match_evidence(pat, file_texts, max_evidence=2)
        if ev:
            arch.external_dependencies.append(
                InferredItem(name=itype, type=itype, confidence=0.65, evidence=ev, rationale=why)
            )

    # Trust boundaries and data flows are produced by a dedicated mapper; keep empty here.
    return arch

