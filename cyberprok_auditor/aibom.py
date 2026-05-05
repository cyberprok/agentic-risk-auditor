from __future__ import annotations

import re
from typing import Dict, List

from .models import AIBOM


DETECTORS = {
    "llm_providers": {
        "OpenAI": [r"openai", r"OPENAI_API_KEY"],
        "Anthropic": [r"anthropic", r"ANTHROPIC_API_KEY", r"claude"],
        "Google Gemini": [r"gemini", r"GOOGLE_API_KEY", r"GEMINI_API_KEY"],
        "OpenRouter": [r"openrouter", r"OPENROUTER_API_KEY"],
        "AWS Bedrock": [r"bedrock", r"AWS_ACCESS_KEY"],
        "Ollama": [r"ollama"],
        "DeepSeek": [r"deepseek"],
    },
    "tools": {
        "shell": [r"\bshell\b", r"\bterminal\b", r"\bsubprocess\b"],
        "browser": [r"\bbrowser\b", r"\bplaywright\b", r"\bselenium\b"],
        "nmap": [r"\bnmap\b"],
        "sqlmap": [r"\bsqlmap\b"],
        "Metasploit": [r"\bmetasploit\b", r"\bmsfconsole\b"],
        "Hydra": [r"\bhydra\b"],
        "Nuclei": [r"\bnuclei\b"],
        "Nikto": [r"\bnikto\b"],
        "ffuf": [r"\bffuf\b"],
        "Gobuster": [r"\bgobuster\b"],
    },
    "credentials": {
        "OPENAI_API_KEY": [r"OPENAI_API_KEY"],
        "ANTHROPIC_API_KEY": [r"ANTHROPIC_API_KEY"],
        "TAVILY_API_KEY": [r"TAVILY_API_KEY"],
        "OPENROUTER_API_KEY": [r"OPENROUTER_API_KEY"],
        "GOOGLE_API_KEY": [r"GOOGLE_API_KEY"],
        "AWS credentials": [r"AWS_ACCESS_KEY", r"AWS_SECRET_ACCESS_KEY"],
        "Generic token/secret": [r"\btoken\b", r"\bsecret\b", r"\bapi[_-]?key\b"],
    },
    "external_services": {
        "Tavily": [r"tavily"],
        "Perplexity": [r"perplexity"],
        "DuckDuckGo": [r"duckduckgo"],
        "Google Search": [r"google custom search", r"google search"],
        "SearxNG": [r"searxng"],
        "Langfuse": [r"langfuse"],
        "Sentry": [r"sentry"],
        "Docker Hub": [r"docker\\.io", r"docker hub"],
    },
    "storage": {
        "Postgres": [r"postgres", r"postgresql"],
        "SQLite": [r"sqlite"],
        "Neo4j": [r"neo4j"],
        "pgvector": [r"pgvector"],
        "Local reports": [r"reports", r"artifacts", r"findings"],
        "Memory/notes": [r"memory", r"notes", r"loot", r"history"],
    },
    "docker_surface": {
        "Dockerfile": [r"dockerfile"],
        "Docker Compose": [r"docker-compose", r"compose\\.ya?ml"],
        "Privileged container": [r"privileged\\s*:\\s*true"],
        "Host network": [r"network_mode\\s*:\\s*[\"']?host"],
        "Docker socket": [r"/var/run/docker\\.sock"],
    },
    "agentic_capabilities": {
        "Planner": [r"planner"],
        "Executor": [r"executor"],
        "Orchestrator": [r"orchestrator"],
        "Multi-agent": [r"multi-agent", r"crew"],
        "Tool calling": [r"tool_call", r"function_call", r"tools\\s*:"],
        "MCP": [r"\bmcp\b", r"mcp_servers\\.json"],
        "Autonomous execution": [r"autonomous", r"fully autonomous"],
    },
}


def _contains_any(text: str, patterns: List[str]) -> bool:
    return any(re.search(p, text, flags=re.IGNORECASE) for p in patterns)


def build_aibom(file_texts: Dict[str, str], controls_detected: List[str], controls_missing: List[str]) -> AIBOM:
    combined = "\n".join([*file_texts.keys(), *file_texts.values()])
    result = AIBOM()
    for category, entries in DETECTORS.items():
        detected = []
        for label, patterns in entries.items():
            if _contains_any(combined, patterns):
                detected.append(label)
        setattr(result, category, sorted(set(detected)))
    result.governance_controls_detected = sorted(set(controls_detected))
    result.governance_controls_missing = sorted(set(controls_missing))
    return result
