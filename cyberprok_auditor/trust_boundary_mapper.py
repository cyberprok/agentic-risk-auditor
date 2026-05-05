from __future__ import annotations

from typing import Dict, List

from .models import Evidence, InferredArchitecture, TrustBoundary


def map_trust_boundaries(
    architecture: InferredArchitecture,
    assets: List,
    aibom_dict: Dict[str, List[str]],
) -> List[TrustBoundary]:
    """
    Infer trust boundaries from inferred components + AIBOM categories.
    Output is heuristic and must be communicated as inferred relationships.
    """
    boundaries: List[TrustBoundary] = []

    comps = {c.type for c in (architecture.components or [])}
    externals = aibom_dict.get("external_services") or []
    llms = aibom_dict.get("llm_providers") or []
    tools = aibom_dict.get("tools") or []
    creds = aibom_dict.get("credentials") or []
    storage = aibom_dict.get("storage") or []

    # user -> agent boundary always exists for agentic tools
    boundaries.append(
        TrustBoundary(
            from_component="user/operator",
            to_component="agent_orchestrator",
            boundary_type="human_to_system",  # type: ignore[arg-type]
            risk="goal misalignment / unsafe instructions / lack of approval gates",
            evidence=[],
        )
    )

    if llms:
        boundaries.append(
            TrustBoundary(
                from_component="agent_orchestrator",
                to_component="external_llm_provider",
                boundary_type="external_service",  # type: ignore[arg-type]
                risk="data exposure / instruction leakage / provider dependency",
                evidence=[],
            )
        )

    if externals:
        boundaries.append(
            TrustBoundary(
                from_component="agent_orchestrator",
                to_component="external_services",
                boundary_type="external_service",  # type: ignore[arg-type]
                risk="data exfiltration / uncontrolled egress / third-party dependency",
                evidence=[],
            )
        )

    if any(t.lower() in {"shell", "metasploit", "nmap", "sqlmap"} for t in tools) or "shell_executor" in comps:
        boundaries.append(
            TrustBoundary(
                from_component="agent_orchestrator",
                to_component="shell/tools",
                boundary_type="runtime",  # type: ignore[arg-type]
                risk="command execution abuse / destructive actions / scope bypass",
                evidence=[],
            )
        )

    if "mcp_server" in comps or any("mcp" in c.lower() for c in (aibom_dict.get("agentic_capabilities") or [])):
        boundaries.append(
            TrustBoundary(
                from_component="agent_orchestrator",
                to_component="mcp/plugins",
                boundary_type="plugin",  # type: ignore[arg-type]
                risk="supply chain expansion / unreviewed capability extension",
                evidence=[],
            )
        )

    if storage:
        boundaries.append(
            TrustBoundary(
                from_component="agent_orchestrator",
                to_component="memory/database",
                boundary_type="data_store",  # type: ignore[arg-type]
                risk="sensitive retention / memory poisoning / privacy and integrity risk",
                evidence=[],
            )
        )

    if creds:
        boundaries.append(
            TrustBoundary(
                from_component="agent_orchestrator",
                to_component="credentials/identity",
                boundary_type="connector",  # type: ignore[arg-type]
                risk="credential abuse / privilege misuse / token leakage",
                evidence=[],
            )
        )

    return boundaries

