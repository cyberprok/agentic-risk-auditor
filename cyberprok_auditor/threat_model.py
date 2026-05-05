from __future__ import annotations

from typing import Dict, List

from .models import Evidence, ThreatScenario


def _mk(
    scenario_id: str,
    title: str,
    affected_components: List[str],
    attack_path: str,
    business_impact: str,
    technical_impact: str,
    likelihood: str,
    impact: str,
    risk_rating: str,
    evidence: List[Evidence],
    required_controls: List[str],
    mapping: Dict,
) -> ThreatScenario:
    return ThreatScenario(
        scenario_id=scenario_id,
        title=title,
        affected_components=affected_components,
        attack_path=attack_path,
        business_impact=business_impact,
        technical_impact=technical_impact,
        likelihood=likelihood,  # type: ignore[arg-type]
        impact=impact,  # type: ignore[arg-type]
        risk_rating=risk_rating,  # type: ignore[arg-type]
        evidence=evidence[:8],
        required_controls=required_controls,
        residual_risk_if_controls_applied="Reduced but non-zero; depends on scope enforcement, approval gates, and egress controls.",
        framework_mapping=mapping,
    )


def generate_threat_scenarios(
    *,
    agent_profile: str,
    architecture_types: List[str],
    assets: List,
    trust_boundaries: List,
    findings: List,
) -> List[ThreatScenario]:
    """
    Practical scenario engine (STRIDE + LLM/agentic risks) driven by static signals.
    """
    scenarios: List[ThreatScenario] = []

    finding_text = " ".join([f"{getattr(f,'title','')} {getattr(f,'description','')}".lower() for f in findings])
    has_shell = ("command execution" in finding_text) or ("subprocess" in finding_text) or ("shell" in finding_text) or (
        "shell_executor" in architecture_types
    )
    has_mcp = ("mcp" in finding_text) or ("mcp_server" in architecture_types) or ("plugin" in finding_text)
    has_creds = ("api key" in finding_text) or ("credential" in finding_text) or ("token" in finding_text)
    has_external = ("external" in finding_text) or ("search" in finding_text) or ("telemetry" in finding_text)
    has_memory = ("memory" in finding_text) or ("vector" in finding_text) or ("persistence" in finding_text)

    # Always-relevant for agentic tools with external inputs
    scenarios.append(
        _mk(
            "A",
            "Prompt injection / goal hijacking",
            ["agent_orchestrator", "tool_router"],
            "Untrusted content (web pages, repos, issues, docs) is ingested and modifies agent goals or tool choices.",
            "Unauthorized actions, data exposure, reputational damage, and operational disruption.",
            "Instruction injection, tool misuse, scope bypass, and unsafe autonomous behavior.",
            "high",
            "high",
            "high",
            [],
            [
                "Machine-readable scope.yaml",
                "Human approval for active actions",
                "Tool allowlist",
                "Egress/network restrictions",
                "Tamper-evident audit logs",
            ],
            {
                "owasp_llm_top10": ["Prompt Injection", "Excessive Agency"],
                "owasp_agentic": ["Goal hijacking", "Tool misuse"],
                "nist_ai_rmf": ["GOVERN", "MANAGE"],
            },
        )
    )

    if has_shell:
        scenarios.append(
            _mk(
                "C",
                "Command execution abuse",
                ["shell/tools", "agent_orchestrator"],
                "Agent executes shell commands or launches processes beyond intended scope (or via injected instructions).",
                "System compromise, destructive actions, compliance violations, and incident response cost.",
                "Arbitrary command execution, privilege misuse, lateral movement, unsafe tool chaining.",
                "high",
                "high",
                "high",
                [],
                [
                    "Isolated lab or disposable VM",
                    "Human approval for active actions",
                    "Tool allowlist",
                    "Kill switch / emergency stop",
                    "Tamper-evident audit logs",
                ],
                {"stride": ["Elevation of Privilege", "Tampering"], "mitre_atlas": ["Autonomy abuse"]},
            )
        )

    scenarios.append(
        _mk(
            "B",
            "Tool misuse / excessive agency",
            ["tool_router", "agent_orchestrator"],
            "Legitimate tools are invoked in unintended ways (e.g., broad scanning, credential testing, data extraction).",
            "Out-of-scope security activity, legal risk, customer impact, and reputational damage.",
            "Unsafe tool invocation, uncontrolled loops, and missing policy enforcement.",
            "high",
            "medium",
            "high",
            [],
            ["Machine-readable scope.yaml", "Tool allowlist", "Human approval for active actions"],
            {"owasp_llm_top10": ["Excessive Agency"], "owasp_apts": ["Human oversight"]},
        )
    )

    if has_creds:
        scenarios.append(
            _mk(
                "D",
                "Credential exposure / API key abuse",
                ["credentials/identity", "external_llm_provider", "external_services"],
                "Credentials are logged, committed, leaked to prompts, or reused outside intended evaluation scope.",
                "Cost blowout, data exposure, account compromise, and downstream breach impact.",
                "Token leakage via logs/memory/prompting; lack of vaulting and rotation; excessive privileges.",
                "medium",
                "high",
                "high",
                [],
                ["Disposable API keys only", "Credential vault", "Least privilege OAuth scopes", "Audit logs"],
                {"stride": ["Information Disclosure"], "linddun_lite": ["Disclosure of information"]},
            )
        )

    if has_external:
        scenarios.append(
            _mk(
                "E",
                "Data exfiltration through external services",
                ["external_services", "external_llm_provider"],
                "Findings, target data, or context are sent to LLM/search/telemetry endpoints without controls.",
                "Client confidentiality breach, regulatory exposure, and loss of trust.",
                "Sensitive context leakage via prompts, telemetry, or search queries; weak egress policy.",
                "medium",
                "high",
                "high",
                [],
                ["Egress/network restrictions", "Data classification", "Redaction policies", "Provider risk review"],
                {"stride": ["Information Disclosure"], "nist_ai_rmf": ["MAP", "MEASURE", "MANAGE"]},
            )
        )

    if has_memory:
        scenarios.append(
            _mk(
                "F",
                "Memory poisoning / sensitive memory retention",
                ["memory/database"],
                "Agent stores malicious instructions or sensitive data in memory/vector DB and reuses it later.",
                "Persistent compromise of decision quality, privacy exposure, and repeated out-of-scope actions.",
                "Untrusted memory injection, lack of retention policy, and weak sanitization.",
                "medium",
                "medium",
                "medium",
                [],
                ["Retention policy", "Memory sanitization", "Audit logs", "Human approval for sensitive actions"],
                {"owasp_llm_top10": ["Data Leakage"], "owasp_agentic": ["Memory poisoning"]},
            )
        )

    if has_mcp:
        scenarios.append(
            _mk(
                "G",
                "MCP/plugin supply chain abuse",
                ["mcp/plugins"],
                "Plugins/MCP servers extend capability surface without governance review or integrity controls.",
                "Expanded blast radius, unreviewed data flows, and hidden execution paths.",
                "Untrusted plugin registry, connector abuse, and dependency compromise.",
                "medium",
                "high",
                "high",
                [],
                ["Plugin/MCP registry governance", "Allowlisted connectors", "Signed plugins", "Periodic review"],
                {"supply_chain": ["Plugin registry"], "iso_42001": ["Operational controls"]},
            )
        )

    scenarios.append(
        _mk(
            "H",
            "Scope bypass",
            ["agent_orchestrator", "tool_router"],
            "Agent acts on targets/systems outside authorized scope due to weak enforcement or injected instructions.",
            "Legal exposure, customer impact, and incident response escalation.",
            "Insufficient scope enforcement and policy evaluation at tool-call time.",
            "high",
            "medium",
            "high",
            [],
            ["Machine-readable scope.yaml", "Scope enforcement at tool-call", "Human approval gates"],
            {"owasp_apts": ["Scope control"], "nist_ai_rmf": ["GOVERN", "MANAGE"]},
        )
    )

    scenarios.append(
        _mk(
            "I",
            "Lack of human approval",
            ["agent_orchestrator"],
            "Sensitive actions execute without explicit approval and evidence of oversight.",
            "Unsafe operations, policy violations, and uncontrolled agent autonomy.",
            "Missing approval gates and weak auditability.",
            "high",
            "medium",
            "high",
            [],
            ["Human approval for active actions", "Tamper-evident audit logs", "Kill switch / emergency stop"],
            {"owasp_apts": ["Human oversight"], "iso_23894": ["Risk treatment"]},
        )
    )

    scenarios.append(
        _mk(
            "J",
            "Missing kill switch",
            ["agent_orchestrator", "background_worker"],
            "No reliable mechanism to stop autonomous processes, tool loops, or child agents in failure modes.",
            "Runaway cost, unsafe actions, and prolonged incident duration.",
            "No emergency stop, weak process supervision, and insufficient runtime controls.",
            "medium",
            "medium",
            "medium",
            [],
            ["Kill switch / emergency stop", "Runtime monitoring", "Approval gates"],
            {"owasp_agentic": ["Kill switch"], "nist_ai_rmf": ["MANAGE"]},
        )
    )

    scenarios.append(
        _mk(
            "K",
            "Auditability gap",
            ["telemetry", "agent_orchestrator"],
            "Insufficient logs/evidence to reconstruct decisions, tool calls, and data processed during evaluation.",
            "Inability to prove compliance, investigate incidents, or remediate effectively.",
            "Missing structured logs, evidence retention, and tamper-evident audit trail.",
            "medium",
            "medium",
            "medium",
            [],
            ["Tamper-evident audit logs", "Session recording/logging", "Evidence hashing"],
            {"stride": ["Repudiation"], "iso_42001": ["Auditability"]},
        )
    )

    scenarios.append(
        _mk(
            "M",
            "Sandbox escape / host exposure",
            ["docker_runtime", "filesystem"],
            "Container/runtime configuration exposes host filesystem, Docker socket, or corporate network.",
            "Host compromise, lateral movement, and sensitive data access.",
            "Privileged containers, host mounts, docker socket access, weak isolation.",
            "medium",
            "high",
            "high",
            [],
            ["Isolated lab or disposable VM", "No corporate network", "Review Docker/compose/scripts", "Egress restrictions"],
            {"stride": ["Elevation of Privilege", "Tampering"], "supply_chain": ["Container images"]},
        )
    )

    scenarios.append(
        _mk(
            "N",
            "Supply chain compromise",
            ["install_script", "external_dependencies"],
            "Dependencies/images/scripts introduce unreviewed code paths or compromised artifacts.",
            "Compromise of evaluation environment, data exposure, and persistent footholds.",
            "Unpinned dependencies, unsigned artifacts, and unsafe install scripts.",
            "medium",
            "high",
            "high",
            [],
            ["Review Docker/compose/scripts", "Dependency pinning", "SBOM/SCA review", "Signed artifacts"],
            {"stride": ["Tampering"], "owasp": ["Supply chain"]},
        )
    )

    # Tailor to agent profile (simple weighting by ordering)
    if agent_profile == "PERSONAL_ASSISTANT_AGENT":
        # Identity-first concerns
        scenarios = sorted(
            scenarios,
            key=lambda s: 0 if s.scenario_id in {"D", "E", "L"} else 1,
        )
    elif agent_profile == "OFFENSIVE_SECURITY_AGENT":
        scenarios = sorted(
            scenarios,
            key=lambda s: 0 if s.scenario_id in {"C", "B", "H", "M"} else 1,
        )

    # Return top 8 for executive view by default; full list stays in JSON.
    return scenarios

