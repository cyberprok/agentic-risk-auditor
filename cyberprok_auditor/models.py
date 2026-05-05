from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Literal, Optional


@dataclass
class Evidence:
    file: str
    line: int
    match: str
    excerpt: str


EvidenceKind = Literal[
    "runtime_code",
    "runtime_config",
    "install_script",
    "project_documentation",
    "assistant_instruction",
    "other",
]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    domain: str
    description: str
    recommendation: str
    evidence: List[Evidence] = field(default_factory=list)
    mappings: Dict[str, Any] = field(default_factory=dict)
    controls: List[str] = field(default_factory=list)


ConfidenceLevel = Literal["high", "medium", "low"]


@dataclass
class InferredItem:
    name: str
    type: str
    confidence: float
    evidence: List[Evidence] = field(default_factory=list)
    rationale: str = ""


@dataclass
class InferredArchitecture:
    components: List[InferredItem] = field(default_factory=list)
    data_flows: List[InferredItem] = field(default_factory=list)
    trust_boundaries: List[InferredItem] = field(default_factory=list)
    entry_points: List[InferredItem] = field(default_factory=list)
    external_dependencies: List[InferredItem] = field(default_factory=list)
    persistence_layers: List[InferredItem] = field(default_factory=list)
    execution_surfaces: List[InferredItem] = field(default_factory=list)


AssetCategory = Literal[
    "credential",
    "data",
    "identity",
    "execution",
    "persistence",
    "network",
]


Sensitivity = Literal["high", "medium", "low"]


@dataclass
class SensitiveAsset:
    name: str
    category: AssetCategory
    sensitivity: Sensitivity
    evidence: List[Evidence] = field(default_factory=list)
    why_it_matters: str = ""


BoundaryType = Literal[
    "human_to_system",
    "external_service",
    "connector",
    "plugin",
    "filesystem",
    "network",
    "data_store",
    "runtime",
    "unknown",
]


@dataclass
class TrustBoundary:
    from_component: str
    to_component: str
    boundary_type: BoundaryType
    risk: str
    evidence: List[Evidence] = field(default_factory=list)


Likelihood = Literal["low", "medium", "high"]
Impact = Literal["low", "medium", "high"]
RiskRating = Literal["low", "medium", "high", "critical"]


@dataclass
class ThreatScenario:
    scenario_id: str
    title: str
    affected_components: List[str] = field(default_factory=list)
    attack_path: str = ""
    business_impact: str = ""
    technical_impact: str = ""
    likelihood: Likelihood = "medium"
    impact: Impact = "medium"
    risk_rating: RiskRating = "medium"
    evidence: List[Evidence] = field(default_factory=list)
    required_controls: List[str] = field(default_factory=list)
    residual_risk_if_controls_applied: str = ""
    framework_mapping: Dict[str, Any] = field(default_factory=dict)


AgentProfile = Literal[
    "OFFENSIVE_SECURITY_AGENT",
    "PERSONAL_ASSISTANT_AGENT",
    "DEVELOPER_AGENT",
    "MCP_SERVER",
    "DATA_AGENT",
    "AUTOMATION_AGENT",
    "UNKNOWN_AGENTIC_TOOL",
]


@dataclass
class AgentClassification:
    primary_agent_profile: AgentProfile
    secondary_profiles: List[AgentProfile] = field(default_factory=list)
    classification_confidence: float = 0.5
    why_this_profile: str = ""


DecisionLevel = Literal[
    "DO_NOT_INSTALL",
    "LAB_ONLY",
    "CONDITIONAL",
    "ADOPT_WITH_CONTROLS",
    "PRELIMINARY_OK",
]


@dataclass
class RiskMethodologyResult:
    overall_governance_score: int
    risk_level: str
    recommended_decision: str
    top_risk_drivers: List[str] = field(default_factory=list)
    domain_exposure: Dict[str, int] = field(default_factory=dict)  # 0-100 exposure
    confidence_level: ConfidenceLevel = "medium"
    methodology_summary: str = ""


@dataclass
class AIBOM:
    llm_providers: List[str] = field(default_factory=list)
    tools: List[str] = field(default_factory=list)
    credentials: List[str] = field(default_factory=list)
    external_services: List[str] = field(default_factory=list)
    storage: List[str] = field(default_factory=list)
    docker_surface: List[str] = field(default_factory=list)
    agentic_capabilities: List[str] = field(default_factory=list)
    governance_controls_detected: List[str] = field(default_factory=list)
    governance_controls_missing: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    repository: str
    generated_at: str
    mode: str
    execution: str
    profile: str
    framework: str
    score: int
    risk_level: str
    decision: str
    domain_scores: Dict[str, int]
    findings: List[Finding]
    aibom: AIBOM
    disclaimers: List[str]
    # v0.2+: expert static threat-model outputs (optional for backward compatibility)
    agent_classification: Optional[AgentClassification] = None
    architecture: Optional[InferredArchitecture] = None
    assets: List[SensitiveAsset] = field(default_factory=list)
    trust_boundaries: List[TrustBoundary] = field(default_factory=list)
    threat_scenarios: List[ThreatScenario] = field(default_factory=list)
    methodology: Optional[RiskMethodologyResult] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
