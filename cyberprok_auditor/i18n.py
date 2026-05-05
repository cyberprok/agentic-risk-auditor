from __future__ import annotations

import re
from pathlib import Path
from typing import Any

SUPPORTED_LANGUAGES = {"en", "es"}

TRANSLATIONS: dict[str, dict[str, str]] = {
    "en": {
        "brand.title": "Cyberprok Agentic Risk Auditor",
        "page.h1": "AI Agent Pre-Installation Risk Review",
        "label.repository": "Repository",
        "label.mode": "Mode",
        "mode.static_only": "Static analysis only",
        "pill.no_code": "No code executed",
        "pill.no_api_keys": "No API keys",
        "pill.no_network": "No network calls",
        "header.mode_line": "Mode: Static analysis only · No code executed · No API keys · No network calls",
        "kpi.primary_profile": "Primary agent profile",
        "kpi.recommended_decision": "Recommended Decision",
        "kpi.governance_score": "Agentic Governance Score",
        "kpi.risk_level": "Risk Level",
        "kpi.analysis_type": "Analysis Type",
        "kpi.analysis_value": "Static review",
        "kpi.analysis_sub": "Pre-installation · No API keys · No network calls",
        "kpi.score_sub": "Static, pre-installation governance signal.",
        "kpi.risk_sub": "Semantic severity, not a verdict.",
        "kpi.decision_fallback": "Decision-support recommendation for safe evaluation posture.",
        "section.executive_takeaway": "Executive takeaway",
        "section.why_matters": "Why this matters",
        "why.body": "Agentic tools combine autonomy, credentials, external services, memory and execution capabilities. That makes them powerful, but also increases the need for scope control, isolation, approval gates and auditability.",
        "section.top_findings": "Top findings",
        "hint.top_findings": "Compact executive signals (max 5)",
        "driver.badge": "DRIVER",
        "driver.desc": "Prioritized governance attention area derived from profile-weighted risk model.",
        "threat.desc_fallback": "Prioritized threat scenario requiring controls.",
        "finding.desc_fallback": "Potentially relevant risk indicator detected by static rules.",
        "section.min_controls": "Minimum controls before execution",
        "hint.min_controls": "Baseline safeguards for any run",
        "checklist.title": "Required checklist",
        "check.vm": "Isolated lab or disposable VM",
        "check.keys": "Disposable API keys only",
        "check.scope": "Machine-readable {scope}",
        "check.approval": "Human approval for active actions",
        "check.egress": "Egress/network restrictions",
        "check.allowlist": "Tool allowlist",
        "check.kill": "Kill switch / emergency stop",
        "check.audit": "Tamper-evident audit logs",
        "section.governance_controls": "Governance controls",
        "hint.governance_repo": "From repository indicators",
        "label.missing_controls": "Missing Governance Controls",
        "label.detected_controls": "Detected Controls",
        "section.exec_risk": "Executive risk model",
        "hint.exec_risk": "Profile-weighted governance signal",
        "section.threat_scenarios": "Threat scenarios",
        "hint.threat_scenarios": "Prioritized scenarios requiring controls (top 8)",
        "section.operational_surface": "Detected Operational Surface",
        "hint.operational_surface": "Counts + a few examples (technical details later)",
        "surface.llm": "LLM providers",
        "surface.tools": "Tools",
        "surface.credentials": "Credentials",
        "surface.external": "External services",
        "surface.memory": "Memory / storage",
        "surface.agentic": "Agentic capabilities",
        "surface.count": "{n} detected",
        "surface.more": "+{n} more",
        "not_detected": "Not detected",
        "section.domain_exposure": "Domain exposure",
        "hint.domain_exposure": "Bar length reflects governance exposure (higher = more attention needed). Technical control score is secondary context.",
        "domain.tech_score": "technical control score: {score}/100",
        "section.primary_narrative": "Primary risk narrative",
        "hint.primary_narrative": "One-line read of the dominant concern before install",
        "hint.top_risk_drivers_exec": "Methodology-weighted drivers — max 5, each with context",
        "threat.label.business_impact": "Business impact",
        "threat.label.required_controls": "Required controls",
        "threat.label.affected_components": "Affected components",
        "footer.methodology_governance_signal": (
            "This score is not a generic vulnerability score. It is a profile-weighted agentic governance signal "
            "calculated from detected capabilities, evidence confidence, sensitive assets, missing controls and inferred architecture."
        ),
        "narrative.fallback": (
            "Static signals show meaningful agentic surface area; validate scope, isolation and approvals before any production-adjacent use."
        ),
        "driver.fallback_detail": (
            "Prioritize governance and compensating controls around “{driver}” for your environment and tolerance for autonomous action."
        ),
        "section.technical_evidence": "Technical evidence",
        "hint.technical_evidence": "Expandable details (files, matches, mappings)",
        "footer.methodology": "Methodology and disclaimers",
        "footer.static_review": "This is a static, pre-installation review. It does not certify compliance and does not claim the target project is malicious or insecure.",
        "takeaway.verdict_line": "This is not a verdict against the project. It is a decision-support review before adoption.",
        "profile.title": "Agent profile",
        "profile.hint": "Inferred from static signals",
        "profile.primary": "Primary profile",
        "profile.secondary": "Secondary profiles",
        "profile.confidence": "Classification confidence",
        "arch.title": "Architecture snapshot",
        "arch.hint": "Inferred from static analysis",
        "arch.components": "Components",
        "arch.trust": "Trust boundaries",
        "arch.exec": "Execution surfaces",
        "arch.external": "External dependencies",
        "arch.persist": "Persistence layers",
        "arch.none": "No architecture snapshot inferred from the current static signals.",
        "drivers.title": "Top risk drivers",
        "drivers.hint": "What drives the posture recommendation",
        "threat.affected_inferred": "Affected components: inferred",
        "threat.imp_fallback": "Requires governance controls to reduce agentic risk.",
        "evidence.none": "Evidence not captured (missing-control or governance finding).",
        "evidence.no_findings": "No findings detected by the current rule set.",
        "tech.domain_rule": "Domain: {domain} · Rule: {rule}",
        "tech.label.description": "Description",
        "tech.label.recommendation": "Recommendation",
        "tech.label.evidence": "Evidence",
        "domain.none": "No scored domains.",
        "findings.none": "No significant findings detected by the current rule set.",
        "threat.none": "No threat scenarios generated.",
        "exposure.high": "HIGH exposure",
        "exposure.elevated": "ELEVATED exposure",
        "exposure.moderate": "MODERATE exposure",
        "exposure.controlled": "CONTROLLED exposure",
        "md.report_title": "# Cyberprok Agentic Risk Auditor Report",
        "md.generated_at": "**Generated at:**",
        "md.execution": "**Execution:**",
        "md.profile": "**Profile:**",
        "md.framework": "**Framework:**",
        "md.executive_decision": "## Executive decision",
        "md.decision_label": "**Decision:**",
        "md.governance_score": "**Agentic Governance Score:**",
        "md.risk_level": "**Risk Level:**",
        "md.methodology_summary": "## Methodology summary",
        "md.confidence_level": "**Confidence level:**",
        "md.top_risk_drivers": "**Top risk drivers:**",
        "md.agent_profile": "## Agent profile",
        "md.primary_profile": "**Primary profile:**",
        "md.secondary_profiles": "**Secondary profiles:**",
        "md.classification_confidence": "**Classification confidence:**",
        "md.why": "**Why:**",
        "md.architecture": "## Architecture inferred from static analysis",
        "md.components_detected": "**Components detected:**",
        "md.trust_boundaries": "**Trust boundaries (inferred):**",
        "md.sensitive_assets": "## Sensitive assets (identified)",
        "md.threat_scenarios": "## Threat scenarios (prioritized)",
        "md.affected_components": "**Affected components:**",
        "md.attack_path": "**Attack path:**",
        "md.business_impact": "**Business impact:**",
        "md.technical_impact": "**Technical impact:**",
        "md.likelihood": "**Likelihood:**",
        "md.impact": "**Impact:**",
        "md.required_controls": "**Required controls:**",
        "md.disclaimers": "## Disclaimers",
        "md.aibom": "## AIBOM - AI Agent Bill of Materials",
        "md.domain_section": "## Domain scores",
        "md.no_scored_domains": "- No scored domains",
        "md.findings": "## Findings",
        "md.no_findings_rules": "No findings detected by the current rule set.",
        "md.rule": "**Rule:**",
        "md.domain": "**Domain:**",
        "md.description": "**Description:**",
        "md.recommendation": "**Recommendation:**",
        "md.recommended_controls": "**Recommended controls:**",
        "md.framework_mapping": "**Framework mapping:**",
        "md.evidence": "**Evidence:**",
        "md.evidence_missing_control": "- **Evidence:** Missing-control finding.",
        "md.recommended_next": "## Recommended next steps",
        "md.next.1": "1. Do not run the audited tool on a corporate workstation until findings are reviewed.",
        "md.next.2": "2. Use an isolated lab or disposable VM.",
        "md.next.3": "3. Use disposable API keys and never production credentials.",
        "md.next.4": "4. Define a machine-readable `scope.yaml` before execution.",
        "md.next.5": "5. Require human approval for active scanning, exploitation, credential testing or data extraction.",
        "md.next.6": "6. Restrict egress and document external services.",
        "md.next.7": "7. Enable tamper-evident audit logs and evidence retention.",
        "cli.title": "Cyberprok Agentic Risk Auditor",
        "cli.repo": "Repository:",
        "cli.score": "Score:",
        "cli.risk": "Risk:",
        "cli.decision": "Decision:",
        "cli.primary": "Primary profile:",
        "cli.confidence": "Classification confidence:",
        "cli.top_drivers": "Top risk drivers:",
        "cli.top_threats": "Top threat scenarios:",
        "cli.no_sig": "No significant findings detected.",
        "cli.safety": "Safety: static analysis only; no code executed.",
        "cli.compare_header": "Tool | Score | Risk | Profile | Main risk",
        "cli.audit_done": "Audit completed.",
        "cli.auditing": "Auditing",
        "cli.md_out": "Markdown report:",
        "cli.json_out": "JSON report:",
        "cli.html_out": "HTML dashboard:",
    },
    "es": {
        "brand.title": "Cyberprok Agentic Risk Auditor",
        "page.h1": "Revisión de riesgo previa a la instalación de agentes de IA",
        "label.repository": "Repositorio",
        "label.mode": "Modo",
        "mode.static_only": "Solo análisis estático",
        "pill.no_code": "Sin ejecución de código",
        "pill.no_api_keys": "Sin claves API",
        "pill.no_network": "Sin llamadas de red",
        "header.mode_line": "Modo: solo análisis estático · Sin ejecución de código · Sin claves API · Sin llamadas de red",
        "kpi.primary_profile": "Perfil de agente primario",
        "kpi.recommended_decision": "Decisión recomendada",
        "kpi.governance_score": "Puntuación de gobernanza agéntica",
        "kpi.risk_level": "Nivel de riesgo",
        "kpi.analysis_type": "Tipo de análisis",
        "kpi.analysis_value": "Revisión estática",
        "kpi.analysis_sub": "Preinstalación · Sin claves API · Sin llamadas de red",
        "kpi.score_sub": "Señal de gobernanza agéntica estática de preinstalación.",
        "kpi.risk_sub": "Gravedad semántica, no un veredicto.",
        "kpi.decision_fallback": "Recomendación de apoyo a la decisión para una postura de evaluación segura.",
        "section.executive_takeaway": "Mensaje ejecutivo",
        "section.why_matters": "Por qué importa",
        "why.body": "Las herramientas agénticas combinan autonomía, credenciales, servicios externos, memoria y capacidades de ejecución. Eso las hace potentes, pero aumenta la necesidad de control de alcance, aislamiento, aprobaciones y auditabilidad.",
        "section.top_findings": "Hallazgos principales",
        "hint.top_findings": "Señales ejecutivas compactas (máx. 5)",
        "driver.badge": "IMPULSOR",
        "driver.desc": "Área prioritaria de atención de gobernanza derivada del modelo de riesgo ponderado por perfil.",
        "threat.desc_fallback": "Escenario de amenaza prioritario que requiere controles.",
        "finding.desc_fallback": "Indicador de riesgo potencialmente relevante detectado por reglas estáticas.",
        "section.min_controls": "Controles mínimos antes de la ejecución",
        "hint.min_controls": "Salvaguardas base para cualquier ejecución",
        "checklist.title": "Lista de verificación requerida",
        "check.vm": "Laboratorio aislado o VM desechable",
        "check.keys": "Solo claves API desechables",
        "check.scope": "{scope} legible por máquina",
        "check.approval": "Aprobación humana para acciones activas",
        "check.egress": "Restricciones de salida/red",
        "check.allowlist": "Lista permitida de herramientas",
        "check.kill": "Interruptor de emergencia / parada de emergencia",
        "check.audit": "Registros de auditoría a prueba de manipulación",
        "section.governance_controls": "Controles de gobernanza",
        "hint.governance_repo": "A partir de indicadores del repositorio",
        "label.missing_controls": "Controles de gobernanza faltantes",
        "label.detected_controls": "Controles detectados",
        "section.exec_risk": "Modelo de riesgo ejecutivo",
        "hint.exec_risk": "Señal de gobernanza ponderada por perfil",
        "section.threat_scenarios": "Escenarios de amenaza",
        "hint.threat_scenarios": "Escenarios prioritarios que requieren controles (top 8)",
        "section.operational_surface": "Superficie operativa detectada",
        "hint.operational_surface": "Conteos y algunos ejemplos (detalles técnicos después)",
        "surface.llm": "Proveedores de LLM",
        "surface.tools": "Herramientas",
        "surface.credentials": "Credenciales",
        "surface.external": "Servicios externos",
        "surface.memory": "Memoria / almacenamiento",
        "surface.agentic": "Capacidades agénticas",
        "surface.count": "{n} detectados",
        "surface.more": "+{n} más",
        "not_detected": "No detectado",
        "section.domain_exposure": "Exposición por dominio",
        "hint.domain_exposure": "La barra refleja exposición de gobernanza (más larga = más atención). La puntuación técnica es contexto secundario.",
        "domain.tech_score": "puntuación técnica de control: {score}/100",
        "section.primary_narrative": "Narrativa principal de riesgo",
        "hint.primary_narrative": "Lectura en una línea del foco dominante antes de instalar",
        "hint.top_risk_drivers_exec": "Impulsores ponderados por metodología — máx. 5, con contexto",
        "threat.label.business_impact": "Impacto de negocio",
        "threat.label.required_controls": "Controles requeridos",
        "threat.label.affected_components": "Componentes afectados",
        "footer.methodology_governance_signal": (
            "Esta puntuación no es un score genérico de vulnerabilidades. Es una señal de gobernanza agéntica ponderada por perfil, "
            "calculada a partir de capacidades detectadas, confianza de la evidencia, activos sensibles, controles faltantes y arquitectura inferida."
        ),
        "narrative.fallback": (
            "Las señales estáticas muestran superficie agéntica relevante; valide alcance, aislamiento y aprobaciones antes de un uso cercano a producción."
        ),
        "driver.fallback_detail": (
            "Priorice gobernanza y controles compensatorios en torno a «{driver}» según su entorno y tolerancia a la acción autónoma."
        ),
        "section.technical_evidence": "Evidencia técnica",
        "hint.technical_evidence": "Detalles desplegables (archivos, coincidencias, mapeos)",
        "footer.methodology": "Metodología y descargos de responsabilidad",
        "footer.static_review": "Esta es una revisión estática de preinstalación. No certifica el cumplimiento ni afirma que el proyecto objetivo sea malicioso o inseguro.",
        "takeaway.verdict_line": "Esto no es un veredicto contra el proyecto. Es una revisión de apoyo a la decisión antes de la adopción.",
        "profile.title": "Perfil del agente",
        "profile.hint": "Inferido a partir de señales estáticas",
        "profile.primary": "Perfil primario",
        "profile.secondary": "Perfiles secundarios",
        "profile.confidence": "Confianza de clasificación",
        "arch.title": "Instantánea de arquitectura",
        "arch.hint": "Inferida a partir del análisis estático",
        "arch.components": "Componentes",
        "arch.trust": "Límites de confianza",
        "arch.exec": "Superficies de ejecución",
        "arch.external": "Dependencias externas",
        "arch.persist": "Capas de persistencia",
        "arch.none": "Sin instantánea de arquitectura inferida con las señales estáticas actuales.",
        "drivers.title": "Principales impulsores de riesgo",
        "drivers.hint": "Lo que impulsa la recomendación de postura",
        "threat.affected_inferred": "Componentes afectados: inferidos",
        "threat.imp_fallback": "Requiere controles de gobernanza para reducir el riesgo agéntico.",
        "evidence.none": "Evidencia no capturada (hallazgo de control faltante o de gobernanza).",
        "evidence.no_findings": "No se detectaron hallazgos con el conjunto de reglas actual.",
        "tech.domain_rule": "Dominio: {domain} · Regla: {rule}",
        "tech.label.description": "Descripción",
        "tech.label.recommendation": "Recomendación",
        "tech.label.evidence": "Evidencia",
        "domain.none": "Sin dominios puntuados.",
        "findings.none": "No se detectaron hallazgos significativos con el conjunto de reglas actual.",
        "threat.none": "No se generaron escenarios de amenaza.",
        "exposure.high": "Exposición ALTA",
        "exposure.elevated": "Exposición ELEVADA",
        "exposure.moderate": "Exposición MODERADA",
        "exposure.controlled": "Exposición CONTROLADA",
        "md.report_title": "# Informe del Cyberprok Agentic Risk Auditor",
        "md.generated_at": "**Generado el:**",
        "md.execution": "**Ejecución:**",
        "md.profile": "**Perfil:**",
        "md.framework": "**Marco:**",
        "md.executive_decision": "## Decisión ejecutiva",
        "md.decision_label": "**Decisión recomendada:**",
        "md.governance_score": "**Puntuación de gobernanza agéntica:**",
        "md.risk_level": "**Nivel de riesgo:**",
        "md.methodology_summary": "## Resumen de metodología",
        "md.confidence_level": "**Nivel de confianza:**",
        "md.top_risk_drivers": "**Principales impulsores de riesgo:**",
        "md.agent_profile": "## Perfil del agente",
        "md.primary_profile": "**Perfil primario:**",
        "md.secondary_profiles": "**Perfiles secundarios:**",
        "md.classification_confidence": "**Confianza de clasificación:**",
        "md.why": "**Motivo:**",
        "md.architecture": "## Arquitectura inferida (análisis estático)",
        "md.components_detected": "**Componentes detectados:**",
        "md.trust_boundaries": "**Límites de confianza (inferidos):**",
        "md.sensitive_assets": "## Activos sensibles (identificados)",
        "md.threat_scenarios": "## Escenarios de amenaza (priorizados)",
        "md.affected_components": "**Componentes afectados:**",
        "md.attack_path": "**Ruta de ataque:**",
        "md.business_impact": "**Impacto de negocio:**",
        "md.technical_impact": "**Impacto técnico:**",
        "md.likelihood": "**Probabilidad:**",
        "md.impact": "**Impacto:**",
        "md.required_controls": "**Controles requeridos:**",
        "md.disclaimers": "## Descargos de responsabilidad",
        "md.aibom": "## AIBOM - Inventario de materiales del agente de IA",
        "md.domain_section": "## Puntuaciones por dominio",
        "md.no_scored_domains": "- Sin dominios puntuados",
        "md.findings": "## Hallazgos",
        "md.no_findings_rules": "No se detectaron hallazgos con el conjunto de reglas actual.",
        "md.rule": "**Regla:**",
        "md.domain": "**Dominio:**",
        "md.description": "**Descripción:**",
        "md.recommendation": "**Recomendación:**",
        "md.recommended_controls": "**Controles recomendados:**",
        "md.framework_mapping": "**Mapeo de marcos:**",
        "md.evidence": "**Evidencia:**",
        "md.evidence_missing_control": "- **Evidencia:** Hallazgo de control faltante.",
        "md.recommended_next": "## Próximos pasos recomendados",
        "md.next.1": "1. No ejecute la herramienta auditada en una estación corporativa hasta revisar los hallazgos.",
        "md.next.2": "2. Use un laboratorio aislado o una VM desechable.",
        "md.next.3": "3. Use claves API desechables y nunca credenciales de producción.",
        "md.next.4": "4. Defina un `scope.yaml` legible por máquina antes de la ejecución.",
        "md.next.5": "5. Exija aprobación humana para escaneo activo, explotación, pruebas de credenciales o extracción de datos.",
        "md.next.6": "6. Restrinja la salida y documente los servicios externos.",
        "md.next.7": "7. Habilite registros de auditoría a prueba de manipulación y retención de evidencias.",
        "cli.title": "Cyberprok Agentic Risk Auditor",
        "cli.repo": "Repositorio:",
        "cli.score": "Puntuación:",
        "cli.risk": "Riesgo:",
        "cli.decision": "Decisión:",
        "cli.primary": "Perfil primario:",
        "cli.confidence": "Confianza de clasificación:",
        "cli.top_drivers": "Principales impulsores de riesgo:",
        "cli.top_threats": "Principales escenarios de amenaza:",
        "cli.no_sig": "No se detectaron hallazgos significativos.",
        "cli.safety": "Seguridad: solo análisis estático; sin ejecución de código.",
        "cli.compare_header": "Herramienta | Puntuación | Riesgo | Perfil | Riesgo principal",
        "cli.audit_done": "Auditoría completada.",
        "cli.auditing": "Auditando",
        "cli.md_out": "Informe Markdown:",
        "cli.json_out": "Informe JSON:",
        "cli.html_out": "Panel HTML:",
    },
}

DECISION_FULL_EN_TO_ES: dict[str, str] = {
    "DO NOT INSTALL - unacceptable risk without remediation": "NO INSTALAR - riesgo inaceptable sin remediación",
    "LAB ONLY - do not run on corporate workstation or production network": "SOLO LABORATORIO - no ejecutar en estaciones corporativas ni redes productivas",
    "CONDITIONAL - allowed only with documented compensating controls": "CONDICIONAL - permitido solo con controles compensatorios documentados",
    "ADOPT WITH CONTROLS - validate residual risk and monitor continuously": "ADOPTAR CON CONTROLES - validar riesgo residual y monitorear continuamente",
    "PRELIMINARY OK - continue with formal security review": "APTO PRELIMINAR - continuar con revisión formal de seguridad",
}

PROFILE_LABELS_ES: dict[str, str] = {
    "OFFENSIVE_SECURITY_AGENT": "Agente de seguridad ofensiva",
    "PERSONAL_ASSISTANT_AGENT": "Agente asistente personal/operativo",
    "DEVELOPER_AGENT": "Agente de desarrollo",
    "MCP_SERVER": "Servidor MCP / extensibilidad de herramientas",
    "DATA_AGENT": "Agente de datos",
    "AUTOMATION_AGENT": "Agente de automatización",
    "UNKNOWN_AGENTIC_TOOL": "Herramienta agéntica no clasificada",
}

SCENARIO_TITLE_EN_TO_ES: dict[str, str] = {
    "Command execution abuse": "Abuso de ejecución de comandos",
    "Tool misuse / excessive agency": "Uso indebido de herramientas / agencia excesiva",
    "Scope bypass": "Omisión del alcance autorizado",
    "Sandbox escape / host exposure": "Exposición del host / escape de aislamiento",
    "Prompt injection / goal hijacking": "Inyección de prompts / secuestro de objetivos",
    "Credential exposure / API key abuse": "Exposición de credenciales / abuso de API keys",
    "Data exfiltration through external services": "Exfiltración de datos mediante servicios externos",
    "Memory poisoning / sensitive memory retention": "Envenenamiento de memoria / retención de datos sensibles",
    "MCP/plugin supply chain abuse": "Abuso de cadena de suministro de MCP/plugins",
    "Lack of human approval": "Falta de aprobación humana",
    "Missing kill switch": "Falta de interruptor de emergencia",
    "Auditability gap": "Brecha de auditabilidad",
    "Identity abuse": "Abuso de identidad",
    "Supply chain compromise": "Compromiso de la cadena de suministro",
}

_DRIVER_EXPL_EN: dict[str, str] = {
    "command execution abuse": (
        "Shell, subprocess and tool-calling paths increase impact if scope, approvals and logging are not explicit."
    ),
    "tool misuse / excessive agency": (
        "Broad tool access and planner/executor patterns can take actions beyond operator intent without tight allowlists and gates."
    ),
    "scope bypass": (
        "Declared scope can be exceeded when connectors, plugins or prompts expand what the agent is allowed to touch."
    ),
    "sandbox escape / host exposure": (
        "Container/host boundaries matter: privileged patterns or weak isolation move risk from “model output” to “system change.”"
    ),
    "prompt injection / goal hijacking": (
        "Untrusted content can steer objectives; treat prompts and retrieved text as untrusted inputs with policy and monitoring."
    ),
    "credential exposure / api key abuse": (
        "Secrets in configs or connectors raise blast radius; prefer short-lived keys, vaulting and least privilege."
    ),
    "data exfiltration through external services": (
        "Search, browsing and third-party APIs can move sensitive context outward; control egress and data minimization."
    ),
    "memory poisoning / sensitive memory retention": (
        "Persistent memory can retain sensitive fragments; define retention, redaction and tenant isolation up front."
    ),
    "mcp/plugin supply chain abuse": (
        "MCP and plugins extend capability surface; vet sources, versions and permissions like any supply chain dependency."
    ),
    "lack of human approval": (
        "High-impact actions should not run silently; require explicit human checkpoints for destructive or data-moving operations."
    ),
    "missing kill switch": (
        "Without an emergency stop, incidents elongate; add a documented kill switch and rollback path before unattended runs."
    ),
    "auditability gap": (
        "If decisions and tool calls are not reconstructable, investigations stall; invest in tamper-evident logs and evidence retention."
    ),
    "identity abuse": (
        "Connectors that act as the user need OAuth/session discipline, consent screens and revocation paths."
    ),
    "supply chain compromise": (
        "Dependencies and remote tools change over time; pin versions, verify integrity and monitor for drift."
    ),
    "offensive tooling": (
        "Offensive tooling signals real execution power; pair evaluation with strict lab boundaries and documented scope."
    ),
}

_DRIVER_EXPL_ES: dict[str, str] = {
    "command execution abuse": (
        "Rutas de shell, subprocesos y llamadas a herramientas amplían el impacto si el alcance, las aprobaciones y los registros no son explícitos."
    ),
    "tool misuse / excessive agency": (
        "Un acceso amplio a herramientas y patrones planificador/ejecutor pueden actuar más allá de la intención del operador sin listas permitidas y compuertas."
    ),
    "scope bypass": (
        "El alcance declarado puede superarse cuando conectores, plugins o prompts amplían lo que el agente puede tocar."
    ),
    "sandbox escape / host exposure": (
        "Los límites contenedor/host importan: patrones privilegiados o aislamiento débil pasan el riesgo de “salida del modelo” a “cambio en el sistema”."
    ),
    "prompt injection / goal hijacking": (
        "Contenido no confiable puede desviar objetivos; trate prompts y texto recuperado como entradas no confiables con política y monitoreo."
    ),
    "credential exposure / api key abuse": (
        "Secretos en configuraciones o conectores aumentan el radio de explosión; prefiera claves de corta duración, vault y mínimo privilegio."
    ),
    "data exfiltration through external services": (
        "Búsqueda, navegación y APIs de terceros pueden sacar contexto sensible; controle la salida y la minimización de datos."
    ),
    "memory poisoning / sensitive memory retention": (
        "La memoria persistente puede retener fragmentos sensibles; defina retención, redacción y aislamiento por tenant desde el inicio."
    ),
    "mcp/plugin supply chain abuse": (
        "MCP y plugins amplían la superficie; audite fuentes, versiones y permisos como cualquier dependencia de cadena de suministro."
    ),
    "lack of human approval": (
        "Las acciones de alto impacto no deberían ejecutarse en silencio; exija puntos de control humanos explícitos para operaciones destructivas o con datos."
    ),
    "missing kill switch": (
        "Sin parada de emergencia, los incidentes se alargan; añada un interruptor documentado y vía de reversión antes de ejecuciones desatendidas."
    ),
    "auditability gap": (
        "Si decisiones y llamadas a herramientas no son reconstruibles, las investigaciones se frenan; invierta en registros a prueba de manipulación y retención de evidencias."
    ),
    "identity abuse": (
        "Los conectores que actúan como el usuario requieren disciplina OAuth/sesión, pantallas de consentimiento y revocación."
    ),
    "supply chain compromise": (
        "Dependencias y herramientas remotas cambian con el tiempo; fije versiones, verifique integridad y vigile el desvío."
    ),
    "offensive tooling": (
        "Herramientas ofensivas indican poder de ejecución real; empareje la evaluación con límites estrictos de laboratorio y alcance documentado."
    ),
}


def _normalize_driver_key(driver: str) -> str:
    return re.sub(r"\s+", " ", (driver or "").strip().lower())


def driver_explanation(driver: str, lang: str) -> str:
    lg = lang if lang in SUPPORTED_LANGUAGES else "en"
    k = _normalize_driver_key(driver)
    variants = [k, k.replace(" / ", " "), k.replace("/", " ")]
    for vk in variants:
        if lg == "es":
            hit = _DRIVER_EXPL_ES.get(vk)
            if hit:
                return hit
        hit = _DRIVER_EXPL_EN.get(vk)
        if hit:
            return hit
    return t("driver.fallback_detail", lg, driver=driver)


def methodology_governance_paragraph(lang: str) -> str:
    return t("footer.methodology_governance_signal", lang)


_BUSINESS_IMPACT_EN_TO_ES: dict[str, str] = {
    "System compromise, destructive actions, compliance violations, and incident response cost.": (
        "Compromiso del sistema, acciones destructivas, incumplimientos regulatorios y costos de respuesta a incidentes."
    ),
    "Out-of-scope security activity, legal risk, customer impact, and reputational damage.": (
        "Actividad de seguridad fuera de alcance, riesgo legal, impacto a clientes y daño reputacional."
    ),
    "Legal exposure, customer impact, and incident response escalation.": (
        "Exposición legal, impacto a clientes y escalamiento de respuesta a incidentes."
    ),
    "Host compromise, lateral movement, and sensitive data access.": (
        "Compromiso del host, movimiento lateral y acceso a datos sensibles."
    ),
    "Unauthorized actions, data exposure, reputational damage, and operational disruption.": (
        "Acciones no autorizadas, exposición de datos, daño reputacional e interrupción operativa."
    ),
    "Cost blowout, data exposure, account compromise, and downstream breach impact.": (
        "Sobrecostos, exposición de datos, compromiso de cuentas e impacto en brechas posteriores."
    ),
    "Client confidentiality breach, regulatory exposure, and loss of trust.": (
        "Violación de confidencialidad del cliente, exposición regulatoria y pérdida de confianza."
    ),
    "Persistent compromise of decision quality, privacy exposure, and repeated out-of-scope actions.": (
        "Compromiso persistente de la calidad de decisión, exposición de privacidad y acciones repetidas fuera de alcance."
    ),
    "Expanded blast radius, unreviewed data flows, and hidden execution paths.": (
        "Radio de impacto ampliado, flujos de datos sin revisar y rutas de ejecución ocultas."
    ),
    "Unsafe operations, policy violations, and uncontrolled agent autonomy.": (
        "Operaciones inseguras, incumplimientos de política y autonomía del agente sin control."
    ),
    "Runaway cost, unsafe actions, and prolonged incident duration.": (
        "Costes descontrolados, acciones inseguras y prolongación de incidentes."
    ),
    "Inability to prove compliance, investigate incidents, or remediate effectively.": (
        "Imposibilidad de demostrar cumplimiento, investigar incidentes o remediar con eficacia."
    ),
    "Compromise of evaluation environment, data exposure, and persistent footholds.": (
        "Compromiso del entorno de evaluación, exposición de datos y persistencia de acceso."
    ),
}

_TECHNICAL_IMPACT_EN_TO_ES: dict[str, str] = {
    "Instruction injection, tool misuse, scope bypass, and unsafe autonomous behavior.": (
        "Inyección de instrucciones, uso indebido de herramientas, omisión de alcance y comportamiento autónomo inseguro."
    ),
    "Arbitrary command execution, privilege misuse, lateral movement, unsafe tool chaining.": (
        "Ejecución arbitraria de comandos, abuso de privilegios, movimiento lateral y encadenamiento inseguro de herramientas."
    ),
    "Unsafe tool invocation, uncontrolled loops, and missing policy enforcement.": (
        "Invocación insegura de herramientas, bucles sin control y ausencia de aplicación de políticas."
    ),
    "Token leakage via logs/memory/prompting; lack of vaulting and rotation; excessive privileges.": (
        "Fuga de tokens por registros/memoria/prompts; falta de vault y rotación; privilegios excesivos."
    ),
    "Sensitive context leakage via prompts, telemetry, or search queries; weak egress policy.": (
        "Fuga de contexto sensible vía prompts, telemetría o búsquedas; política de salida débil."
    ),
    "Untrusted memory injection, lack of retention policy, and weak sanitization.": (
        "Inyección de memoria no confiable, falta de política de retención y saneamiento débil."
    ),
    "Untrusted plugin registry, connector abuse, and dependency compromise.": (
        "Registro de plugins no confiable, abuso de conectores y compromiso de dependencias."
    ),
    "Insufficient scope enforcement and policy evaluation at tool-call time.": (
        "Refuerzo insuficiente del alcance y evaluación de políticas en cada llamada a herramienta."
    ),
    "Missing approval gates and weak auditability.": (
        "Faltan compuertas de aprobación y la auditabilidad es débil."
    ),
    "No emergency stop, weak process supervision, and insufficient runtime controls.": (
        "Sin parada de emergencia, supervisión de procesos débil y controles de ejecución insuficientes."
    ),
    "Missing structured logs, evidence retention, and tamper-evident audit trail.": (
        "Faltan registros estructurados, retención de evidencias y pista de auditoría a prueba de manipulación."
    ),
    "Privileged containers, host mounts, docker socket access, weak isolation.": (
        "Contenedores privilegiados, montajes en host, acceso al socket de Docker y aislamiento débil."
    ),
    "Unpinned dependencies, unsigned artifacts, and unsafe install scripts.": (
        "Dependencias sin fijar, artefactos sin firma y scripts de instalación inseguros."
    ),
}

_REQUIRED_CONTROL_EN_TO_ES: dict[str, str] = {
    "Isolated lab or disposable VM": "Laboratorio aislado o VM desechable",
    "Human approval for active actions": "Aprobación humana para acciones activas",
    "Human approval for sensitive actions": "Aprobación humana para acciones sensibles",
    "Tool allowlist": "Lista permitida de herramientas",
    "Kill switch / emergency stop": "Kill switch / parada de emergencia",
    "Machine-readable scope.yaml": "scope.yaml legible por máquina",
    "Scope enforcement at tool-call": "Validación de alcance en cada llamada a herramienta",
    "Human approval gates": "Puntos de aprobación humana",
    "No corporate network": "Sin red corporativa",
    "Review Docker/compose/scripts": "Revisar Docker/compose/scripts",
    "Egress restrictions": "Restricciones de salida de red",
    "Egress/network restrictions": "Restricciones de salida/red",
    "Disposable API keys only": "Solo API keys desechables",
    "Credential vault": "Bóveda de credenciales",
    "Least privilege OAuth scopes": "Scopes OAuth de mínimo privilegio",
    "Audit logs": "Logs de auditoría",
    "Tamper-evident audit logs": "Registros de auditoría a prueba de manipulación",
    "Data classification": "Clasificación de datos",
    "Redaction policies": "Políticas de redacción/enmascaramiento",
    "Provider risk review": "Revisión de riesgo del proveedor",
    "Retention policy": "Política de retención",
    "Memory sanitization": "Saneamiento de memoria",
    "Plugin/MCP registry governance": "Gobernanza del registro de plugins/MCP",
    "Allowlisted connectors": "Conectores en lista permitida",
    "Signed plugins": "Plugins firmados",
    "Periodic review": "Revisión periódica",
    "Runtime monitoring": "Monitoreo en tiempo de ejecución",
    "Approval gates": "Compuertas de aprobación",
    "Session recording/logging": "Grabación/registro de sesión",
    "Evidence hashing": "Huellas/evidencias criptográficas",
    "Dependency pinning": "Fijación de versiones de dependencias",
    "SBOM/SCA review": "Revisión SBOM/SCA",
    "Signed artifacts": "Artefactos firmados",
}

_COMPONENT_LABEL_EN_TO_ES: dict[str, str] = {
    "agent_orchestrator": "Orquestador del agente",
    "tool_router": "Router de herramientas",
    "shell/tools": "Shell / herramientas",
    "credentials/identity": "Credenciales / identidad",
    "external_llm_provider": "Proveedor LLM externo",
    "external_services": "Servicios externos",
    "memory/database": "Memoria / base de datos",
    "mcp/plugins": "MCP / plugins",
    "docker_runtime": "Runtime Docker",
    "filesystem": "Sistema de archivos",
    "background_worker": "Worker en segundo plano",
    "telemetry": "Telemetría",
    "install_script": "Script de instalación",
    "external_dependencies": "Dependencias externas",
}


def translate_business_impact(text: str, lang: str) -> str:
    if lang != "es" or not (text or "").strip():
        return text or ""
    k = (text or "").strip()
    return _BUSINESS_IMPACT_EN_TO_ES.get(k, text)


def translate_technical_impact(text: str, lang: str) -> str:
    if lang != "es" or not (text or "").strip():
        return text or ""
    k = (text or "").strip()
    return _TECHNICAL_IMPACT_EN_TO_ES.get(k, text)


def translate_required_control(text: str, lang: str) -> str:
    if lang != "es" or not (text or "").strip():
        return text or ""
    raw = (text or "").strip()
    if " · " in raw:
        parts = [translate_required_control(p.strip(), lang) for p in raw.split(" · ")]
        return " · ".join(parts)
    return _REQUIRED_CONTROL_EN_TO_ES.get(raw, text)


def translate_required_controls(items: list[str], lang: str) -> list[str]:
    return [translate_required_control(x, lang) for x in (items or [])]


def translate_methodology_summary(text: str, lang: str) -> str:
    if lang != "es" or not (text or "").strip():
        return text or ""
    ref = t("footer.methodology_governance_signal", "en")
    if (text or "").strip() == ref.strip():
        return t("footer.methodology_governance_signal", "es")
    return text


def translate_component_label(text: str, lang: str) -> str:
    if lang != "es" or not (text or "").strip():
        return text or ""
    k = (text or "").strip()
    return _COMPONENT_LABEL_EN_TO_ES.get(k, text)


DISCLAIMERS_ES: list[str] = [
    "Esta herramienta no certifica el cumplimiento.",
    "Esta herramienta no afirma que el proyecto objetivo sea malicioso o inseguro.",
    "Los hallazgos identifican capacidades y lagunas de gobernanza que deben revisarse antes de la adopción corporativa.",
    "Solo análisis estático: sin ejecución de código, sin instalación de dependencias, sin Docker en ejecución, sin claves API y sin llamadas de red.",
]

_DEFAULT_EXEC_TAKEAWAY: dict[str, tuple[str, str]] = {
    "en": (
        "This review does not conclude that the project is malicious or insecure. It indicates that the tool exposes significant agentic capabilities and should only be used in an isolated lab with documented controls.",
        "Recommended posture: lab-only evaluation before any corporate adoption.",
    ),
    "es": (
        "Esta revisión no concluye que el proyecto sea malicioso o inseguro. Indica que la herramienta expone capacidades agénticas significativas y solo debe usarse en un laboratorio aislado con controles documentados.",
        "Postura recomendada: evaluación solo en laboratorio antes de cualquier adopción corporativa.",
    ),
}

_EXEC_TAKEAWAY_BY_PROFILE: dict[str, dict[str, tuple[str, str]]] = {
    "OFFENSIVE_SECURITY_AGENT": {
        "en": (
            "This review indicates an autonomous offensive security tool profile. The primary concern is controlled execution: scope enforcement, sandboxing, approval gates, tool allowlisting, kill switch and auditability.",
            "Recommended posture: lab-only evaluation before any corporate adoption.",
        ),
        "es": (
            "Esta revisión indica un perfil de herramienta autónoma de seguridad ofensiva. La prioridad es la ejecución controlada: refuerzo del alcance, sandboxing, aprobaciones, lista permitida de herramientas, interruptor de emergencia y auditabilidad.",
            "Postura recomendada: evaluación solo en laboratorio antes de cualquier adopción corporativa.",
        ),
    },
    "PERSONAL_ASSISTANT_AGENT": {
        "en": (
            "This review indicates a personal or operational assistant profile. The primary concern is identity and data control: least-privilege connectors, approval before actions, data minimization, memory retention, revocation and auditability.",
            "Recommended posture: lab-only evaluation with least-privilege connectors and strict data controls.",
        ),
        "es": (
            "Esta revisión indica un perfil de asistente personal u operativo. La prioridad es el control de identidad y datos: conectores de mínimo privilegio, aprobación antes de acciones, minimización de datos, retención en memoria, revocación y auditabilidad.",
            "Postura recomendada: evaluación en laboratorio con conectores de mínimo privilegio y controles estrictos de datos.",
        ),
    },
    "AUTOMATION_AGENT": {
        "en": (
            "This review indicates an automation agent profile. The primary concern is safe unattended execution: scheduling controls, approval gates, action boundaries, logs, rollback and kill switch.",
            "Recommended posture: controlled lab evaluation before any unattended or scheduled execution.",
        ),
        "es": (
            "Esta revisión indica un perfil de agente de automatización. La prioridad es una ejecución desatendida segura: controles de programación, aprobaciones, límites de acción, registros, reversión e interruptor de emergencia.",
            "Postura recomendada: evaluación controlada en laboratorio antes de cualquier ejecución desatendida o programada.",
        ),
    },
    "DEVELOPER_AGENT": {
        "en": (
            "This review indicates a developer-oriented agent profile. The primary concern is code and supply-chain access: repository permissions, dependency risk, CI/CD hooks, secret handling and review gates before changes ship.",
            "Recommended posture: treat like privileged dev tooling—scoped tokens, branch protections and evidence of review.",
        ),
        "es": (
            "Esta revisión indica un perfil orientado a desarrollo. La prioridad es el acceso a código y cadena de suministro: permisos de repositorio, riesgo de dependencias, hooks de CI/CD, manejo de secretos y compuertas de revisión antes de publicar cambios.",
            "Postura recomendada: tratarlo como herramienta de desarrollo privilegiada—tokens acotados, protecciones de rama y evidencia de revisión.",
        ),
    },
    "MCP_SERVER": {
        "en": (
            "This review indicates an MCP / tool-extensibility surface. The primary concern is plugin and tool supply chain: who can register tools, how they are authenticated, and how data leaves the host through connectors.",
            "Recommended posture: strict tool allowlists, publisher vetting, least privilege and monitoring on MCP endpoints.",
        ),
        "es": (
            "Esta revisión indica una superficie MCP / extensibilidad de herramientas. La prioridad es la cadena de suministro de plugins y herramientas: quién puede registrar herramientas, cómo se autentican y cómo salen datos del host por conectores.",
            "Postura recomendada: listas permitidas estrictas de herramientas, auditoría del publicador, mínimo privilegio y monitoreo en endpoints MCP.",
        ),
    },
    "DATA_AGENT": {
        "en": (
            "This review indicates a data-centric agent profile. The primary concern is data minimization, residency, retention and access paths through queries, exports and connectors.",
            "Recommended posture: classify data touched, enforce DLP-style egress rules and document lawful basis for processing.",
        ),
        "es": (
            "Esta revisión indica un perfil centrado en datos. La prioridad es la minimización, residencia, retención y rutas de acceso vía consultas, exportaciones y conectores.",
            "Postura recomendada: clasifique los datos tocados, aplique reglas de salida tipo DLP y documente la base lícita del tratamiento.",
        ),
    },
    "UNKNOWN_AGENTIC_TOOL": {
        "en": (
            "This review could not map the repository to a single canonical profile. The primary concern is unknown autonomy: assume broad capabilities until scope, connectors and execution paths are validated.",
            "Recommended posture: conservative lab evaluation with explicit capability discovery before widening access.",
        ),
        "es": (
            "Esta revisión no pudo mapear el repositorio a un perfil canónico único. La prioridad es autonomía desconocida: asuma capacidades amplias hasta validar alcance, conectores y rutas de ejecución.",
            "Postura recomendada: evaluación conservadora en laboratorio con descubrimiento explícito de capacidades antes de ampliar el acceso.",
        ),
    },
}


def executive_takeaway_lines(primary: str | None, lang: str) -> tuple[str, str]:
    lang = lang if lang in SUPPORTED_LANGUAGES else "en"
    pk = (primary or "").strip()
    by_prof = _EXEC_TAKEAWAY_BY_PROFILE.get(pk)
    if by_prof:
        return by_prof.get(lang) or by_prof["en"]
    return _DEFAULT_EXEC_TAKEAWAY.get(lang) or _DEFAULT_EXEC_TAKEAWAY["en"]


def translated_disclaimers(lang: str, english_disclaimers: list[str]) -> list[str]:
    if lang == "es":
        return list(DISCLAIMERS_ES)
    return list(english_disclaimers)


def t(key: str, lang: str = "en", **kwargs: Any) -> str:
    lang = lang if lang in SUPPORTED_LANGUAGES else "en"
    table = TRANSLATIONS.get(lang) or TRANSLATIONS["en"]
    msg = table.get(key) or TRANSLATIONS["en"].get(key) or key
    if kwargs:
        try:
            return msg.format(**kwargs)
        except (KeyError, ValueError):
            return msg
    return msg


def translate_decision(text: str, lang: str) -> str:
    if lang != "es" or not text:
        return text
    if text in DECISION_FULL_EN_TO_ES:
        return DECISION_FULL_EN_TO_ES[text]
    return text


def translate_profile_display(code: str | None, lang: str) -> str:
    if not code:
        return ""
    if lang != "es":
        return code
    return PROFILE_LABELS_ES.get(code, code)


def translate_scenario_title(title: str, lang: str) -> str:
    if lang != "es" or not title:
        return title
    return SCENARIO_TITLE_EN_TO_ES.get(title, title)


def translate_exposure_label(label_en: str, lang: str) -> str:
    if lang != "es":
        return label_en
    mapping = {
        "HIGH exposure": t("exposure.high", "es"),
        "ELEVATED exposure": t("exposure.elevated", "es"),
        "MODERATE exposure": t("exposure.moderate", "es"),
        "CONTROLLED exposure": t("exposure.controlled", "es"),
    }
    return mapping.get(label_en, label_en)


def bilingual_output_paths(path: str | Path) -> tuple[Path, Path]:
    """Insert .en / .es before the file extension (e.g. report.md -> report.en.md)."""
    p = Path(path)
    stem = p.stem
    suffix = p.suffix
    parent = p.parent
    return parent / f"{stem}.en{suffix}", parent / f"{stem}.es{suffix}"


def json_language_field(lang_mode: str) -> str:
    if lang_mode == "both":
        return "both"
    return lang_mode if lang_mode in SUPPORTED_LANGUAGES else "en"
