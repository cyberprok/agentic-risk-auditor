from __future__ import annotations

import json
from pathlib import Path

from .i18n import (
    json_language_field,
    t,
    translate_business_impact,
    translate_component_label,
    translate_decision,
    translate_methodology_summary,
    translate_profile_display,
    translate_required_control,
    translate_scenario_title,
    translate_technical_impact,
    translated_disclaimers,
)
from .models import AuditReport


def write_json(report: AuditReport, path: str | Path, language: str | None = None) -> None:
    d = report.to_dict()
    if language is not None:
        d = {**d, "language": json_language_field(language)}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")


def markdown(report: AuditReport, lang: str = "en") -> str:
    lg = lang if lang in ("en", "es") else "en"
    lines = []
    lines.append(t("md.report_title", lg))
    lines.append("")
    lines.append(f"**{t('label.repository', lg)}:** {report.repository}")
    lines.append(f"{t('md.generated_at', lg)} {report.generated_at}")
    lines.append(f"**{t('label.mode', lg)}:** {report.mode}")
    lines.append(f"{t('md.execution', lg)} {report.execution}")
    lines.append(f"{t('md.profile', lg)} {report.profile}")
    lines.append(f"{t('md.framework', lg)} {report.framework}")
    lines.append("")
    lines.append(t("md.executive_decision", lg))
    lines.append("")
    lines.append(f"{t('md.governance_score', lg)} `{report.score}/100`")
    lines.append(f"{t('md.risk_level', lg)} `{report.risk_level}`")
    lines.append(f"{t('md.decision_label', lg)} {translate_decision(report.decision, lg)}")
    lines.append("")
    if report.methodology and report.methodology.methodology_summary:
        lines.append(t("md.methodology_summary", lg))
        lines.append("")
        lines.append(translate_methodology_summary(report.methodology.methodology_summary, lg))
        lines.append("")
        lines.append(f"{t('md.confidence_level', lg)} `{report.methodology.confidence_level}`")
        if report.methodology.top_risk_drivers:
            lines.append("")
            lines.append(t("md.top_risk_drivers", lg))
            for d in report.methodology.top_risk_drivers[:7]:
                lines.append(f"- {translate_scenario_title(d, lg)}")
        lines.append("")

    if report.agent_classification:
        lines.append(t("md.agent_profile", lg))
        lines.append("")
        primary = report.agent_classification.primary_agent_profile
        lines.append(f"{t('md.primary_profile', lg)} `{translate_profile_display(primary, lg)}`")
        if report.agent_classification.secondary_profiles:
            sec = ", ".join(
                translate_profile_display(p, lg) for p in report.agent_classification.secondary_profiles
            )
            lines.append(f"{t('md.secondary_profiles', lg)} {sec}")
        lines.append(f"{t('md.classification_confidence', lg)} `{report.agent_classification.classification_confidence}`")
        if report.agent_classification.why_this_profile:
            lines.append(f"{t('md.why', lg)} {report.agent_classification.why_this_profile}")
        lines.append("")

    if report.architecture:
        lines.append(t("md.architecture", lg))
        lines.append("")
        comps = report.architecture.components or []
        if comps:
            lines.append(t("md.components_detected", lg))
            for c in sorted(comps, key=lambda x: x.confidence, reverse=True)[:20]:
                lines.append(f"- `{c.type}` ({c.confidence}) — {c.rationale}")
            lines.append("")
        if report.trust_boundaries:
            lines.append(t("md.trust_boundaries", lg))
            for b in report.trust_boundaries[:15]:
                lines.append(f"- `{b.from_component}` → `{b.to_component}` ({b.boundary_type}): {b.risk}")
            lines.append("")

        lines.append("```mermaid")
        lines.append("flowchart LR")
        lines.append("  User[User / Operator] --> UI[CLI / Web UI]")
        lines.append("  UI --> Agent[Agent Orchestrator]")
        lines.append("  Agent --> LLM[LLM Provider]")
        lines.append("  Agent --> Tools[Tool Router]")
        lines.append("  Tools --> Shell[Shell / Local Tools]")
        lines.append("  Tools --> Browser[Browser / Web]")
        lines.append("  Agent --> Memory[Memory / Database]")
        lines.append("  Agent --> External[External APIs]")
        lines.append("```")
        lines.append("")

    if report.assets:
        lines.append(t("md.sensitive_assets", lg))
        lines.append("")
        for a in report.assets[:20]:
            lines.append(f"- **{a.name}** — `{a.category}` / `{a.sensitivity}`: {a.why_it_matters}")
        lines.append("")

    if report.threat_scenarios:
        lines.append(t("md.threat_scenarios", lg))
        lines.append("")
        for s in report.threat_scenarios[:8]:
            title = translate_scenario_title(s.title, lg)
            lines.append(f"### {s.scenario_id}. {title} ({s.risk_rating})")
            lines.append("")
            if s.affected_components:
                comps = ", ".join(translate_component_label(c, lg) for c in s.affected_components)
                lines.append(f"- {t('md.affected_components', lg)} {comps}")
            if s.attack_path:
                lines.append(f"- {t('md.attack_path', lg)} {s.attack_path}")
            if s.business_impact:
                lines.append(f"- {t('md.business_impact', lg)} {translate_business_impact(s.business_impact, lg)}")
            if s.technical_impact:
                lines.append(f"- {t('md.technical_impact', lg)} {translate_technical_impact(s.technical_impact, lg)}")
            lines.append(f"- {t('md.likelihood', lg)} `{s.likelihood}`")
            lines.append(f"- {t('md.impact', lg)} `{s.impact}`")
            if s.required_controls:
                ctrl_join = ", ".join(translate_required_control(c, lg) for c in s.required_controls)
                lines.append(f"- {t('md.required_controls', lg)} {ctrl_join}")
            lines.append("")
    lines.append(t("md.disclaimers", lg))
    lines.append("")
    for d in translated_disclaimers(lg, report.disclaimers):
        lines.append(f"- {d}")
    lines.append("")
    lines.append(t("md.aibom", lg))
    lines.append("")
    for key, value in report.aibom.to_dict().items():
        title = key.replace("_", " ").title()
        lines.append(f"### {title}")
        if value:
            for item in value:
                lines.append(f"- {item}")
        else:
            lines.append(f"- {t('not_detected', lg)}")
        lines.append("")
    lines.append(t("md.domain_section", lg))
    lines.append("")
    if report.domain_scores:
        for domain, score in sorted(report.domain_scores.items()):
            lines.append(f"- **{domain}:** {score}/100")
    else:
        lines.append(t("md.no_scored_domains", lg))
    lines.append("")
    lines.append(t("md.findings", lg))
    lines.append("")
    if not report.findings:
        lines.append(t("md.no_findings_rules", lg))
    for idx, finding in enumerate(report.findings, start=1):
        lines.append(f"### {idx}. [{finding.severity}] {finding.title}")
        lines.append("")
        lines.append(f"- {t('md.rule', lg)} `{finding.rule_id}`")
        lines.append(f"- {t('md.domain', lg)} {finding.domain}")
        lines.append(f"- {t('md.description', lg)} {finding.description}")
        lines.append(f"- {t('md.recommendation', lg)} {finding.recommendation}")
        if finding.controls:
            ctrl_line = ", ".join(translate_required_control(c, lg) for c in finding.controls)
            lines.append(f"- {t('md.recommended_controls', lg)} {ctrl_line}")
        if finding.mappings:
            lines.append(f"- {t('md.framework_mapping', lg)}")
            for framework, values in finding.mappings.items():
                if isinstance(values, list):
                    values = ", ".join(str(v) for v in values)
                lines.append(f"  - **{framework}:** {values}")
        if finding.evidence:
            lines.append(f"- {t('md.evidence', lg)}")
            for ev in finding.evidence:
                lines.append(f"  - `{ev.file}:{ev.line}` -> `{ev.match}` - {ev.excerpt}")
        else:
            lines.append(t("md.evidence_missing_control", lg))
        lines.append("")
    lines.append(t("md.recommended_next", lg))
    lines.append("")
    for i in range(1, 8):
        lines.append(t(f"md.next.{i}", lg))
    return "\n".join(lines)


def write_markdown(report: AuditReport, path: str | Path, lang: str = "en") -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(markdown(report, lang=lang), encoding="utf-8")
