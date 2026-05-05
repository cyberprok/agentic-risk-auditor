from __future__ import annotations

from html import escape
from pathlib import Path

from .evidence_classifier import classify_path
from .i18n import (
    driver_explanation,
    executive_takeaway_lines,
    methodology_governance_paragraph,
    t,
    translate_business_impact,
    translate_component_label,
    translate_decision,
    translate_exposure_label,
    translate_methodology_summary,
    translate_profile_display,
    translate_required_control,
    translate_required_controls,
    translate_scenario_title,
    translate_technical_impact,
    translated_disclaimers,
)
from .models import AuditReport, Finding

# Short labels for architecture stat row (full i18n strings in title tooltip; do not change i18n keys).
_ARCH_SNAP_SHORT_EN = (
    "Components",
    "Trust boundaries",
    "Execution surfaces",
    "Dependencies",
    "Persistence layers",
)
_ARCH_SNAP_SHORT_ES = (
    "Componentes",
    "Límites de confianza",
    "Ejecución",
    "Dependencias",
    "Persistencia",
)
_ARCH_SNAP_I18N_KEYS = (
    "arch.components",
    "arch.trust",
    "arch.exec",
    "arch.external",
    "arch.persist",
)


def _risk_color(level: str) -> str:
    return {
        "CRITICAL": "#ff3b3b",
        "HIGH": "#ff9f1c",
        "MEDIUM": "#ffd166",
        "CONTROLLED": "#57cc99",
        "LOW": "#80ed99",
    }.get(level, "#80ed99")


def _bar(score: int) -> str:
    return f'<div class="bar"><div class="bar-fill" style="width:{max(0,min(100,score))}%"></div></div>'


def _severity_rank(sev: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get((sev or "").upper(), 0)


def _finding_sort_key(finding: Finding) -> tuple[int, float, int]:
    paths = [ev.file for ev in (finding.evidence or [])]
    if not paths:
        return (0, 0.0, -_severity_rank(finding.severity))
    if all(classify_path(p).kind == "assistant_instruction" for p in paths):
        bucket = 1
    else:
        bucket = 0
    max_w = max(classify_path(p).weight for p in paths)
    return (bucket, -max_w, -_severity_rank(finding.severity))


def _sorted_evidence_items(evs: list) -> list:
    return sorted(
        evs,
        key=lambda e: (
            0 if classify_path(e.file).kind != "assistant_instruction" else 1,
            -classify_path(e.file).weight,
            (e.file or "").lower(),
        ),
    )


def render_html(report: AuditReport, lang: str = "en") -> str:
    lg = lang if lang in ("en", "es") else "en"
    risk_color = _risk_color(report.risk_level)
    aibom = report.aibom.to_dict()

    def list_items(items):
        if not items:
            return f"<li class='muted'>{escape(t('not_detected', lg))}</li>"
        return "".join(f"<li>{escape(str(i))}</li>" for i in items)

    def _decision_parts(text: str) -> tuple[str, str]:
        if " - " in text:
            head, tail = text.split(" - ", 1)
            return head.strip(), tail.strip()
        return text.strip(), ""

    def _one_liner(text: str, max_len: int = 118) -> str:
        clean = " ".join((text or "").strip().split())
        if not clean:
            return ""
        for sep in (". ", "。", "！", "!", "? ", "?\n"):
            if sep in clean:
                clean = clean.split(sep, 1)[0].strip()
                break
        if len(clean) <= max_len:
            return clean
        return clean[: max_len - 1].rstrip() + "…"

    decision_display = translate_decision(report.decision, lg)
    decision_head, decision_tail = _decision_parts(decision_display)
    primary = getattr(getattr(report, "agent_classification", None), "primary_agent_profile", None)
    takeaway_main, takeaway_posture = executive_takeaway_lines(primary, lg)

    def _primary_risk_narrative() -> str:
        meth = report.methodology
        drivers_list = (meth.top_risk_drivers if meth else None) or []
        if drivers_list:
            d0 = drivers_list[0]
            expl = driver_explanation(d0, lg)
            headline = translate_scenario_title(d0, lg)
            if lg == "es":
                return f"La lectura dominante del riesgo orbita en «{escape(headline)}». {escape(expl)}"
            return f'The dominant risk view centers on “{escape(headline)}”. {escape(expl)}'
        scenarios = report.threat_scenarios or []
        if scenarios:
            s0 = scenarios[0]
            title = translate_scenario_title(s0.title, lg)
            bi = _one_liner(s0.business_impact or s0.technical_impact or "", 220)
            if bi:
                if lg == "es":
                    return f"La narrativa principal sigue «{escape(title)}». {escape(bi)}"
                return f'The primary narrative follows “{escape(title)}”. {escape(bi)}'
            if lg == "es":
                return f"La narrativa principal sigue «{escape(title)}»."
            return f'The primary narrative follows “{escape(title)}”.'
        return escape(t("narrative.fallback", lg))

    primary_narrative_html = _primary_risk_narrative()

    top_drivers_html = ""
    if report.methodology and report.methodology.top_risk_drivers:
        for i, d in enumerate(report.methodology.top_risk_drivers[:5], start=1):
            title_disp = translate_scenario_title(d, lg)
            expl = driver_explanation(d, lg)
            top_drivers_html += f"""
            <div class="driver-row">
              <div class="driver-idx">{i}</div>
              <div class="driver-body">
                <div class="driver-title">{escape(title_disp)}</div>
                <div class="driver-expl">{escape(expl)}</div>
              </div>
            </div>
            """
    elif report.threat_scenarios:
        for i, s in enumerate(report.threat_scenarios[:5], start=1):
            title_disp = translate_scenario_title(s.title, lg)
            expl = _one_liner(s.business_impact or s.technical_impact, 200) or driver_explanation(s.title, lg)
            top_drivers_html += f"""
            <div class="driver-row">
              <div class="driver-idx">{i}</div>
              <div class="driver-body">
                <div class="driver-title">{escape(title_disp)}</div>
                <div class="driver-expl">{escape(expl)}</div>
              </div>
            </div>
            """
    else:
        significant = [x for x in report.findings if x.severity in {"CRITICAL", "HIGH", "MEDIUM"}]
        for i, f in enumerate(significant[:5], start=1):
            expl = _one_liner(f.description, 200) or t("finding.desc_fallback", lg)
            top_drivers_html += f"""
            <div class="driver-row">
              <div class="driver-idx">{i}</div>
              <div class="driver-body">
                <div class="driver-title">{escape(f.title)}</div>
                <div class="driver-expl">{escape(expl)}</div>
              </div>
            </div>
            """

    def _bar_colored(percent: int, color: str) -> str:
        pct = max(0, min(100, int(percent)))
        return f'<div class="bar"><div class="bar-fill" style="width:{pct}%; background:{escape(color)}"></div></div>'

    def _exposure_label_and_color(exposure_percent: int) -> tuple[str, str, str]:
        if exposure_percent >= 75:
            return "HIGH exposure", "var(--high)", "high"
        if exposure_percent >= 50:
            return "ELEVATED exposure", "var(--medium)", "elevated"
        if exposure_percent >= 25:
            return "MODERATE exposure", "var(--cyan)", "moderate"
        return "CONTROLLED exposure", "var(--ok)", "controlled"

    domain_html = ""
    for domain, domain_score in sorted(report.domain_scores.items()):
        exposure_percent = max(0, min(100, 100 - int(domain_score)))
        label, color, klass = _exposure_label_and_color(exposure_percent)
        label = translate_exposure_label(label, lg)
        tech_hint = escape(t("domain.tech_score", lg, score=domain_score))
        domain_html += f"""
        <div class="domain">
          <div class="domain-row">
            <div class="domain-left">
              <div class="domain-name">{escape(domain)}</div>
              <div class="domain-exposure {klass}">{escape(label)}</div>
            </div>
            <div class="domain-right">
              <span class="exp-pct">{exposure_percent}%</span>
            </div>
          </div>
          <div class="domain-bar-wrap" title="{tech_hint}">
            {_bar_colored(exposure_percent, color)}
          </div>
        </div>
        """

    def surface_card(title_key: str, items: list[str]) -> str:
        items = [str(x) for x in (items or [])]
        count = len(items)
        shown = items[:4]
        more = count - len(shown)
        title = t(title_key, lg)
        line = " · ".join(escape(x) for x in shown) if shown else f"<span class='muted'>{escape(t('not_detected', lg))}</span>"
        expand_block = ""
        if more > 0:
            rest = items[4:]
            li_html = "".join(f"<li>{escape(x)}</li>" for x in rest)
            summary_txt = f"Ver {more} más" if lg == "es" else f"Show {more} more"
            expand_block = f"""
          <details class="surface-more">
            <summary>{escape(summary_txt)}</summary>
            <ul>{li_html}</ul>
          </details>
            """
        return f"""
        <div class="surface-card">
          <div class="surface-head">
            <div class="surface-title">{escape(title)}</div>
            <div class="surface-count">{escape(t("surface.count", lg, n=count))}</div>
          </div>
          <div class="surface-items">{line}</div>
          {expand_block}
        </div>
        """

    operational_surface_html = "".join(
        [
            surface_card("surface.llm", aibom.get("llm_providers", [])),
            surface_card("surface.tools", aibom.get("tools", [])),
            surface_card("surface.credentials", aibom.get("credentials", [])),
            surface_card("surface.external", aibom.get("external_services", [])),
            surface_card("surface.memory", aibom.get("storage", [])),
            surface_card("surface.agentic", aibom.get("agentic_capabilities", [])),
        ]
    )

    missing_controls_html = list_items(aibom.get("governance_controls_missing", []))
    detected_controls_html = list_items(aibom.get("governance_controls_detected", []))

    pcode = (report.agent_classification.primary_agent_profile if report.agent_classification else None) or ""
    pdisp = translate_profile_display(pcode, lg) if pcode else "—"
    profile_kpi_inner = ""
    if pcode:
        profile_kpi_inner = f"""
        <div class="kpi-profile-stack">
          <div class="kpi-profile-name">{escape(pdisp)}</div>
          <div class="kpi-profile-code muted"><code>{escape(pcode)}</code></div>
        </div>
        """
    else:
        profile_kpi_inner = f'<span class="muted">{escape("—")}</span>'

    architecture_snapshot_html = ""
    if report.architecture:
        comps = len(report.architecture.components or [])
        boundaries = len(report.trust_boundaries or [])
        exec_surfaces = len(report.architecture.execution_surfaces or [])
        deps = len(report.architecture.external_dependencies or [])
        persist = len(report.architecture.persistence_layers or [])
        shorts = _ARCH_SNAP_SHORT_ES if lg == "es" else _ARCH_SNAP_SHORT_EN
        vals = (comps, boundaries, exec_surfaces, deps, persist)
        arch_cells = []
        for short, ikey, val in zip(shorts, _ARCH_SNAP_I18N_KEYS, vals, strict=True):
            tip = escape(t(ikey, lg))
            arch_cells.append(
                f'<div class="arch-stat" title="{tip}">'
                f'<div class="arch-stat-value">{val}</div>'
                f'<div class="arch-stat-label">{escape(short)}</div>'
                f"</div>"
            )
        arch_stats_inner = "".join(arch_cells)
        architecture_snapshot_html = f"""
        <div class="card compact arch-card">
          <div class="section-title arch-snap-head">
            <h3>{escape(t("arch.title", lg))}</h3>
            <div class="hint">{escape(t("arch.hint", lg))}</div>
          </div>
          <div class="arch-stats">{arch_stats_inner}</div>
        </div>
        """

    governance_card_html = f"""
      <div class="card compact gov-card">
        <div class="section-title" style="margin:0 0 10px">
          <h3>{escape(t("section.governance_controls", lg))}</h3>
          <div class="hint">{escape(t("hint.governance_repo", lg))}</div>
        </div>
        <div class="label">{escape(t("label.missing_controls", lg))}</div>
        <ul>{missing_controls_html}</ul>
        <div class="label" style="margin-top:14px">{escape(t("label.detected_controls", lg))}</div>
        <ul>{detected_controls_html}</ul>
      </div>
    """

    def _scenario_badge(r: str) -> str:
        r = (r or "").lower()
        if r in {"critical"}:
            return "<span class='sev critical'>CRITICAL</span>"
        if r in {"high"}:
            return "<span class='sev high'>HIGH</span>"
        if r in {"medium"}:
            return "<span class='sev medium'>MEDIUM</span>"
        return "<span class='sev low'>LOW</span>"

    threat_html = ""
    if report.threat_scenarios:
        for s in report.threat_scenarios[:8]:
            comps_line = (
                ", ".join(translate_component_label(c, lg) for c in s.affected_components[:6])
                if s.affected_components
                else t("threat.affected_inferred", lg)
            )
            bi_raw = translate_business_impact(s.business_impact or "", lg)
            ti_raw = translate_technical_impact(s.technical_impact or "", lg)
            bi_line = _one_liner(bi_raw, 260) or _one_liner(ti_raw, 260) or t("threat.imp_fallback", lg)
            ctrls_tr = translate_required_controls(s.required_controls or [], lg)
            ctrl_items = "".join(f"<li>{escape(c)}</li>" for c in ctrls_tr[:8])
            ctrl_block = (
                f"<ul class='threat-ul'>{ctrl_items}</ul>" if ctrl_items else f"<span class='muted'>{escape(t('not_detected', lg))}</span>"
            )
            threat_html += f"""
            <div class="threat">
              <div class="threat-head">
                {_scenario_badge(s.risk_rating)}
                <div class="threat-title">{escape(translate_scenario_title(s.title, lg))}</div>
              </div>
              <div class="threat-meta muted"><span class="tlabel">{escape(t("threat.label.affected_components", lg))}</span> {escape(comps_line)}</div>
              <div class="threat-bi"><span class="tlabel">{escape(t("threat.label.business_impact", lg))}</span> {escape(bi_line)}</div>
              <div class="threat-ctrl-block"><span class="tlabel">{escape(t("threat.label.required_controls", lg))}</span>{ctrl_block}</div>
            </div>
            """

    sorted_findings = sorted(report.findings, key=_finding_sort_key)

    def evidence_block() -> str:
        if not sorted_findings:
            return f"<p class='muted'>{escape(t('evidence.no_findings', lg))}</p>"
        blocks = ""
        for idx, f in enumerate(sorted_findings, start=1):
            ev_html = ""
            evs = _sorted_evidence_items(list(f.evidence or []))
            if evs:
                ev_html += "<div class='evidence-list'>"
                for ev in evs:
                    cls = "evidence-item"
                    if classify_path(ev.file).kind == "assistant_instruction":
                        cls += " evidence-supporting"
                    ev_html += f"""
                    <div class="{cls}">
                      <div class="evidence-path"><code>{escape(ev.file)}:{ev.line}</code></div>
                      <div class="evidence-match"><code>{escape(ev.match)}</code></div>
                      <div class="evidence-excerpt">{escape(ev.excerpt)}</div>
                    </div>
                    """
                ev_html += "</div>"
            else:
                ev_html = f"<p class='muted'>{escape(t('evidence.none', lg))}</p>"

            mapping_html = ""
            if f.mappings:
                rows = ""
                for k, v in f.mappings.items():
                    if isinstance(v, list):
                        v = ", ".join(str(x) for x in v)
                    rows += f"<div class='map-row'><span class='map-k'>{escape(str(k))}</span><span class='map-v'>{escape(str(v))}</span></div>"
                mapping_html = f"<div class='mapping'>{rows}</div>"

            controls_block = ""
            if f.controls:
                c_tr = [translate_required_control(c, lg) for c in f.controls]
                citems = "".join(f"<li>{escape(c)}</li>" for c in c_tr)
                controls_block = f"<div class='finding-controls'><span class='label'>{escape(t('threat.label.required_controls', lg))}</span><ul>{citems}</ul></div>"

            blocks += f"""
            <details class="tech-finding" {'open' if idx == 1 else ''}>
              <summary>
                <span class="sev {escape(f.severity.lower())}">{escape(f.severity)}</span>
                <span class="tech-title">{escape(f.title)}</span>
                <span class="tech-meta">{escape(t("tech.domain_rule", lg, domain=f.domain, rule=f.rule_id))}</span>
              </summary>
              <div class="tech-body">
                <div class="tech-grid">
                  <div>
                    <div class="label">{escape(t("tech.label.description", lg))}</div>
                    <div class="text">{escape(f.description)}</div>
                  </div>
                  <div>
                    <div class="label">{escape(t("tech.label.recommendation", lg))}</div>
                    <div class="text">{escape(f.recommendation)}</div>
                  </div>
                </div>
                {controls_block}
                {mapping_html}
                <div class="label" style="margin-top:12px">{escape(t("tech.label.evidence", lg))}</div>
                {ev_html}
              </div>
            </details>
            """
        return blocks

    disclaimers_joined = " | ".join(translated_disclaimers(lg, report.disclaimers))
    meth_summary_raw = getattr(getattr(report, "methodology", None), "methodology_summary", "") or ""
    meth_summary_disp = escape(translate_methodology_summary(meth_summary_raw, lg))
    decision_sub = escape(decision_tail or t("kpi.decision_fallback", lg))
    drivers_fallback = f"<p class='muted'>{escape(t('findings.none', lg))}</p>"
    threat_fallback = f"<p class='muted'>{escape(t('threat.none', lg))}</p>"
    domain_fallback = f"<p class='muted'>{escape(t('domain.none', lg))}</p>"
    meth_gov = escape(methodology_governance_paragraph(lg))
    why_compact = escape(_one_liner(t("why.body", lg), 240))

    html = f"""<!doctype html>
<html lang="{escape(lg)}">
<head>
<meta charset="utf-8">
<title>{escape(t("brand.title", lg))} - {escape(report.repository)}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root {{
  --bg:#07111f; --panel:#0d1b2e; --panel2:#0a1629; --text:#e8f1ff; --muted:#94a3b8;
  --cyan:#22d3ee; --border:#1f3a5f; --soft:#0b213a;
  --risk:{risk_color};
  --critical:#ff3b3b; --high:#ff9f1c; --medium:#ffd166; --ok:#57cc99;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Arial; background:radial-gradient(circle at top left,#12385d 0,#07111f 38%,#030712 100%); color:var(--text); }}
.container {{ max-width:1180px; margin:0 auto; padding:20px 16px 32px; }}
.card {{ background:linear-gradient(180deg,rgba(16,36,61,.94),rgba(13,27,46,.94)); border:1px solid var(--border); border-radius:16px; padding:16px; box-shadow:0 16px 45px rgba(0,0,0,.26); }}
.card.compact {{ padding:14px; }}
.kicker {{ color:var(--cyan); text-transform:uppercase; letter-spacing:.14em; font-size:11px; font-weight:800; }}
h1 {{ margin:6px 0 8px; font-size:26px; line-height:1.12; font-weight:900; }}
.header-block {{ margin-bottom:12px; }}
.repo-line {{ font-size:15px; color:#e2e8f0; margin-top:4px; }}
.repo-line strong {{ color:#f8fafc; }}
.mode-line {{ margin-top:8px; font-size:13px; color:var(--muted); line-height:1.45; }}

.kpis {{ display:grid; grid-template-columns:1.5fr 1fr 1fr 1.35fr; gap:10px; margin-top:10px; }}
.kpi {{ border:1px solid #1f3a5f; background:linear-gradient(180deg,rgba(11,33,58,.72),rgba(10,22,41,.72)); border-radius:14px; padding:12px; min-height:108px; }}
.kpi .label {{ color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.1em; font-weight:800; }}
.kpi .value {{ margin-top:6px; font-size:20px; font-weight:900; line-height:1.12; }}
.kpi .value.big {{ font-size:22px; line-height:1.1; }}
.kpi .sub {{ margin-top:4px; color:#cbd5e1; font-size:12px; line-height:1.35; }}
.kpi.decision {{ border-color:var(--risk); }}
.kpi.decision .value {{ color:var(--risk); }}
.kpi.risk .value {{ color:var(--risk); }}
.kpi.score .value {{ color:var(--risk); }}
.kpi-profile-stack {{ margin-top:6px; }}
.kpi-profile-name {{ font-size:15px; font-weight:800; color:#e8f1ff; line-height:1.2; }}
.kpi-profile-code {{ margin-top:4px; font-size:11px; }}

.exec-full {{ margin-top:12px; }}
.callout {{ border:1px solid #244c73; background:linear-gradient(180deg,rgba(13,35,60,.88),rgba(10,22,41,.88)); border-radius:14px; padding:14px 16px; }}
.callout .title {{ font-weight:900; font-size:13px; letter-spacing:.08em; text-transform:uppercase; color:#dbeafe; }}
.callout .text {{ margin-top:8px; color:#e2e8f0; font-size:14px; line-height:1.5; }}
.callout .tagline {{ margin-top:8px; color:#cbd5e1; font-size:13px; line-height:1.45; }}
.callout .why-mini {{ margin-top:10px; padding-top:10px; border-top:1px solid rgba(148,163,184,.2); font-size:12px; color:var(--muted); line-height:1.45; }}

.narrative-strip {{ margin-top:10px; border:1px solid #1e3a5f; background:rgba(8,22,41,.55); border-radius:14px; padding:12px 16px; }}
.narrative-strip .nl {{ font-size:14px; color:#e2e8f0; line-height:1.5; font-weight:600; }}

.section {{ margin-top:12px; }}
.section-title {{ display:flex; align-items:baseline; justify-content:space-between; gap:10px; margin:0 0 8px; }}
.section-title h3 {{ margin:0; font-size:15px; font-weight:900; }}
.section-title .hint {{ color:var(--muted); font-size:12px; max-width:62%; text-align:right; }}

.drivers {{ display:flex; flex-direction:column; gap:8px; }}
.driver-row {{ display:flex; gap:12px; align-items:flex-start; border:1px solid #1e3a5f; background:#081629; border-radius:12px; padding:10px 12px; }}
.driver-idx {{ flex:0 0 28px; height:28px; border-radius:8px; background:rgba(34,211,238,.12); border:1px solid rgba(34,211,238,.35); color:var(--cyan); font-weight:900; font-size:13px; display:flex; align-items:center; justify-content:center; }}
.driver-body {{ min-width:0; flex:1; }}
.driver-title {{ font-weight:900; color:#f1f5f9; font-size:14px; line-height:1.25; }}
.driver-expl {{ margin-top:4px; color:#cbd5e1; font-size:13px; line-height:1.4; }}

.controls-row {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:10px; }}
.checklist {{ border:1px solid #1f3a5f; background:linear-gradient(180deg,rgba(11,33,58,.7),rgba(10,22,41,.7)); border-radius:14px; padding:14px; }}
.checklist .items {{ display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-top:8px; }}
.check {{ display:flex; gap:8px; align-items:flex-start; color:#dbeafe; font-size:12px; }}
.tick {{ width:16px; height:16px; border-radius:5px; display:inline-flex; align-items:center; justify-content:center; background:rgba(87,204,153,.14); border:1px solid rgba(87,204,153,.45); color:var(--ok); font-weight:900; flex:0 0 auto; margin-top:2px; font-size:11px; }}

.arch-gov-row {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:10px; }}

.arch-card {{ padding:12px 14px; }}
.arch-snap-head {{ margin:0 0 8px !important; align-items:flex-end; }}
.arch-snap-head h3 {{ font-size:15px; }}
.arch-snap-head .hint {{ max-width:58%; font-size:11px; line-height:1.35; }}
.arch-stats {{
  display:grid;
  grid-template-columns:repeat(5, minmax(0, 1fr));
  gap:12px;
}}
.arch-stat {{
  min-height:82px;
  padding:14px 16px;
  border-radius:16px;
  border:1px solid #173154;
  background:rgba(7,17,31,.32);
  display:flex;
  flex-direction:column;
  justify-content:space-between;
  gap:6px;
}}
.arch-stat-label {{
  font-size:11px;
  letter-spacing:0.08em;
  text-transform:uppercase;
  color:var(--muted);
  line-height:1.2;
  font-weight:800;
}}
.arch-stat-value {{
  font-size:28px;
  font-weight:800;
  color:var(--text);
  line-height:1;
  letter-spacing:-0.02em;
}}

.surface {{ display:grid; grid-template-columns:repeat(3, 1fr); gap:10px; }}
.surface-card {{ border:1px solid #1f3a5f; background:linear-gradient(180deg,rgba(16,36,61,.72),rgba(13,27,46,.72)); border-radius:14px; padding:12px; min-height:100px; }}
.surface-head {{ display:flex; align-items:baseline; justify-content:space-between; gap:8px; }}
.surface-title {{ font-weight:900; font-size:13px; }}
.surface-count {{ color:var(--muted); font-size:11px; }}
.surface-items {{ margin-top:8px; color:#dbeafe; font-size:12px; line-height:1.4; }}
.surface-more {{ margin:0; }}
.surface-more summary {{
  cursor:pointer;
  color:var(--cyan);
  font-size:12px;
  margin-top:8px;
  font-weight:700;
  list-style-position:outside;
}}
.surface-more summary:hover {{ text-decoration:underline; color:#67e8f9; }}
.surface-more ul {{ margin:8px 0 0; padding-left:16px; }}
.surface-more li {{ font-size:12px; color:var(--muted); margin:4px 0; line-height:1.35; }}

.muted {{ color:var(--muted); }}
.bar {{ height:10px; background:#0a1322; border-radius:999px; overflow:hidden; border:1px solid #173154; }}
.bar-fill {{ height:100%; background:linear-gradient(90deg,#f97316,#22c55e); }}
.domain {{ margin:10px 0; }}
.domain-row {{ display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:4px; }}
.domain-left {{ display:flex; flex-direction:column; gap:2px; }}
.domain-name {{ font-weight:900; color:#e8f1ff; font-size:14px; }}
.domain-exposure {{ font-size:11px; font-weight:900; letter-spacing:.02em; }}
.domain-exposure.high {{ color:var(--high); }}
.domain-exposure.elevated {{ color:var(--medium); }}
.domain-exposure.moderate {{ color:var(--cyan); }}
.domain-exposure.controlled {{ color:var(--ok); }}
.domain-right {{ text-align:right; }}
.exp-pct {{ font-size:18px; font-weight:900; color:#e8f1ff; }}
.domain-bar-wrap {{ cursor:help; }}

.threats {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; }}
.threat {{ border:1px solid #1e3a5f; background:#081629; border-radius:12px; padding:10px 12px; }}
.threat-head {{ display:flex; gap:8px; align-items:center; flex-wrap:wrap; }}
.threat-title {{ font-weight:900; font-size:13px; flex:1; min-width:0; }}
.threat-meta {{ margin-top:6px; font-size:11px; line-height:1.35; }}
.threat-bi {{ margin-top:8px; font-size:12px; color:#cbd5e1; line-height:1.4; }}
.threat-ctrl-block {{ margin-top:8px; font-size:12px; color:#dbeafe; }}
.threat-ul {{ margin:4px 0 0; padding-left:18px; }}
.threat-ul li {{ margin:3px 0; font-size:11px; }}
.tlabel {{ font-weight:800; color:#94a3b8; margin-right:6px; }}

.sev {{ font-size:10px; padding:4px 7px; border-radius:999px; font-weight:900; line-height:1; border:1px solid transparent; flex:0 0 auto; }}
.sev.high {{ background:rgba(255,159,28,.14); color:#ffb84d; border-color:rgba(255,159,28,.45); }}
.sev.medium {{ background:rgba(255,209,102,.16); color:#ffe08a; border-color:rgba(255,209,102,.45); }}
.sev.critical {{ background:rgba(255,59,59,.14); color:#ff8a8a; border-color:rgba(255,59,59,.45); }}
.sev.low {{ background:rgba(87,204,153,.12); color:#a7f3d0; border-color:rgba(87,204,153,.35); }}

.tech {{ border:1px solid #1f3a5f; background:linear-gradient(180deg,rgba(16,36,61,.72),rgba(13,27,46,.72)); border-radius:14px; padding:14px; }}
.tech details {{ border:1px solid #1e3a5f; border-radius:12px; background:#081629; padding:8px 10px; }}
.tech details + details {{ margin-top:8px; }}
.tech summary {{ cursor:pointer; list-style:none; display:flex; flex-wrap:wrap; align-items:center; gap:8px; }}
.tech summary::-webkit-details-marker {{ display:none; }}
.tech-title {{ font-weight:900; font-size:13px; }}
.tech-meta {{ color:var(--muted); font-size:11px; }}
.tech-body {{ margin-top:8px; }}
.tech-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; }}
.label {{ color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.08em; font-weight:900; }}
.text {{ color:#cbd5e1; font-size:12px; line-height:1.45; margin-top:4px; }}
.finding-controls ul {{ margin:4px 0 0; padding-left:18px; }}
.finding-controls li {{ font-size:12px; color:#dbeafe; margin:3px 0; }}
.evidence-list {{ display:grid; gap:8px; margin-top:6px; }}
.evidence-item {{ border:1px solid #173154; background:rgba(7,17,31,.35); border-radius:10px; padding:8px; }}
.evidence-supporting {{ opacity:.88; border-style:dashed; }}
.evidence-path {{ color:#dbeafe; font-size:11px; }}
.evidence-match {{ margin-top:4px; color:#e8f1ff; font-size:11px; }}
.evidence-excerpt {{ margin-top:4px; color:#cbd5e1; font-size:11px; line-height:1.35; }}
.mapping {{ margin-top:8px; border:1px solid #173154; background:rgba(7,17,31,.25); border-radius:10px; padding:8px; }}
.map-row {{ display:flex; justify-content:space-between; gap:8px; margin:4px 0; color:#cbd5e1; font-size:11px; }}

.footer {{ margin-top:14px; color:var(--muted); font-size:12px; line-height:1.55; }}
.footer .meth-pill {{ margin-top:10px; padding:12px 14px; border-radius:12px; border:1px solid #244c73; background:rgba(13,35,60,.5); color:#cbd5e1; }}

ul {{ margin:6px 0 0; padding-left:18px; }}
li {{ margin:4px 0; color:#dbeafe; font-size:12px; }}

@media (max-width:1050px) {{
  .kpis {{ grid-template-columns:1fr 1fr; }}
  .controls-row, .arch-gov-row {{ grid-template-columns:1fr; }}
  .surface {{ grid-template-columns:1fr 1fr; }}
  .arch-stats {{ grid-template-columns:repeat(3, 1fr); }}
  .threats {{ grid-template-columns:1fr; }}
}}
@media (max-width:700px) {{
  .surface {{ grid-template-columns:1fr; }}
  .arch-stats {{ grid-template-columns:repeat(2, 1fr); }}
  .checklist .items {{ grid-template-columns:1fr; }}
  .tech-grid {{ grid-template-columns:1fr; }}
}}
</style>
</head>
<body>
<div class="container">
  <header class="header-block">
    <div class="kicker">{escape(t("brand.title", lg))}</div>
    <h1>{escape(t("page.h1", lg))}</h1>
    <div class="repo-line"><strong>{escape(t("label.repository", lg))}:</strong> {escape(report.repository)}</div>
    <div class="mode-line">{escape(t("header.mode_line", lg))}</div>
  </header>

  <div class="kpis">
    <div class="kpi decision">
      <div class="label">{escape(t("kpi.recommended_decision", lg))}</div>
      <div class="value big">{escape(decision_head)}</div>
      <div class="sub">{decision_sub}</div>
    </div>
    <div class="kpi score">
      <div class="label">{escape(t("kpi.governance_score", lg))}</div>
      <div class="value">{report.score}/100</div>
      {_bar(report.score)}
      <div class="sub muted">{escape(t("kpi.score_sub", lg))}</div>
    </div>
    <div class="kpi risk">
      <div class="label">{escape(t("kpi.risk_level", lg))}</div>
      <div class="value">{escape(report.risk_level)}</div>
      <div class="sub muted">{escape(t("kpi.risk_sub", lg))}</div>
    </div>
    <div class="kpi profile-kpi">
      <div class="label">{escape(t("kpi.primary_profile", lg))}</div>
      <div class="value" style="font-size:15px;font-weight:800">{profile_kpi_inner}</div>
    </div>
  </div>

  <div class="exec-full">
    <div class="callout">
      <div class="title">{escape(t("section.executive_takeaway", lg))}</div>
      <div class="text">“{escape(takeaway_main)}”</div>
      <div class="tagline"><strong>{escape(takeaway_posture)}</strong></div>
      <div class="tagline muted">{escape(t("takeaway.verdict_line", lg))}</div>
      <div class="why-mini">{why_compact}</div>
    </div>
  </div>

  <div class="section">
    <div class="section-title">
      <h3>{escape(t("section.primary_narrative", lg))}</h3>
      <div class="hint">{escape(t("hint.primary_narrative", lg))}</div>
    </div>
    <div class="narrative-strip"><p class="nl">{primary_narrative_html}</p></div>
  </div>

  <div class="section">
    <div class="section-title">
      <h3>{escape(t("drivers.title", lg))}</h3>
      <div class="hint">{escape(t("hint.top_risk_drivers_exec", lg))}</div>
    </div>
    <div class="drivers">
      {top_drivers_html or drivers_fallback}
    </div>
  </div>

  <div class="section">
    <div class="section-title">
      <h3>{escape(t("section.min_controls", lg))}</h3>
      <div class="hint">{escape(t("hint.min_controls", lg))}</div>
    </div>
    <div class="controls-row">
      <div class="checklist">
        <div class="label">{escape(t("checklist.title", lg))}</div>
        <div class="items">
          <div class="check"><span class="tick">✓</span><span class="t">{escape(t("check.vm", lg))}</span></div>
          <div class="check"><span class="tick">✓</span><span class="t">{escape(t("check.keys", lg))}</span></div>
          <div class="check"><span class="tick">✓</span><span class="t">{t("check.scope", lg, scope="<code>scope.yaml</code>")}</span></div>
          <div class="check"><span class="tick">✓</span><span class="t">{escape(t("check.approval", lg))}</span></div>
          <div class="check"><span class="tick">✓</span><span class="t">{escape(t("check.egress", lg))}</span></div>
          <div class="check"><span class="tick">✓</span><span class="t">{escape(t("check.allowlist", lg))}</span></div>
          <div class="check"><span class="tick">✓</span><span class="t">{escape(t("check.kill", lg))}</span></div>
          <div class="check"><span class="tick">✓</span><span class="t">{escape(t("check.audit", lg))}</span></div>
        </div>
      </div>
    </div>
  </div>

  <div class="section">
    <div class="arch-gov-row">
      {architecture_snapshot_html if architecture_snapshot_html else f'<div class="card compact"><p class="muted">{escape(t("arch.none", lg))}</p></div>'}
      {governance_card_html}
    </div>
  </div>

  <div class="section">
    <div class="section-title">
      <h3>{escape(t("section.operational_surface", lg))}</h3>
      <div class="hint">{escape(t("hint.operational_surface", lg))}</div>
    </div>
    <div class="surface">
      {operational_surface_html}
    </div>
  </div>

  <div class="section">
    <div class="section-title">
      <h3>{escape(t("section.domain_exposure", lg))}</h3>
      <div class="hint">{escape(t("hint.domain_exposure", lg))}</div>
    </div>
    <div class="card compact">
      {domain_html or domain_fallback}
    </div>
  </div>

  <div class="section">
    <div class="section-title">
      <h3>{escape(t("section.threat_scenarios", lg))}</h3>
      <div class="hint">{escape(t("hint.threat_scenarios", lg))}</div>
    </div>
    <div class="threats">
      {threat_html or threat_fallback}
    </div>
  </div>

  <div class="section">
    <div class="section-title">
      <h3>{escape(t("section.technical_evidence", lg))}</h3>
      <div class="hint">{escape(t("hint.technical_evidence", lg))}</div>
    </div>
    <div class="tech">
      {evidence_block()}
    </div>
  </div>

  <footer class="footer">
    <div><strong>{escape(t("footer.methodology", lg))}</strong></div>
    <div class="meth-pill">{meth_gov}</div>
    <div style="margin-top:10px">“{escape(t("footer.static_review", lg))}”</div>
    <div style="margin-top:8px">{meth_summary_disp}</div>
    <div style="margin-top:8px">{escape(disclaimers_joined)}</div>
  </footer>
</div>
</body>
</html>"""
    return html


def write_html(report: AuditReport, path: str | Path, lang: str = "en") -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(render_html(report, lang=lang), encoding="utf-8")
