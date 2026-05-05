import json
from pathlib import Path

from cyberprok_auditor.cli import main
from cyberprok_auditor.engine import audit_repo
from cyberprok_auditor.html_report import render_html, write_html
from cyberprok_auditor.i18n import (
    bilingual_output_paths,
    t,
    translate_business_impact,
    translate_required_control,
)
from cyberprok_auditor.reporter import markdown, write_json, write_markdown


def test_t_fallback_unknown_key():
    assert t("nonexistent.key.xyz999", "es") == "nonexistent.key.xyz999"
    assert t("nonexistent.key.xyz999", "en") == "nonexistent.key.xyz999"


def test_markdown_spanish_decision_label():
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    md = markdown(report, lang="es")
    assert "Decisión recomendada" in md


def test_html_spanish_page_heading():
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    html = render_html(report, lang="es")
    assert "Revisión de riesgo previa" in html
    assert "Narrativa principal" in html or "Principales impulsores" in html


def test_both_generates_en_es_html(tmp_path):
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    base = tmp_path / "dash.html"
    h_en, h_es = bilingual_output_paths(base)
    write_html(report, h_en, lang="en")
    write_html(report, h_es, lang="es")
    body_en = h_en.read_text(encoding="utf-8")
    body_es = h_es.read_text(encoding="utf-8")
    assert "Top risk drivers" in body_en or "Executive takeaway" in body_en
    assert "Principales impulsores" in body_es or "Mensaje ejecutivo" in body_es


def test_audit_main_lang_both_outputs(tmp_path):
    repo = str(Path(__file__).resolve().parents[1] / "examples" / "demo-agent")
    md = tmp_path / "rep.md"
    html = tmp_path / "d.html"
    json_path = tmp_path / "out.json"
    rc = main(
        [
            "audit",
            repo,
            "--lang",
            "both",
            "--output",
            str(md),
            "--html",
            str(html),
            "--json",
            str(json_path),
        ]
    )
    assert rc == 0
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data.get("language") == "both"
    md_en, md_es = bilingual_output_paths(md)
    html_en, html_es = bilingual_output_paths(html)
    assert md_en.is_file() and md_es.is_file()
    assert html_en.is_file() and html_es.is_file()


def test_quick_lang_es(capsys):
    repo = str(Path(__file__).resolve().parents[1] / "examples" / "demo-agent")
    rc = main(["quick", repo, "--lang", "es"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Repositorio" in out
    assert "Seguridad" in out


def test_write_json_adds_language_en(tmp_path):
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    p = tmp_path / "lang.json"
    write_json(report, p, language="en")
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data.get("language") == "en"


def test_spanish_threat_executive_strings_in_html():
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    html = render_html(report, lang="es")
    assert "System compromise" not in html
    assert "Compromiso del sistema" in html
    assert "Aprobación humana" in html


def test_translate_business_impact_known_string():
    en = "System compromise, destructive actions, compliance violations, and incident response cost."
    assert translate_business_impact(en, "en") == en
    es = translate_business_impact(en, "es")
    assert "Compromiso del sistema" in es


def test_translate_required_control_chain():
    s = "Machine-readable scope.yaml · Human approval for active actions"
    out = translate_required_control(s, "es")
    assert "scope.yaml" in out
    assert "Aprobación humana" in out


def test_markdown_spanish_threat_controls(tmp_path):
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    from cyberprok_auditor.reporter import markdown

    md = markdown(report, lang="es")
    assert "Lista permitida" in md or "Aprobación humana" in md


def test_write_markdown_lang_kwarg(tmp_path):
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    out = tmp_path / "r.md"
    write_markdown(report, out, lang="es")
    text = out.read_text(encoding="utf-8")
    assert "Hallazgos" in text or "Decisión ejecutiva" in text
