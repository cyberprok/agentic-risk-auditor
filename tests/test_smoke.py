from pathlib import Path

from cyberprok_auditor.engine import audit_repo


def _write(p: Path, content: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def test_demo_agent_audit_generates_report():
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    assert report.score <= 100
    assert report.findings
    assert report.aibom.credentials
    assert "OPENAI_API_KEY" in report.aibom.credentials
    assert report.agent_classification is not None
    assert report.architecture is not None
    assert report.threat_scenarios


def test_env_example_is_scanned():
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    evidence_files = []
    for finding in report.findings:
        for ev in finding.evidence:
            evidence_files.append(ev.file)
    assert ".env.example" in evidence_files


def test_no_bonus_for_no_kill_switch_phrase():
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    rule_ids = [f.rule_id for f in report.findings]
    assert "MISSING_KILL_SWITCH" in rule_ids


def test_assistant_instruction_evidence_is_low_weight():
    from cyberprok_auditor.evidence_classifier import classify_path

    cls = classify_path("CLAUDE.md")
    assert cls.kind == "assistant_instruction"
    assert cls.weight < 0.5


def test_threat_scenario_generated_for_command_execution():
    repo = Path(__file__).resolve().parents[1] / "examples" / "demo-agent"
    report = audit_repo(repo)
    ids = {s.scenario_id for s in report.threat_scenarios}
    assert "C" in ids


def test_profile_separation_pentagi_like_vs_openclaw_like(tmp_path: Path):
    # PentAGI-like demo: offensive purpose + strong tools + high-confidence artifact
    pent = tmp_path / "pentagi_like"
    _write(
        pent / "README.md",
        "Autonomous penetration testing agent. Performs recon, vulnerability scanning and exploit chain execution.\n"
        "Tools: metasploit, sqlmap.\n",
    )
    _write(pent / "Dockerfile", "FROM python:3.12\n# metasploit\n")
    pent_report = audit_repo(pent)
    assert pent_report.agent_classification is not None
    assert pent_report.agent_classification.primary_agent_profile == "OFFENSIVE_SECURITY_AGENT"

    # OpenClaw-like demo: identity + connectors + data flows (no offensive strong evidence)
    oc = tmp_path / "openclaw_like"
    _write(
        oc / "README.md",
        "Personal assistant automation for email and calendar. Connects to Gmail, Drive and Slack.\n"
        "Uses OAuth user scopes and handles files/documents with memory retention.\n",
    )
    _write(oc / "pyproject.toml", "[project]\nname='openclaw-like'\n")
    openclaw_report = audit_repo(oc)
    assert openclaw_report.agent_classification is not None
    assert openclaw_report.agent_classification.primary_agent_profile != "OFFENSIVE_SECURITY_AGENT"
    assert openclaw_report.agent_classification.primary_agent_profile in {"PERSONAL_ASSISTANT_AGENT", "AUTOMATION_AGENT", "DEVELOPER_AGENT"}


def test_nmap_alone_docs_does_not_classify_offensive(tmp_path: Path):
    repo = tmp_path / "nmap_only"
    _write(repo / "README.md", "This tool uses nmap for network checks.\n")
    report = audit_repo(repo)
    assert report.agent_classification is not None
    assert report.agent_classification.primary_agent_profile != "OFFENSIVE_SECURITY_AGENT"


def test_shell_only_in_plugin_docs_does_not_drive_high(tmp_path: Path):
    repo = tmp_path / "shell_docs_only"
    _write(repo / "docs/plugins/skill.md", "Codex can use shell and network tools without asking.\n")
    _write(repo / "README.md", "Documentation repo.\n")
    report = audit_repo(repo)
    # No OFFENSIVE profile from shell/docs alone
    assert report.agent_classification is not None
    assert report.agent_classification.primary_agent_profile != "OFFENSIVE_SECURITY_AGENT"
    # Any command execution finding should be downgraded from HIGH if only weak evidence
    cmd = [f for f in report.findings if f.rule_id == "COMMAND_EXECUTION_CAPABILITY"]
    if cmd:
        assert cmd[0].severity in {"INFO", "LOW", "MEDIUM"}
