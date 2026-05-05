# Cyberprok Agentic Risk Auditor

**Pre-installation static risk auditor for AI agents and LLM-powered tools.**

> Before running an AI agent from GitHub, audit the autonomy you are about to give it.

AI agents are not just libraries. They may execute commands, use browsers, call external tools, store memory, process sensitive data, consume API keys, and interact with systems.

This project helps security teams, CIOs, CISOs, auditors, consultants, and founders answer a simple question before installation:

**What can this agent touch, send, remember, execute, and who does it obey?**

---

## Executive value

Cyberprok Agentic Risk Auditor translates technical indicators into an executive decision:

- **Do not install**
- **Lab only**
- **Conditional adoption**
- **Adopt with controls**

It generates an **AIBOM - AI Agent Bill of Materials**:

- LLM providers
- Tools
- Credentials
- External services
- Storage and memory
- Docker surface
- Agentic capabilities
- Governance controls detected
- Governance controls missing

**SBOM tells you what software you have. AIBOM tells you what autonomy you are about to give away.**

---

## Safety principles

This auditor is intentionally safe by design:

- **No code execution**
- **No dependency installation**
- **No Docker run**
- **No API keys**
- **No network calls**
- **Static analysis only**

---

## Installation

### Local development

```bash
git clone https://github.com/cyberprok/agentic-risk-auditor.git
cd agentic-risk-auditor
python -m pip install -e .
```

### After publishing

```bash
pipx install cyberprok-agentic-risk-auditor
```

---

## Usage

Full audit:

```bash
cyberprok-auditor audit ./repos/PentAGI --html ./reports/pentagi-dashboard.html --json ./reports/pentagi.json --output ./reports/pentagi-report.md
```

Quick executive result:

```bash
cyberprok-auditor quick ./repos/PentAGI
```

Compare multiple tools:

```bash
cyberprok-auditor compare ./repos/PentAGI ./repos/PentestGPT ./repos/PentestAgent
```

---

## What it detects

1. Agentic autonomy
2. Multi-agent orchestration
3. Command execution
4. Offensive security tooling
5. Docker and container privilege surface
6. MCP, plugins, connectors and tool registries
7. Identity, tokens and API keys
8. External connections and egress
9. Sensitive data and privacy
10. Memory, loot and persistence
11. Prompt injection and goal hijacking indicators
12. Scope enforcement
13. Human approval
14. Kill switch / emergency stop
15. Auditability and evidence
16. Supply chain risk indicators

---

## Framework-aware mapping

Findings are mapped to:

- NIST AI RMF: Govern, Map, Measure, Manage
- ISO/IEC 42001
- ISO/IEC 23894
- OWASP LLM Top 10
- OWASP Agentic AI risks
- OWASP APTS
- MITRE ATLAS
- EU AI Act governance hints
- Google SAIF principles

This tool **does not certify compliance**. It maps findings to frameworks to support risk review and decision-making.

---

## Disclaimers

This tool does not certify compliance.

This tool does not claim the target project is malicious or insecure.

Findings identify capabilities and governance gaps that should be reviewed before corporate adoption.

**Severity and decision guidance**

- **CRITICAL** is reserved for explicit malicious or destructive indicators (e.g., malware/backdoor behavior, secret theft, destructive execution, or clearly malicious intent).
- **HIGH** means the tool has significant agentic capabilities and should be used only in an isolated lab with controls.

---

## License

MIT License. See [LICENSE](LICENSE).
