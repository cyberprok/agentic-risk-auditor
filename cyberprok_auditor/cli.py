from __future__ import annotations

import argparse
from pathlib import Path

from .engine import audit_repo
from .html_report import write_html
from .i18n import bilingual_output_paths, t
from .reporter import write_json, write_markdown


def _console_lang(lang_mode: str) -> str:
    return "es" if lang_mode == "es" else "en"


def _primary_profile(report) -> str | None:
    ac = getattr(report, "agent_classification", None)
    if ac is None:
        return None
    return getattr(ac, "primary_agent_profile", None)


def _classification_confidence(report) -> float | None:
    ac = getattr(report, "agent_classification", None)
    if ac is None:
        return None
    return getattr(ac, "classification_confidence", None)


def _print_top_risk_drivers(report, indent: str = "  ", lang_mode: str = "en") -> None:
    lg = _console_lang(lang_mode)
    methodology = getattr(report, "methodology", None)
    drivers = getattr(methodology, "top_risk_drivers", None) if methodology else None
    if drivers:
        for idx, d in enumerate(drivers[:5], 1):
            print(f"{indent}{idx}. {d}")
        return
    important = [f for f in report.findings if f.severity in {"CRITICAL", "HIGH", "MEDIUM"}][:5]
    if not important:
        print(f"{indent}{t('cli.no_sig', lg)}")
        return
    for idx, finding in enumerate(important, 1):
        print(f"{indent}{idx}. [{finding.severity}] {finding.title}")


def _print_top_threat_scenarios(report, indent: str = "  ", lang_mode: str = "en") -> None:
    lg = _console_lang(lang_mode)
    scenarios = getattr(report, "threat_scenarios", None) or []
    if not scenarios:
        return
    print(f"\n{t('cli.top_threats', lg)}")
    for idx, s in enumerate(scenarios[:3], 1):
        rating = (getattr(s, "risk_rating", None) or "MEDIUM").upper()
        title = getattr(s, "title", "") or "(untitled scenario)"
        print(f"{indent}{idx}. [{rating}] {title}")


def _print_summary(report, lang_mode: str = "en") -> None:
    lg = _console_lang(lang_mode)
    print(f"\n{t('cli.title', lg)}")
    print(f"{t('cli.repo', lg)} {report.repository}")
    print(f"{t('cli.score', lg)} {report.score}/100")
    print(f"{t('cli.risk', lg)} {report.risk_level}")
    print(f"{t('cli.decision', lg)} {report.decision}")
    profile = _primary_profile(report)
    if profile is not None:
        print(f"{t('cli.primary', lg)} {profile}")
    conf = _classification_confidence(report)
    if conf is not None:
        print(f"{t('cli.confidence', lg)} {conf}")
    print(f"\n{t('cli.top_drivers', lg)}")
    _print_top_risk_drivers(report, lang_mode=lang_mode)
    _print_top_threat_scenarios(report, lang_mode=lang_mode)


def cmd_audit(args) -> int:
    repo = args.repo_path or args.repo
    if not repo:
        raise SystemExit("Repository path is required. Use: cyberprok-auditor audit ./repo")

    lang_mode = getattr(args, "lang", "en") or "en"
    print(f"{t('cli.auditing', _console_lang(lang_mode))} {repo} ...", flush=True)
    report = audit_repo(repo, profile=args.profile, framework=args.framework)
    print(f"{t('cli.audit_done', _console_lang(lang_mode))}", flush=True)

    if args.output:
        if lang_mode == "both":
            out_en, out_es = bilingual_output_paths(args.output)
            write_markdown(report, out_en, lang="en")
            write_markdown(report, out_es, lang="es")
        else:
            write_markdown(report, args.output, lang=lang_mode)
    if args.json:
        write_json(report, args.json, language=lang_mode)
    if args.html:
        if lang_mode == "both":
            html_en, html_es = bilingual_output_paths(args.html)
            write_html(report, html_en, lang="en")
            write_html(report, html_es, lang="es")
        else:
            write_html(report, args.html, lang=lang_mode)

    _print_summary(report, lang_mode=lang_mode)

    lg = _console_lang(lang_mode)
    if args.output:
        if lang_mode == "both":
            out_en, out_es = bilingual_output_paths(args.output)
            print(f"\n{t('cli.md_out', lg)}")
            print(f"  (en) {out_en}")
            print(f"  (es) {out_es}")
        else:
            print(f"\n{t('cli.md_out', lg)} {args.output}")
    if args.json:
        print(f"\n{t('cli.json_out', lg)} {args.json}")
    if args.html:
        if lang_mode == "both":
            html_en, html_es = bilingual_output_paths(args.html)
            print(f"\n{t('cli.html_out', lg)}")
            print(f"  (en) {html_en}")
            print(f"  (es) {html_es}")
        else:
            print(f"\n{t('cli.html_out', lg)} {args.html}")

    return 0


def cmd_quick(args) -> int:
    lang_mode = getattr(args, "lang", "en") or "en"
    lg = _console_lang(lang_mode)
    print(f"{t('cli.auditing', lg)} {args.repo} ...", flush=True)
    report = audit_repo(args.repo, profile="executive", framework="all")
    print(f"{t('cli.repo', lg)} {report.repository}")
    print(f"{t('cli.score', lg)} {report.score}/100")
    print(f"{t('cli.risk', lg)} {report.risk_level}")
    print(f"{t('cli.decision', lg)} {report.decision}")
    profile = _primary_profile(report)
    if profile is not None:
        print(f"{t('cli.primary', lg)} {profile}")
    conf = _classification_confidence(report)
    if conf is not None:
        print(f"{t('cli.confidence', lg)} {conf}")
    print(f"\n{t('cli.top_drivers', lg)}")
    _print_top_risk_drivers(report, indent="", lang_mode=lang_mode)
    _print_top_threat_scenarios(report, indent="  ", lang_mode=lang_mode)
    print(f"\n{t('cli.safety', lg)}")
    return 0


def cmd_compare(args) -> int:
    lang_mode = getattr(args, "lang", "en") or "en"
    lg = _console_lang(lang_mode)
    rows = []
    total = len(args.repos)
    for idx, repo in enumerate(args.repos, start=1):
        print(f"[{idx}/{total}] {t('cli.auditing', lg)} {repo} ...", flush=True)
        try:
            report = audit_repo(repo, profile="executive", framework="all")
        except Exception as exc:
            print(f"[{idx}/{total}] ERROR auditing {repo}: {exc}", flush=True)
            continue
        print(
            f"[{idx}/{total}] Done: {report.repository} | {report.score}/100 | {report.risk_level}",
            flush=True,
        )
        profile = _primary_profile(report) or "UNKNOWN"
        main_risk = ""
        methodology = getattr(report, "methodology", None)
        drivers = getattr(methodology, "top_risk_drivers", None) if methodology else None
        if drivers:
            main_risk = drivers[0]
        else:
            main_risk = next(
                (f.title for f in report.findings if f.severity in {"CRITICAL", "HIGH", "MEDIUM"}),
                "No major finding",
            )
        rows.append((Path(repo).name, report.score, report.risk_level, profile, main_risk))

    print(t("cli.compare_header", lg))
    print("-" * 100)
    for tool, score, risk, profile, main_risk in rows:
        print(f"{tool} | {score} | {risk} | {profile} | {main_risk}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyberprok-auditor",
        description="Pre-installation static risk auditor for AI agents and LLM-powered tools.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="Run full static audit")
    audit.add_argument("repo_path", nargs="?", help="Path to repository to audit")
    audit.add_argument("--repo", help="Path to repository to audit")
    audit.add_argument("--output", help="Markdown output path")
    audit.add_argument("--json", help="JSON output path")
    audit.add_argument("--html", help="HTML dashboard output path")
    audit.add_argument("--profile", choices=["executive", "technical", "compliance"], default="executive")
    audit.add_argument("--framework", default="all", help="Framework mapping profile. Default: all")
    audit.add_argument("--no-execute", action="store_true", default=True, help="Reinforces safe mode. This tool never executes target code.")
    audit.add_argument(
        "--lang",
        choices=["en", "es", "both"],
        default="en",
        help="Report language: en, es, or both (.en/.es suffixes for Markdown and HTML).",
    )
    audit.set_defaults(func=cmd_audit)

    quick = sub.add_parser("quick", help="Run quick executive summary")
    quick.add_argument("repo", help="Path to repository to audit")
    quick.add_argument(
        "--lang",
        choices=["en", "es", "both"],
        default="en",
        help="Console output language (both uses English).",
    )
    quick.set_defaults(func=cmd_quick)

    compare = sub.add_parser("compare", help="Compare multiple repositories")
    compare.add_argument("repos", nargs="+", help="Repository paths to compare")
    compare.add_argument(
        "--lang",
        choices=["en", "es", "both"],
        default="en",
        help="Table header language (both uses English).",
    )
    compare.set_defaults(func=cmd_compare)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
