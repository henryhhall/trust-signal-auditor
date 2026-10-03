"""CLI wrapper script for the Trust Signal & Credibility Auditor Skill.

This script can be executed directly from Windows PowerShell to audit local
codebases or live URLs for white-hat trust signals and deceptive anti-patterns.
Supports automated remediation, multi-format exports (Markdown, JSON, HTML, SARIF, SVG badge),
industry archetypes, and CI/CD threshold quality gates.
All code strictly adheres to PEP 8.
"""

import argparse
import os
from pathlib import Path
import sys

# Ensure trust_engine can be resolved from the skill root directory
SKILL_DIR = Path(__file__).resolve().parent.parent

if str(SKILL_DIR) not in sys.path:
    sys.path.insert(0, str(SKILL_DIR))

try:
    from trust_engine.code_scanner import CodebaseScanner
    from trust_engine.models import FindingType
    from trust_engine.remediator import TrustRemediator
    from trust_engine.report_generator import TrustReportGenerator
    from trust_engine.url_scanner import UrlScanner
except ImportError as err:
    print(f"Error: Unable to import trust_engine. Verify Python path. Details: {err}")
    sys.exit(1)


def parse_arguments() -> argparse.Namespace:
    """Parses command-line arguments for the trust auditor CLI.

    Returns:
        Parsed arguments namespace.
    """
    parser = argparse.ArgumentParser(
        description="Audit websites and codebases for white-hat trust signals and dark patterns."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--path",
        type=str,
        default=None,
        help="Path to the local codebase directory to audit (defaults to current directory if --url is omitted).",
    )
    group.add_argument(
        "--url",
        type=str,
        default=None,
        help="Target live website URL to audit (e.g., https://example.com).",
    )

    parser.add_argument(
        "--archetype",
        "-a",
        type=str,
        default="general",
        choices=["general", "saas", "ecommerce", "agency", "content", "opensource"],
        help="Tailor credibility weights to a specific business archetype (default: general).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        default=None,
        help="Optional path to export a GitHub-Flavored Markdown report.",
    )
    parser.add_argument(
        "--json",
        type=str,
        default=None,
        help="Optional path to export raw audit results as JSON.",
    )
    parser.add_argument(
        "--html",
        type=str,
        default=None,
        help="Optional path to export an interactive standalone HTML dashboard.",
    )
    parser.add_argument(
        "--sarif",
        type=str,
        default=None,
        help="Optional path to export OASIS SARIF v2.1.0 for GitHub Code Scanning / IDE alerts.",
    )
    parser.add_argument(
        "--badge",
        type=str,
        default=None,
        help="Optional path to export a shields.io-compatible SVG trust badge.",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Automatically generate missing baseline trust files (security.txt, llms.txt, headers) in local codebase.",
    )
    parser.add_argument(
        "--fail-under",
        type=float,
        default=None,
        help="CI/CD gate: Exit with status code 1 if total composite trust score is below this threshold.",
    )
    parser.add_argument(
        "--no-dark-patterns",
        action="store_true",
        help="CI/CD gate: Exit with status code 1 if any deceptive dark patterns are detected.",
    )
    parser.add_argument(
        "--workers",
        "-w",
        type=int,
        default=4,
        help="Maximum worker threads for parallel scanning (default: 4).",
    )

    return parser.parse_args()


def main() -> None:
    """Main CLI execution flow."""
    args = parse_arguments()

    if args.url:
        print(f"[*] Initiating live URL trust scan on: {args.url} (Archetype: {args.archetype.upper()})")
        scanner = UrlScanner(args.url, archetype=args.archetype)
        report = scanner.scan()
    else:
        target_path = Path(args.path or os.getcwd()).resolve()
        print(f"[*] Initiating local codebase trust audit on: {target_path} (Archetype: {args.archetype.upper()})")
        if not target_path.exists():
            print(f"Error: Specified path does not exist: {target_path}")
            sys.exit(1)
        scanner = CodebaseScanner(str(target_path), archetype=args.archetype, max_workers=args.workers)
        report = scanner.scan()

    # 1. Render styled summary report to terminal
    TrustReportGenerator.render_terminal(report)

    # 2. Automated remediation if requested on local codebase
    if args.fix:
        if args.url:
            print("[!] Warning: --fix cannot be applied to remote live URLs. Use --path on local source.")
        else:
            remediator = TrustRemediator(str(target_path))
            actions = remediator.auto_remediate(report)
            if actions:
                print("\n[*] Automated Remediation Actions:")
                for action in actions:
                    print(f"  [+] {action}")
            else:
                print("\n[*] Automated Remediation: No missing foundational files to generate.")

    # 3. Multi-format exports
    if args.output:
        out_path = Path(args.output).resolve()
        out_path.write_text(TrustReportGenerator.render_markdown(report), encoding="utf-8")
        print(f"[OK] Markdown report saved to: {out_path}")

    if args.json:
        json_path = Path(args.json).resolve()
        json_path.write_text(TrustReportGenerator.render_json(report), encoding="utf-8")
        print(f"[OK] JSON data exported to: {json_path}")

    if args.html:
        html_path = Path(args.html).resolve()
        html_path.write_text(TrustReportGenerator.render_html(report), encoding="utf-8")
        print(f"[OK] Interactive HTML dashboard saved to: {html_path}")

    if args.sarif:
        sarif_path = Path(args.sarif).resolve()
        sarif_path.write_text(TrustReportGenerator.render_sarif(report), encoding="utf-8")
        print(f"[OK] SARIF v2.1.0 data exported to: {sarif_path}")

    if args.badge:
        badge_path = Path(args.badge).resolve()
        badge_path.write_text(TrustReportGenerator.render_svg_badge(report), encoding="utf-8")
        print(f"[OK] SVG Trust Badge saved to: {badge_path}")

    # 4. CI/CD Quality Gate Evaluations
    exit_code = 0
    if args.fail_under is not None and report.score.total_score < args.fail_under:
        print(f"\n[CI/CD FAIL] Total score ({report.score.total_score}) is below threshold ({args.fail_under}).")
        exit_code = 1

    if args.no_dark_patterns:
        anti_count = sum(1 for f in report.findings if f.finding_type == FindingType.ANTI_PATTERN)
        if anti_count > 0:
            print(f"\n[CI/CD FAIL] Deceptive dark patterns detected ({anti_count} found).")
            exit_code = 1

    if exit_code != 0:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
