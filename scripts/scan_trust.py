"""CLI wrapper script for the Trust Signal & Credibility Auditor Skill.

This script can be executed directly from Windows PowerShell to audit local
codebases or live URLs for white-hat trust signals and deceptive anti-patterns.
All code adheres to PEP 8.
"""

import argparse
import os
import sys
from pathlib import Path

# Ensure trust_engine can be resolved from the skill root directory
SKILL_DIR = Path(__file__).resolve().parent.parent

if str(SKILL_DIR) not in sys.path:
    sys.path.insert(0, str(SKILL_DIR))

try:
    from trust_engine.code_scanner import CodebaseScanner
    from trust_engine.url_scanner import UrlScanner
    from trust_engine.report_generator import TrustReportGenerator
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

    return parser.parse_args()


def main() -> None:
    """Main CLI execution flow."""
    args = parse_arguments()

    if args.url:
        print(f"[*] Initiating live URL trust scan on: {args.url}")
        scanner = UrlScanner(args.url)
        report = scanner.scan()
    else:
        target_path = Path(args.path or os.getcwd()).resolve()
        print(f"[*] Initiating local codebase trust audit on: {target_path}")
        if not target_path.exists():
            print(f"Error: Specified path does not exist: {target_path}")
            sys.exit(1)
        scanner = CodebaseScanner(str(target_path))
        report = scanner.scan()

    # 1. Always render styled report to terminal
    TrustReportGenerator.render_terminal(report)

    # 2. Export Markdown if requested
    if args.output:
        out_path = Path(args.output).resolve()
        md_content = TrustReportGenerator.render_markdown(report)
        out_path.write_text(md_content, encoding="utf-8")
        print(f"[OK] Markdown report saved to: {out_path}")

    # 3. Export JSON if requested
    if args.json:
        json_path = Path(args.json).resolve()
        json_content = TrustReportGenerator.render_json(report)
        json_path.write_text(json_content, encoding="utf-8")
        print(f"[OK] JSON data exported to: {json_path}")


if __name__ == "__main__":
    main()
