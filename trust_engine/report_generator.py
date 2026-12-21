"""Report generator for formatting Trust Engine audit findings.

This module formats TrustReportData into colored ASCII-safe terminal output
for Windows PowerShell, GitHub-Flavored Markdown reports, structured JSON,
OASIS SARIF v2.1.0, Shields.io SVG badges, and XSS-hardened interactive
standalone HTML dashboards with optional baseline regression diffs.
All code strictly complies with PEP 8.
"""

import html as html_lib
import json
import sys
from typing import Any, Dict, List

import colorama
from colorama import Fore, Style

from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustReportData,
)

# Initialize colorama for cross-platform Windows terminal coloring
colorama.init(autoreset=True)


class TrustReportGenerator:
    """Renders formatted trust scorecards, executive summaries, and action plans."""

    @staticmethod
    def render_terminal(report: TrustReportData) -> None:
        """Prints a styled, color-coded audit summary directly to the terminal.

        Uses ASCII-safe glyphs to ensure compatibility with Windows PowerShell
        code pages (such as cp1252).

        Args:
            report: The TrustReportData instance to render.
        """
        score = report.score
        bar_length = 30
        filled = int((score.total_score / 100.0) * bar_length)
        bar = "=" * filled + "-" * (bar_length - filled)

        if score.total_score >= 80:
            score_color = Fore.GREEN
        elif score.total_score >= 60:
            score_color = Fore.YELLOW
        else:
            score_color = Fore.RED

        print("\n" + "=" * 72)
        print(f"{Fore.CYAN}{Style.BRIGHT}  ANTIGRAVITY WHITE-HAT TRUST & CREDIBILITY AUDIT REPORT (v3.0)")
        print("=" * 72)
        print(f"Target:       {Style.BRIGHT}{report.target_name}{Style.RESET_ALL} ({report.target_type.upper()})")
        print(f"Archetype:    {report.archetype.upper()}")
        print(f"Timestamp:    {report.timestamp}")
        print(f"White-Hat:    {Fore.MAGENTA}{score.covenant_status}{Style.RESET_ALL}")
        print("-" * 72)
        score_val = f"{score.total_score}/100.0 [{bar}] (Grade: {score.grade})"
        print(f"Score:        {score_color}{Style.BRIGHT}{score_val}{Style.RESET_ALL}")
        print(
            f"Summary:      {Fore.GREEN}{score.total_signals_found} Verified{Style.RESET_ALL} | "
            f"Missing: {Fore.YELLOW}{score.total_opportunities}{Style.RESET_ALL} | "
            f"Deficits: {Fore.YELLOW}{score.total_deficits} (-{score.deficit_penalty:.1f}){Style.RESET_ALL} | "
            f"Anti-Patterns: {Fore.RED}{score.total_anti_patterns} (-{score.anti_pattern_penalty:.1f}){Style.RESET_ALL}"
        )

        # Baseline diff banner if provided
        if report.diff:
            diff = report.diff
            sign = "+" if diff.score_delta >= 0 else ""
            diff_color = Fore.RED if diff.is_regression else Fore.GREEN
            print(
                f"Baseline:     {diff_color}{sign}{diff.score_delta:.1f} pts vs baseline "
                f"({diff.baseline_score} -> {diff.current_score}){Style.RESET_ALL}"
            )
            if diff.new_anti_patterns:
                joined_new = ", ".join(diff.new_anti_patterns)
                print(f"              {Fore.RED}[REGRESSION] New dark patterns: {joined_new}{Style.RESET_ALL}")
            if diff.resolved_anti_patterns:
                joined_fixed = ", ".join(diff.resolved_anti_patterns)
                print(f"              {Fore.GREEN}[FIXED] Resolved dark patterns: {joined_fixed}{Style.RESET_ALL}")

        print("-" * 72)

        print(f"\n{Fore.CYAN}{Style.BRIGHT}CATEGORY PERFORMANCE:{Style.RESET_ALL}")
        for cat_name, cat_pct in score.category_scores.items():
            cat_color = Fore.GREEN if cat_pct >= 70 else (Fore.YELLOW if cat_pct >= 40 else Fore.RED)
            mini_bar = "#" * int(cat_pct / 10) + "." * (10 - int(cat_pct / 10))
            print(f"  * {cat_name:<30} {cat_color}[{mini_bar}] {cat_pct:>5.1f}%{Style.RESET_ALL}")

        # Highlight Anti-Patterns
        anti_patterns = [f for f in report.findings if f.finding_type == FindingType.ANTI_PATTERN]
        if anti_patterns:
            print(
                f"\n{Fore.RED}{Style.BRIGHT}[!] DECEPTIVE ANTI-PATTERNS DETECTED ({len(anti_patterns)}):"
                f"{Style.RESET_ALL}"
            )
            for finding in anti_patterns:
                loc = f" [{finding.file_path}:{finding.line_number}]" if finding.file_path else ""
                print(f"  {Fore.RED}[X] [{finding.rule_id}] {finding.title}{loc}{Style.RESET_ALL}")
                print(f"      Impact: {finding.impact_points:.1f} pts penalty | Severity: {finding.severity.value}")
                print(f"      Issue:  {finding.description}")
                print(f"      Action: {Fore.YELLOW}{finding.recommendation}{Style.RESET_ALL}")
                if finding.snippet:
                    enc = getattr(sys.stdout, "encoding", "ascii") or "ascii"
                    safe_snippet = finding.snippet.encode(enc, errors="replace").decode(enc)
                    print(f"      Code:   {Fore.WHITE}`{safe_snippet}`{Style.RESET_ALL}")

        # Highlight Technical / Compliance Deficits
        deficits = [f for f in report.findings if f.finding_type == FindingType.DEFICIT]
        if deficits:
            print(f"\n{Fore.YELLOW}{Style.BRIGHT}[!] TRUST DEFICITS DETECTED ({len(deficits)}):{Style.RESET_ALL}")
            for finding in deficits:
                loc = f" ({finding.file_path})" if finding.file_path else ""
                print(
                    f"  {Fore.YELLOW}[-] [{finding.rule_id}] {finding.title}{loc} "
                    f"({finding.impact_points:.1f} pts){Style.RESET_ALL}"
                )
                print(f"      Action: {finding.recommendation}")

        # Top Verified Strengths
        strengths = [f for f in report.findings if f.finding_type == FindingType.STRENGTH]
        if strengths:
            print(f"\n{Fore.GREEN}{Style.BRIGHT}[+] TOP VERIFIED TRUST STRENGTHS ({len(strengths)}):{Style.RESET_ALL}")
            for finding in strengths[:8]:
                loc = f" ({finding.file_path})" if finding.file_path else ""
                print(f"  {Fore.GREEN}[OK] {finding.title}{loc}{Style.RESET_ALL}")

        # Top Priority Opportunities
        critical_missing = [
            f
            for f in report.findings
            if f.finding_type == FindingType.OPPORTUNITY
            and f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)
        ]
        if critical_missing:
            print(
                f"\n{Fore.YELLOW}{Style.BRIGHT}[*] HIGH-PRIORITY TRUST RECOMMENDATIONS "
                f"({len(critical_missing)}):{Style.RESET_ALL}"
            )
            for finding in critical_missing[:6]:
                print(f"  {Fore.YELLOW}[REC] [{finding.category.value}] {finding.title}{Style.RESET_ALL}")
                print(f"        Action: {finding.recommendation}")

        print("\n" + "=" * 72 + "\n")

    @staticmethod
    def render_markdown(report: TrustReportData) -> str:
        """Generates a complete GitHub-Flavored Markdown report.

        Args:
            report: The TrustReportData instance.

        Returns:
            Formatted Markdown string.
        """
        score = report.score
        lines: List[str] = [
            f"# White-Hat Trust & Credibility Audit: {report.target_name}",
            "",
            "> **Audit Covenant**: 100% White-Hat Trust. "
            "Zero fake reviews, zero artificial urgency, zero dark patterns.",
            "",
            "## 1. Executive Trust Scorecard",
            "",
            "| Metric | Result |",
            "| :--- | :--- |",
            f"| **Target** | `{report.target_name}` ({report.target_type.upper()}) |",
            f"| **Archetype** | `{report.archetype.upper()}` |",
            f"| **Audit Date** | `{report.timestamp}` |",
            f"| **Composite Trust Score** | **{score.total_score} / 100.0** |",
            f"| **Credibility Grade** | **{score.grade}** |",
            f"| **White-Hat Status** | `{score.covenant_status}` |",
            f"| **Verified Signals** | `{score.total_signals_found}` |",
            f"| **Trust Deficits** | `{score.total_deficits}` (`-{score.deficit_penalty:.1f} pts`) |",
            f"| **Deceptive Anti-Patterns** | `{score.total_anti_patterns}` "
            f"(`-{score.anti_pattern_penalty:.1f} pts`) |",
            f"| **Recommended Actions** | `{score.total_opportunities}` |",
            "",
        ]

        if report.diff:
            diff = report.diff
            sign = "+" if diff.score_delta >= 0 else ""
            lines.extend([
                "### Baseline Comparison",
                "",
                f"- **Score Change**: `{diff.baseline_score}` -> `{diff.current_score}` "
                f"(**{sign}{diff.score_delta:.1f} pts**)",
                f"- **Regression Detected**: `{'YES' if diff.is_regression else 'NO'}`",
                f"- **New Anti-Patterns**: `{', '.join(diff.new_anti_patterns) or 'None'}`",
                f"- **Resolved Anti-Patterns**: `{', '.join(diff.resolved_anti_patterns) or 'None'}`",
                f"- **Newly Verified Signals**: `{', '.join(diff.gained_signals) or 'None'}`",
                "",
            ])

        lines.extend([
            "### Category Performance Breakdown",
            "",
            "| Trust Dimension | Score | Status |",
            "| :--- | :--- | :--- |",
        ])

        for cat_name, pct in score.category_scores.items():
            status = "Strong" if pct >= 70 else ("Moderate" if pct >= 40 else "Deficient")
            lines.append(f"| {cat_name} | {pct:.1f}% | {status} |")

        # Anti-patterns section
        anti_patterns = [f for f in report.findings if f.finding_type == FindingType.ANTI_PATTERN]
        lines.extend(["", "## 2. Deceptive Anti-Patterns & Red Flags", ""])
        if not anti_patterns:
            lines.append("Clean Audit: No deceptive countdown timers, fake reviews, or dark patterns detected.")
        else:
            lines.append("> [!CAUTION]")
            lines.append(
                "> Deceptive marketing tactics directly destroy customer trust "
                "and invite regulatory penalties."
            )
            lines.append("")
            for f in anti_patterns:
                loc = f" (`{f.file_path}:{f.line_number}`)" if f.file_path else ""
                lines.extend([
                    f"### [X] {f.title}{loc}",
                    f"- **Rule ID**: `{f.rule_id}`",
                    f"- **Penalty**: `{f.impact_points:.1f} points`",
                    f"- **Severity**: **{f.severity.value}**",
                    f"- **Description**: {f.description}",
                    f"- **Remediation**: {f.recommendation}",
                    "",
                ])
                if f.snippet:
                    lines.extend(["```text", f.snippet, "```", ""])

        # Deficits section
        deficits = [f for f in report.findings if f.finding_type == FindingType.DEFICIT]
        if deficits:
            lines.extend(["## 3. Technical & Compliance Trust Deficits", ""])
            for f in deficits:
                loc = f" (`{f.file_path}`)" if f.file_path else ""
                lines.extend([
                    f"#### [{f.severity.value}] {f.title}{loc}",
                    f"- **Rule ID**: `{f.rule_id}` | **Penalty**: `{f.impact_points:.1f} pts`",
                    f"- **Issue**: {f.description}",
                    f"- **Recommended Action**: {f.recommendation}",
                    "",
                ])

        # High priority recommendations
        opportunities = [f for f in report.findings if f.finding_type == FindingType.OPPORTUNITY]
        lines.extend(["## 4. High-Priority Trust Improvement Roadmap", ""])
        for f in opportunities[:10]:
            lines.extend([
                f"#### [{f.severity.value}] {f.title}",
                f"- **Category**: {f.category.value}",
                f"- **Why it matters**: {f.description}",
                f"- **Recommended Action**: {f.recommendation}",
                "",
            ])

        return "\n".join(lines)

    @staticmethod
    def render_json(report: TrustReportData) -> str:
        """Converts report to JSON string for automated pipelines and baseline diffs."""
        payload: Dict[str, Any] = {
            "version": "3.0.0",
            "target_name": report.target_name,
            "target_type": report.target_type,
            "timestamp": report.timestamp,
            "archetype": report.archetype,
            "metadata": report.metadata,
            "score": {
                "total_score": report.score.total_score,
                "grade": report.score.grade,
                "covenant_status": report.score.covenant_status,
                "archetype": report.score.archetype,
                "category_scores": report.score.category_scores,
                "total_signals_found": report.score.total_signals_found,
                "total_opportunities": report.score.total_opportunities,
                "total_deficits": report.score.total_deficits,
                "total_anti_patterns": report.score.total_anti_patterns,
                "deficit_penalty": report.score.deficit_penalty,
                "anti_pattern_penalty": report.score.anti_pattern_penalty,
                "not_applicable_rules": report.score.not_applicable_rules,
            },
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "category": f.category.value,
                    "finding_type": f.finding_type.value,
                    "severity": f.severity.value,
                    "description": f.description,
                    "recommendation": f.recommendation,
                    "impact_points": f.impact_points,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "snippet": f.snippet,
                }
                for f in report.findings
            ],
        }
        if report.diff:
            payload["diff"] = {
                "baseline_score": report.diff.baseline_score,
                "current_score": report.diff.current_score,
                "score_delta": report.diff.score_delta,
                "is_regression": report.diff.is_regression,
                "category_deltas": report.diff.category_deltas,
                "new_anti_patterns": report.diff.new_anti_patterns,
                "resolved_anti_patterns": report.diff.resolved_anti_patterns,
                "new_deficits": report.diff.new_deficits,
                "resolved_deficits": report.diff.resolved_deficits,
                "gained_signals": report.diff.gained_signals,
                "lost_signals": report.diff.lost_signals,
            }
        return json.dumps(payload, indent=2)

    @staticmethod
    def render_sarif(report: TrustReportData) -> str:
        """Converts audit findings into standard OASIS SARIF v2.1.0 format."""
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        level_map = {
            FindingSeverity.CRITICAL: "error",
            FindingSeverity.HIGH: "error",
            FindingSeverity.MEDIUM: "warning",
            FindingSeverity.LOW: "note",
            FindingSeverity.INFO: "note",
        }

        for finding in report.findings:
            if finding.finding_type in (
                FindingType.ANTI_PATTERN,
                FindingType.DEFICIT,
                FindingType.OPPORTUNITY,
            ):
                if finding.rule_id not in rules_map:
                    rules_map[finding.rule_id] = {
                        "id": finding.rule_id,
                        "name": finding.title.replace(" ", "_"),
                        "shortDescription": {"text": finding.title},
                        "fullDescription": {"text": finding.description},
                        "help": {"text": finding.recommendation},
                        "properties": {
                            "category": finding.category.value,
                            "severity": finding.severity.value,
                        },
                    }

                sarif_result: Dict[str, Any] = {
                    "ruleId": finding.rule_id,
                    "level": level_map.get(finding.severity, "warning"),
                    "message": {"text": f"{finding.title}: {finding.description}"},
                }

                if finding.file_path:
                    sarif_result["locations"] = [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path.replace("\\", "/")},
                                "region": {"startLine": finding.line_number or 1},
                            }
                        }
                    ]
                results.append(sarif_result)

        sarif_payload = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Antigravity Trust & Credibility Auditor",
                            "informationUri": "https://github.com/henryhhall/trust-signal-auditor",
                            "semanticVersion": "3.0.0",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
        return json.dumps(sarif_payload, indent=2)

    @staticmethod
    def render_svg_badge(report: TrustReportData) -> str:
        """Generates a Shields.io-compatible flat SVG badge."""
        score = report.score.total_score
        grade = html_lib.escape(report.score.grade)

        if score >= 80.0:
            color = "#2ea44f"
        elif score >= 60.0:
            color = "#dfb317"
        else:
            color = "#e05d44"

        label = "trust score"
        value = f"{score:.1f} ({grade})"

        label_width = len(label) * 7 + 12
        value_width = len(value) * 7 + 14
        total_width = label_width + value_width

        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20">\n'
            f'  <linearGradient id="b" x2="0" y2="100%">\n'
            f'    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>\n'
            f'    <stop offset="1" stop-opacity=".1"/>\n'
            f'  </linearGradient>\n'
            f'  <mask id="a">\n'
            f'    <rect width="{total_width}" height="20" rx="3" fill="#fff"/>\n'
            f'  </mask>\n'
            f'  <g mask="url(#a)">\n'
            f'    <path fill="#555" d="M0 0h{label_width}v20H0z"/>\n'
            f'    <path fill="{color}" d="M{label_width} 0h{value_width}v20H{label_width}z"/>\n'
            f'    <path fill="url(#b)" d="M0 0h{total_width}v20H0z"/>\n'
            f'  </g>\n'
            '  <g fill="#fff" text-anchor="middle" '
            'font-family="DejaVu Sans,Verdana,Geneva,sans-serif" font-size="11">\n'
            f'    <text x="{label_width / 2.0}" y="15" fill="#010101" fill-opacity=".3">{label}</text>\n'
            f'    <text x="{label_width / 2.0}" y="14">{label}</text>\n'
            f'    <text x="{label_width + value_width / 2.0}" y="15" fill="#010101" fill-opacity=".3">{value}</text>\n'
            f'    <text x="{label_width + value_width / 2.0}" y="14">{value}</text>\n'
            f'  </g>\n'
            f'</svg>\n'
        )

    @staticmethod
    def render_html(report: TrustReportData) -> str:
        """Renders an XSS-hardened interactive standalone HTML audit dashboard.

        All dynamic text fields (target_name, snippets, titles, descriptions,
        and file paths) are escaped with html.escape() before interpolation.

        Args:
            report: The TrustReportData instance.

        Returns:
            Complete HTML document string.
        """
        esc = html_lib.escape
        score = report.score
        score_color = "#10b981" if score.total_score >= 80 else ("#f59e0b" if score.total_score >= 60 else "#ef4444")

        anti_patterns = [f for f in report.findings if f.finding_type == FindingType.ANTI_PATTERN]
        deficits = [f for f in report.findings if f.finding_type == FindingType.DEFICIT]
        strengths = [f for f in report.findings if f.finding_type == FindingType.STRENGTH]
        opportunities = [f for f in report.findings if f.finding_type == FindingType.OPPORTUNITY]

        cat_rows = "".join(
            f"<tr><td><strong>{esc(cat)}</strong></td><td>"
            f"<div class='progress-bg'><div class='progress-fill' style='width: {pct}%;'></div></div>"
            f"</td><td style='text-align: right;'><strong>{pct:.1f}%</strong></td></tr>"
            for cat, pct in score.category_scores.items()
        )

        diff_banner = ""
        if report.diff:
            diff = report.diff
            sign = "+" if diff.score_delta >= 0 else ""
            cls = "anti-card" if diff.is_regression else "clean-card"
            diff_banner = (
                f"<div class='section'><div class='card {cls}'>"
                f"<strong>Baseline Comparison:</strong> {diff.baseline_score} &rarr; {diff.current_score} "
                f"({sign}{diff.score_delta:.1f} pts)"
                f"</div></div>"
            )

        anti_html = ""
        if anti_patterns:
            anti_html = (
                "<div class='section' data-group='anti'>"
                "<h2 style='color: #ef4444;'>Deceptive Dark Patterns Detected</h2>"
            )
            for ap in anti_patterns:
                snippet_html = f"<pre><code>{esc(ap.snippet)}</code></pre>" if ap.snippet else ""
                loc = f" <code>{esc(str(ap.file_path))}</code>" if ap.file_path else ""
                anti_html += (
                    f"<div class='card anti-card'>"
                    f"<h3>[X] {esc(ap.title)} ({esc(ap.severity.value)} | "
                    f"-{abs(ap.impact_points):.1f} pts){loc}</h3>"
                    f"<p>{esc(ap.description)}</p>"
                    f"<p><strong>Remediation:</strong> {esc(ap.recommendation)}</p>"
                    f"{snippet_html}</div>"
                )
            anti_html += "</div>"
        else:
            anti_html = (
                "<div class='section' data-group='anti'><div class='card clean-card'>"
                "<h3>100% White-Hat Compliant</h3>"
                "<p>Zero deceptive urgency, unverified reviews, or dark patterns detected.</p>"
                "</div></div>"
            )

        deficit_html = ""
        if deficits:
            deficit_cards = "".join(
                f"<div class='card opp-card'>"
                f"<h4>[-] [{esc(d.severity.value)}] {esc(d.title)} ({d.impact_points:.1f} pts)</h4>"
                f"<p>{esc(d.description)}</p>"
                f"<p><strong>Action:</strong> {esc(d.recommendation)}</p>"
                f"</div>"
                for d in deficits
            )
            deficit_html = (
                "<div class='section' data-group='deficit'>"
                f"<h2>Technical &amp; Compliance Deficits</h2>{deficit_cards}</div>"
            )

        opp_html = "".join(
            f"<div class='card opp-card'>"
            f"<h4>[{esc(op.severity.value)}] {esc(op.title)} ({esc(op.category.value)})</h4>"
            f"<p>{esc(op.description)}</p>"
            f"<p><strong>Action:</strong> {esc(op.recommendation)}</p>"
            f"</div>"
            for op in opportunities[:12]
        )

        strengths_html = "".join(
            f"<div class='card clean-card' style='margin-bottom: 0.75rem;'>"
            f"<strong>[OK] {esc(st.title)}</strong>"
            f"<p style='margin: 0.25rem 0 0 0; color: var(--muted); font-size: 0.9rem;'>{esc(st.description)}</p>"
            f"</div>"
            for st in strengths[:10]
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Trust Audit: {esc(report.target_name)}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card-bg: #1e293b;
      --text: #f8fafc;
      --muted: #94a3b8;
      --border: #334155;
      --accent: {score_color};
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background-color: var(--bg);
      color: var(--text);
      line-height: 1.6;
      margin: 0;
      padding: 2rem;
    }}
    .container {{ max-width: 1000px; margin: 0 auto; }}
    .header {{ text-align: center; padding-bottom: 2rem; border-bottom: 1px solid var(--border); }}
    .score-circle {{
      display: inline-block; font-size: 3.5rem; font-weight: 800; color: var(--accent); margin: 1rem 0;
    }}
    .grade-badge {{
      background: var(--accent); color: #0f172a; padding: 0.25rem 0.75rem; border-radius: 9999px; font-weight: bold;
    }}
    .filters {{ display: flex; gap: 0.5rem; justify-content: center; margin: 1.5rem 0; flex-wrap: wrap; }}
    .filters button {{
      background: var(--card-bg); color: var(--text); border: 1px solid var(--border);
      padding: 0.4rem 0.9rem; border-radius: 6px; cursor: pointer; font-weight: 600;
    }}
    .filters button.active {{ background: var(--accent); color: #0f172a; border-color: var(--accent); }}
    .card {{ background: var(--card-bg); border: 1px solid var(--border); border-radius: 8px; padding: 1.5rem; }}
    .anti-card {{ border-left: 4px solid #ef4444; margin-bottom: 1rem; }}
    .clean-card {{ border-left: 4px solid #10b981; }}
    .opp-card {{ border-left: 4px solid #f59e0b; margin-bottom: 1rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
    td {{ padding: 0.75rem 0; border-bottom: 1px solid var(--border); }}
    .progress-bg {{ background: #334155; height: 10px; border-radius: 5px; overflow: hidden; margin: 0 1rem; }}
    .progress-fill {{ background: var(--accent); height: 100%; }}
    pre {{ background: #090d16; padding: 1rem; border-radius: 6px; overflow-x: auto; font-size: 0.9rem; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>White-Hat Trust &amp; Credibility Audit</h1>
      <p style="color: var(--muted);">
        Target: <strong>{esc(report.target_name)}</strong> ({esc(report.target_type.upper())}) |
        Archetype: <strong>{esc(report.archetype.upper())}</strong>
      </p>
      <div class="score-circle">
        {score.total_score} <span style="font-size: 1.5rem; color: var(--muted);">/ 100</span>
      </div>
      <div><span class="grade-badge">Grade: {esc(score.grade)}</span></div>
      <p style="margin-top: 1rem; color: var(--muted);">{esc(score.covenant_status)}</p>
    </div>

    {diff_banner}

    <div class="filters">
      <button class="active" onclick="filterSections('all', this)">All Sections</button>
      <button onclick="filterSections('anti', this)">Dark Patterns ({len(anti_patterns)})</button>
      <button onclick="filterSections('deficit', this)">Deficits ({len(deficits)})</button>
      <button onclick="filterSections('strength', this)">Strengths ({len(strengths)})</button>
      <button onclick="filterSections('opp', this)">Roadmap ({len(opportunities)})</button>
    </div>

    {anti_html}
    {deficit_html}

    <div class="section">
      <h2>Category Credibility Performance</h2>
      <div class="card">
        <table><tbody>{cat_rows}</tbody></table>
      </div>
    </div>

    <div class="section" data-group="strength">
      <h2>Verified Trust Strengths</h2>
      {strengths_html}
    </div>

    <div class="section" data-group="opp">
      <h2>High-Priority Trust Improvement Roadmap</h2>
      {opp_html}
    </div>
  </div>
  <script>
    function filterSections(group, btn) {{
      document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('[data-group]').forEach(el => {{
        el.style.display = (group === 'all' || el.dataset.group === group) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
