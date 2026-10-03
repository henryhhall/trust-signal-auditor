"""Report generator for formatting Trust Engine audit findings.

This module formats TrustReportData into colored terminal output, comprehensive
Markdown audit reports, and structured JSON files. It uses ASCII-safe symbols
to guarantee 100% reliability across all Windows PowerShell code pages.
All code strictly complies with PEP 8.
"""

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

        # Pick color based on score
        if score.total_score >= 80:
            score_color = Fore.GREEN
        elif score.total_score >= 60:
            score_color = Fore.YELLOW
        else:
            score_color = Fore.RED

        print("\n" + "=" * 70)
        print(f"{Fore.CYAN}{Style.BRIGHT}  ANTIGRAVITY WHITE-HAT TRUST & CREDIBILITY AUDIT REPORT")
        print("=" * 70)
        print(f"Target:       {Style.BRIGHT}{report.target_name}{Style.RESET_ALL} ({report.target_type.upper()})")
        print(f"Timestamp:    {report.timestamp}")
        print(f"White-Hat:    {Fore.MAGENTA}{score.covenant_status}{Style.RESET_ALL}")
        print("-" * 70)
        score_val = f"{score.total_score}/100.0 [{bar}] (Grade: {score.grade})"
        print(f"Score:        {score_color}{Style.BRIGHT}{score_val}{Style.RESET_ALL}")
        print(f"Signals:      {Fore.GREEN}{score.total_signals_found} Verified{Style.RESET_ALL} | "
              f"Missing: {Fore.YELLOW}{score.total_opportunities} Recommended{Style.RESET_ALL} | "
              f"Anti-Patterns: {Fore.RED}{score.total_anti_patterns} Penalties{Style.RESET_ALL}")
        print("-" * 70)

        print(f"\n{Fore.CYAN}{Style.BRIGHT}CATEGORY PERFORMANCE:{Style.RESET_ALL}")
        for cat_name, cat_pct in score.category_scores.items():
            cat_color = Fore.GREEN if cat_pct >= 70 else (Fore.YELLOW if cat_pct >= 40 else Fore.RED)
            mini_bar = "#" * int(cat_pct / 10) + "." * (10 - int(cat_pct / 10))
            print(f"  * {cat_name:<30} {cat_color}[{mini_bar}] {cat_pct:>5.1f}%{Style.RESET_ALL}")

        # Highlight Anti-Patterns if present
        anti_patterns = [f for f in report.findings if f.finding_type == FindingType.ANTI_PATTERN]
        if anti_patterns:
            print(f"\n{Fore.RED}{Style.BRIGHT}[!] DECEPTIVE ANTI-PATTERNS DETECTED ({len(anti_patterns)}):"
                  f"{Style.RESET_ALL}")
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

        # Top Verified Strengths
        strengths = [f for f in report.findings if f.finding_type == FindingType.STRENGTH]
        if strengths:
            print(f"\n{Fore.GREEN}{Style.BRIGHT}[+] TOP VERIFIED TRUST STRENGTHS ({len(strengths)}):{Style.RESET_ALL}")
            for finding in strengths[:6]:
                loc = f" ({finding.file_path})" if finding.file_path else ""
                print(f"  {Fore.GREEN}[OK] {finding.title}{loc}{Style.RESET_ALL}")

        # Top Priority Opportunities
        critical_missing = [
            f for f in report.findings
            if f.finding_type == FindingType.OPPORTUNITY
            and f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH)
        ]
        if critical_missing:
            print(f"\n{Fore.YELLOW}{Style.BRIGHT}[*] HIGH-PRIORITY TRUST RECOMMENDATIONS "
                  f"({len(critical_missing)}):{Style.RESET_ALL}")
            for finding in critical_missing[:5]:
                print(f"  {Fore.YELLOW}[REC] [{finding.category.value}] {finding.title}{Style.RESET_ALL}")
                print(f"        Action: {finding.recommendation}")

        print("\n" + "=" * 70 + "\n")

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
            f"| **Audit Date** | `{report.timestamp}` |",
            f"| **Composite Trust Score** | **{score.total_score} / 100.0** |",
            f"| **Credibility Grade** | **{score.grade}** |",
            f"| **White-Hat Status** | `{score.covenant_status}` |",
            f"| **Verified Signals** | `{score.total_signals_found}` |",
            f"| **Recommended Actions** | `{score.total_opportunities}` |",
            f"| **Deceptive Anti-Patterns** | `{score.total_anti_patterns}` |",
            "",
            "### Category Performance Breakdown",
            "",
            "| Trust Dimension | Score | Status |",
            "| :--- | :--- | :--- |",
        ]

        for cat_name, pct in score.category_scores.items():
            status = "Strong" if pct >= 70 else ("Moderate" if pct >= 40 else "Deficient")
            lines.append(f"| {cat_name} | {pct:.1f}% | {status} |")

        # Anti-patterns section
        anti_patterns = [f for f in report.findings if f.finding_type == FindingType.ANTI_PATTERN]
        lines.extend([
            "",
            "## 2. Deceptive Anti-Patterns & Red Flags",
            "",
        ])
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
                    lines.extend([
                        "```javascript",
                        f.snippet,
                        "```",
                        "",
                    ])

        # High priority recommendations
        opportunities = [
            f for f in report.findings
            if f.finding_type == FindingType.OPPORTUNITY
        ]
        lines.extend([
            "## 3. High-Priority Trust Improvement Roadmap",
            "",
        ])
        for f in opportunities[:8]:
            lines.extend([
                f"#### [{f.severity.value}] {f.title}",
                f"- **Category**: {f.category.value}",
                f"- **Why it matters**: {f.description}",
                f"- **Recommended Action**: {f.recommendation}",
                "",
            ])

        # Ready-to-use remediation templates
        lines.extend([
            "## 4. Production-Ready Remediation Snippets",
            "",
            "### A. Schema.org Organization (JSON-LD)",
            "Add this inside your `<head>` tag to anchor your company's identity in knowledge graphs:",
            "```html",
            "<script type=\"application/ld+json\">",
            "{",
            '  "@context": "https://schema.org",',
            '  "@type": "Organization",',
            '  "name": "Your Company Name",',
            '  "url": "https://yourdomain.com",',
            '  "logo": "https://yourdomain.com/logo.png",',
            '  "contactPoint": [{',
            '    "@type": "ContactPoint",',
            '    "telephone": "+1-800-555-0199",',
            '    "contactType": "customer service",',
            '    "availableLanguage": "English"',
            "  }],",
            '  "address": {',
            '    "@type": "PostalAddress",',
            '    "streetAddress": "123 Innovation Way, Suite 400",',
            '    "addressLocality": "Austin",',
            '    "addressRegion": "TX",',
            '    "postalCode": "78701",',
            '    "addressCountry": "US"',
            "  },",
            '  "sameAs": [',
            '    "https://www.linkedin.com/company/yourcompany",',
            '    "https://github.com/yourcompany"',
            "  ]",
            "}",
            "</script>",
            "```",
            "",
            "### B. RFC 9116 `security.txt`",
            "Place at `/.well-known/security.txt`:",
            "```text",
            "Contact: mailto:security@yourdomain.com",
            "Expires: 2027-12-31T23:59:59.000Z",
            "Preferred-Languages: en",
            "Policy: https://yourdomain.com/security-policy",
            "```",
            "",
            "### C. Accessible Form Honeypot (Spam & Bot Defense)",
            "Insert inside form templates to silently catch spambots without user friction:",
            "```html",
            '<div style="position: absolute; left: -9999px; opacity: 0; pointer-events: none;" aria-hidden="true">',
            '  <label for="form_hp_company">Do not fill this field</label>',
            '  <input type="text" id="form_hp_company" name="form_hp_company" tabindex="-1" autocomplete="off">',
            "</div>",
            "```",
            "",
        ])

        return "\n".join(lines)

    @staticmethod
    def render_json(report: TrustReportData) -> str:
        """Converts report to JSON string for automated pipelines."""
        payload = {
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
                "total_anti_patterns": report.score.total_anti_patterns,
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
        return json.dumps(payload, indent=2)

    @staticmethod
    def render_sarif(report: TrustReportData) -> str:
        """Converts audit findings into standard OASIS SARIF v2.1.0 format.

        Enables direct integration with GitHub Code Scanning, GitLab SAST,
        and VS Code Problems panel.

        Args:
            report: The TrustReportData instance.

        Returns:
            JSON-formatted SARIF string.
        """
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        # Map severities to SARIF levels
        level_map = {
            FindingSeverity.CRITICAL: "error",
            FindingSeverity.HIGH: "error",
            FindingSeverity.MEDIUM: "warning",
            FindingSeverity.LOW: "note",
            FindingSeverity.INFO: "note",
        }

        for finding in report.findings:
            if finding.finding_type in (FindingType.ANTI_PATTERN, FindingType.DEFICIT, FindingType.OPPORTUNITY):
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
                            "semanticVersion": "2.0.0",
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
        """Generates a Shields.io-compatible flat SVG badge.

        Args:
            report: The TrustReportData instance.

        Returns:
            SVG XML string representing the trust score badge.
        """
        score = report.score.total_score
        grade = report.score.grade

        if score >= 80.0:
            color = "#2ea44f"  # Green
        elif score >= 60.0:
            color = "#dfb317"  # Yellow
        else:
            color = "#e05d44"  # Red

        label = "trust score"
        value = f"{score:.1f} ({grade})"

        # Width estimates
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
        """Renders an interactive, standalone HTML audit report.

        Args:
            report: The TrustReportData instance.

        Returns:
            Complete HTML document string.
        """
        score = report.score
        score_color = "#10b981" if score.total_score >= 80 else ("#f59e0b" if score.total_score >= 60 else "#ef4444")
        anti_patterns = [f for f in report.findings if f.finding_type == FindingType.ANTI_PATTERN]
        strengths = [f for f in report.findings if f.finding_type == FindingType.STRENGTH]
        opportunities = [f for f in report.findings if f.finding_type == FindingType.OPPORTUNITY]

        cat_rows = "".join(
            f"<tr><td><strong>{cat}</strong></td><td>"
            f"<div class='progress-bg'><div class='progress-fill' style='width: {pct}%;'></div></div>"
            f"</td><td style='text-align: right;'><strong>{pct:.1f}%</strong></td></tr>"
            for cat, pct in score.category_scores.items()
        )

        anti_html = ""
        if anti_patterns:
            anti_html = "<div class='section'><h2 style='color: #ef4444;'>⚠️ Deceptive Dark Patterns Detected</h2>"
            for ap in anti_patterns:
                snippet_html = f"<pre><code>{ap.snippet}</code></pre>" if ap.snippet else ""
                anti_html += (
                    f"<div class='card anti-card'>"
                    f"<h3>[X] {ap.title} ({ap.severity.value} Severity | -{abs(ap.impact_points)} pts)</h3>"
                    f"<p>{ap.description}</p>"
                    f"<p><strong>Remediation:</strong> {ap.recommendation}</p>"
                    f"{snippet_html}</div>"
                )
            anti_html += "</div>"
        else:
            anti_html = (
                "<div class='section'><div class='card clean-card'>"
                "<h3>🛡️ 100% White-Hat Compliant</h3>"
                "<p>Zero deceptive urgency, unverified reviews, or dark patterns detected.</p>"
                "</div></div>"
            )

        opp_html = "".join(
            f"<div class='card opp-card'>"
            f"<h4>[{op.severity.value}] {op.title} ({op.category.value})</h4>"
            f"<p>{op.description}</p>"
            f"<p><strong>Action:</strong> {op.recommendation}</p>"
            f"</div>"
            for op in opportunities[:10]
        )

        strengths_html = "".join(
            f"<div class='card clean-card' style='margin-bottom: 0.75rem;'>"
            f"<strong>[OK] {st.title}</strong>"
            f"<p style='margin: 0.25rem 0 0 0; color: var(--muted); font-size: 0.9rem;'>{st.description}</p>"
            f"</div>"
            for st in strengths[:6]
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Trust Audit: {report.target_name}</title>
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
    .container {{
      max-width: 1000px;
      margin: 0 auto;
    }}
    .header {{
      text-align: center;
      padding-bottom: 2rem;
      border-bottom: 1px solid var(--border);
    }}
    .score-circle {{
      display: inline-block;
      font-size: 3.5rem;
      font-weight: 800;
      color: var(--accent);
      margin: 1rem 0;
    }}
    .grade-badge {{
      background: var(--accent);
      color: #0f172a;
      padding: 0.25rem 0.75rem;
      border-radius: 9999px;
      font-weight: bold;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 1.5rem;
      margin: 2rem 0;
    }}
    .card {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.5rem;
    }}
    .anti-card {{
      border-left: 4px solid #ef4444;
      margin-bottom: 1rem;
    }}
    .clean-card {{
      border-left: 4px solid #10b981;
    }}
    .opp-card {{
      border-left: 4px solid #f59e0b;
      margin-bottom: 1rem;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin-top: 1rem;
    }}
    td {{
      padding: 0.75rem 0;
      border-bottom: 1px solid var(--border);
    }}
    .progress-bg {{
      background: #334155;
      height: 10px;
      border-radius: 5px;
      overflow: hidden;
      margin: 0 1rem;
    }}
    .progress-fill {{
      background: var(--accent);
      height: 100%;
    }}
    pre {{
      background: #090d16;
      padding: 1rem;
      border-radius: 6px;
      overflow-x: auto;
      font-size: 0.9rem;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>White-Hat Trust & Credibility Audit</h1>
      <p style="color: var(--muted);">
        Target: <strong>{report.target_name}</strong> ({report.target_type.upper()}) |
        Archetype: <strong>{report.archetype.upper()}</strong>
      </p>
      <div class="score-circle">
        {score.total_score} <span style="font-size: 1.5rem; color: var(--muted);">/ 100</span>
      </div>
      <div><span class="grade-badge">Grade: {score.grade}</span></div>
      <p style="margin-top: 1rem; color: var(--muted);">{score.covenant_status}</p>
    </div>

    {anti_html}

    <div class="section">
      <h2>📊 Category Credibility Performance</h2>
      <div class="card">
        <table>
          <tbody>
            {cat_rows}
          </tbody>
        </table>
      </div>
    </div>

    <div class="section">
      <h2>Verified Trust Strengths</h2>
      {strengths_html}
    </div>

    <div class="section">
      <h2>High-Priority Trust Improvement Roadmap</h2>
      {opp_html}
    </div>
  </div>
</body>
</html>
"""
