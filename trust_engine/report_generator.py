"""Report generator for formatting Trust Engine audit findings.

This module formats TrustReportData into colored terminal output, comprehensive
Markdown audit reports, and structured JSON files. It uses ASCII-safe symbols
to guarantee 100% reliability across all Windows PowerShell code pages.
All code strictly complies with PEP 8.
"""

import json
import sys
from typing import Dict, List
import colorama
from colorama import Fore, Style
from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustFinding,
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
        print(f"Score:        {score_color}{Style.BRIGHT}{score.total_score}/100.0 [{bar}] (Grade: {score.grade}){Style.RESET_ALL}")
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
            print(f"\n{Fore.RED}{Style.BRIGHT}[!] DECEPTIVE ANTI-PATTERNS DETECTED ({len(anti_patterns)}):{Style.RESET_ALL}")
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
            print(f"\n{Fore.YELLOW}{Style.BRIGHT}[*] HIGH-PRIORITY TRUST RECOMMENDATIONS ({len(critical_missing)}):{Style.RESET_ALL}")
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
            "> **Audit Covenant**: 100% White-Hat Trust. Zero fake reviews, zero artificial urgency, zero dark patterns.",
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
            lines.append("> Deceptive marketing tactics directly destroy customer trust and invite regulatory penalties.")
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
            "score": {
                "total_score": report.score.total_score,
                "grade": report.score.grade,
                "covenant_status": report.score.covenant_status,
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
