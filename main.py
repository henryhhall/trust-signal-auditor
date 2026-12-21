"""Main entry point to showcase Trust Signal & Credibility Auditor (v3.0).

This module demonstrates the core capabilities of the trust auditing engine,
including 14-pattern dark-pattern detection, scope-aware static codebase
auditing across 9 archetypes, baseline regression diffing, automated
metadata-aware remediation, and XSS-safe multi-format report generation.

In accordance with project architecture guidelines:
- Operational logic resides in modular files inside `trust_engine/`.
- Each capability is demonstrated in an isolated `example_*()` function.
- `main()` strictly calls those example functions with no inline logic.
- All code strictly complies with PEP 8 and includes thorough comments.
"""

import json
from pathlib import Path
import tempfile

from trust_engine.code_scanner import CodebaseScanner
from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.remediator import TrustRemediator
from trust_engine.report_generator import TrustReportGenerator
from trust_engine.scoring import compare_with_baseline


def example_dark_pattern_detection() -> None:
    """Demonstrates detection of all modern deceptive dark patterns (v3.0)."""
    print("\n" + "=" * 72)
    print("1. SHOWCASE: Dark Pattern & Deceptive UX Detection (14 Rules)")
    print("=" * 72)

    suspicious_code = """
    function initCheckout() {
        // Resetting countdown timer using Date.now() + sessionStorage
        const deadline = Date.now() + 15 * 60 * 1000;
        sessionStorage.setItem("deal_time", deadline);

        // Confirmshaming button
        const declineBtn = '<button>No thanks, I hate saving money</button>';

        // Fabricated buyer toast notifications
        const recentBuyers = ["Sarah from Austin", "David from Chicago"];

        // Pre-checked React recurring subscription
        const upsell = '<input type="checkbox" defaultChecked={true} /> Auto-renew protection plan';

        // Fake low-stock warning
        const banner = '<div class="alert">Only 2 left in stock! Hurry!</div>';

        // Fake live viewer counter
        const viewers = Math.floor(Math.random() * 40) + " people are viewing this right now";

        // Trick-question double negative opt-out
        const trick = '<label>Uncheck this box if you do not wish to receive offers</label>';

        // Unverified static security seal
        const seal = '<img src="/img/norton-secured.png" alt="Norton Secured" />';
    }
    """

    detector = DarkPatternDetector()
    findings = detector.scan_content(suspicious_code, file_path="checkout.tsx")

    print(f"[*] Detected {len(findings)} deceptive anti-patterns:")
    for finding in findings:
        print(f"  [X] [{finding.rule_id}] {finding.title} (line {finding.line_number})")
        print(f"      Penalty: {finding.impact_points:.1f} pts | Severity: {finding.severity.value}")


def example_codebase_scan() -> None:
    """Demonstrates scope-aware static codebase scanning with archetype weighting."""
    print("\n" + "=" * 72)
    print("2. SHOWCASE: Scope-Aware Codebase Audit & @graph JSON-LD")
    print("=" * 72)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        public_dir = tmp_path / "public" / ".well-known"
        public_dir.mkdir(parents=True, exist_ok=True)

        (public_dir / "security.txt").write_text(
            "Contact: mailto:security@acme-cloud.io\nExpires: 2028-12-31T23:59:59.000Z\n",
            encoding="utf-8",
        )
        (tmp_path / "public" / "_headers").write_text(
            "/*\n  Strict-Transport-Security: max-age=31536000; includeSubDomains\n  X-Frame-Options: SAMEORIGIN\n",
            encoding="utf-8",
        )
        (tmp_path / "public" / "llms.txt").write_text(
            "# Acme Cloud\n\n> Enterprise platform.\n"
            "- [Privacy](https://acme-cloud.io/privacy)\n"
            "- [Docs](https://acme-cloud.io/docs)\n",
            encoding="utf-8",
        )

        src_pages = tmp_path / "src" / "pages"
        src_pages.mkdir(parents=True, exist_ok=True)
        (src_pages / "index.astro").write_text(
            """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta name="author" content="Jane Rivera, Principal Architect" />
                <script type="application/ld+json">
                {
                    "@context": "https://schema.org",
                    "@graph": [
                        {
                            "@type": "Organization",
                            "name": "Acme Cloud Platform Inc.",
                            "url": "https://acme-cloud.io",
                            "address": {"@type": "PostalAddress", "streetAddress": "100 Tech Blvd, Austin, TX 78701"},
                            "contactPoint": {"@type": "ContactPoint", "telephone": "+1-800-555-0199"},
                            "sameAs": ["https://www.linkedin.com/company/acme-cloud"]
                        },
                        {"@type": "FAQPage", "mainEntity": []}
                    ]
                }
                </script>
            </head>
            <body>
                <section class="team">
                    <a href="https://linkedin.com/in/janerivera">Jane Rivera</a>
                    <p>SOC 2 Type II certified | <a href="/case-studies">Case Studies</a></p>
                    <a href="https://www.g2.com/products/acme-cloud/reviews">G2 Reviews</a>
                </section>
                <form>
                    <div aria-hidden="true" style="position:absolute;left:-9999px;">
                        <input type="text" id="hp_company" name="hp_company" tabindex="-1" />
                    </div>
                </form>
                <footer>
                    <p>100 Tech Blvd, Austin, TX 78701 | Company Registration: 12345678-TX</p>
                    <p>
                        <a href="mailto:support@acme-cloud.io">Email</a> |
                        <a href="tel:+18005550199">Call</a> (Replies within 2 hours)
                    </p>
                    <p>Pricing starts at $49/month with our 30-day guarantee.</p>
                    <p>
                        <a href="/privacy">Privacy</a> | <a href="/terms">Terms</a> |
                        <a href="/refund">Refund</a> | <a href="/faq">FAQ</a>
                    </p>
                    <div class="cookie-banner"><img alt="Stripe PCI-DSS" src="/stripe.svg" /></div>
                </footer>
            </body>
            </html>
            """,
            encoding="utf-8",
        )

        scanner = CodebaseScanner(root_dir=str(tmp_path), archetype="saas", max_workers=4)
        report = scanner.scan()

        print(f"[*] Target: sample-saas-platform | Archetype: {report.archetype.upper()}")
        print(f"[*] Composite Trust Score: {report.score.total_score} / 100.0 (Grade: {report.score.grade})")
        print(f"[*] Live-Only Rules Excluded from Static Denominator: {len(report.score.not_applicable_rules)}")
        print(f"[*] Verified Signals: {report.score.total_signals_found} | Deficits: {report.score.total_deficits}")


def example_baseline_regression_diff() -> None:
    """Demonstrates CI/CD baseline diffing to detect score improvements or regressions."""
    print("\n" + "=" * 72)
    print("3. SHOWCASE: Baseline Regression Diffing (--baseline)")
    print("=" * 72)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        page = tmp_path / "index.html"
        page.write_text(
            '<footer><a href="/privacy">Privacy</a><a href="mailto:hi@realbrand.io">Email</a></footer>',
            encoding="utf-8",
        )

        before_report = CodebaseScanner(str(tmp_path), archetype="general").scan()
        baseline_json = json.loads(TrustReportGenerator.render_json(before_report))

        # Apply automated remediation and re-scan
        TrustRemediator(str(tmp_path)).auto_remediate(before_report, dry_run=False)
        after_report = CodebaseScanner(str(tmp_path), archetype="general").scan()
        diff = compare_with_baseline(after_report, baseline_json)

        print(
            f"[*] Before Score: {diff.baseline_score} -> After Score: {diff.current_score} "
            f"({diff.score_delta:+.1f} pts)"
        )
        print(f"[*] Newly Verified Signals: {', '.join(diff.gained_signals) or 'None'}")
        print(f"[*] Regression Flagged: {diff.is_regression}")


def example_automated_remediation() -> None:
    """Demonstrates metadata-aware dry-run and drop-in remediation generation."""
    print("\n" + "=" * 72)
    print("4. SHOWCASE: Automated Trust Remediation Generator")
    print("=" * 72)

    sec_txt = TrustRemediator.generate_security_txt(security_email="security@acme-cloud.io")
    print("[+] Generated dynamic RFC 9116 security.txt:")
    for line in sec_txt.strip().splitlines():
        print(f"    {line}")

    headers_cfg = TrustRemediator.generate_security_headers_cloudflare()
    print("\n[+] Generated Security Headers (_headers):")
    for line in headers_cfg.strip().splitlines()[:4]:
        print(f"    {line}")


def example_multi_format_reporting() -> None:
    """Demonstrates Markdown, SARIF v2.1.0, XSS-safe HTML, and SVG badge rendering."""
    print("\n" + "=" * 72)
    print("5. SHOWCASE: Multi-Format Reporting (SARIF, HTML, Markdown, SVG)")
    print("=" * 72)

    current_dir = Path(__file__).resolve().parent
    report = CodebaseScanner(root_dir=str(current_dir), archetype="opensource").scan()

    sarif_str = TrustReportGenerator.render_sarif(report)
    html_str = TrustReportGenerator.render_html(report)
    svg_badge = TrustReportGenerator.render_svg_badge(report)

    print(f"[+] SARIF v2.1.0 generated ({len(sarif_str)} bytes)")
    print(f"[+] XSS-hardened HTML dashboard generated ({len(html_str)} bytes)")
    print(f"[+] SVG Trust Badge generated ({len(svg_badge)} bytes)")


def main() -> None:
    """Main entry point showcasing all Trust Signal Auditor v3.0 features."""
    print("\n[*] STARTING TRUST SIGNAL AUDITOR v3.0 SHOWCASE")
    example_dark_pattern_detection()
    example_codebase_scan()
    example_baseline_regression_diff()
    example_automated_remediation()
    example_multi_format_reporting()
    print("\n[OK] All showcase examples completed successfully.")


if __name__ == "__main__":
    main()
