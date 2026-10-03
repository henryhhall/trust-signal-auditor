"""Main entry point to showcase Trust Signal & Credibility Auditor functionality.

This module demonstrates the core capabilities of the trust auditing engine,
including static codebase auditing, dark pattern detection, automated remediation,
and multi-format report generation. All code complies with PEP 8 and includes
comprehensive comments.
"""

from pathlib import Path
import tempfile

from trust_engine.code_scanner import CodebaseScanner
from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.remediator import TrustRemediator
from trust_engine.report_generator import TrustReportGenerator


def example_dark_pattern_detection() -> None:
    """Demonstrates detection of modern deceptive patterns and black-hat tactics."""
    print("\n" + "=" * 70)
    print("1. SHOWCASE: Dark Pattern & Deceptive Urgency Detection")
    print("=" * 70)

    # Sample snippet simulating deceptive marketing gimmicks
    suspicious_code = """
    function initCheckout() {
        // Resetting countdown timer
        let distance = new Date().getTime() + 15 * 60 * 1000;
        localStorage.setItem("deal_time", distance);

        // Confirmshaming button
        const declineBtn = '<button>No thanks, I hate saving money</button>';

        // Fabricated buyer toast notifications
        const recentBuyers = ["Sarah from Austin", "David from Chicago"];

        // Pre-checked hidden subscription
        const upsell = '<input type="checkbox" checked> Auto-renew monthly protection plan';

        // Fake low stock warning
        const banner = '<div class="alert">Only 2 left in stock! Hurry!</div>';
    }
    """

    detector = DarkPatternDetector()
    findings = detector.scan_content(suspicious_code, file_path="checkout.js")

    print(f"[*] Detected {len(findings)} deceptive anti-patterns:")
    for finding in findings:
        print(f"  [X] [{finding.rule_id}] {finding.title}")
        print(f"      Penalty: {finding.impact_points:.1f} pts | Severity: {finding.severity.value}")
        print(f"      Recommendation: {finding.recommendation}")


def example_codebase_scan() -> None:
    """Demonstrates static codebase scanning with archetype-tailored weights."""
    print("\n" + "=" * 70)
    print("2. SHOWCASE: Codebase Trust Audit with Archetype Weighting")
    print("=" * 70)

    # Build a representative SaaS project fixture in a temporary directory
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        public_dir = tmp_path / "public" / ".well-known"
        public_dir.mkdir(parents=True, exist_ok=True)

        # RFC 9116 security.txt
        (public_dir / "security.txt").write_text(
            "Contact: mailto:security@cloudflare-tested.com\nExpires: 2027-12-31T23:59:59.000Z\n",
            encoding="utf-8",
        )

        # Cloudflare security headers
        (tmp_path / "public" / "_headers").write_text(
            "/*\n  Strict-Transport-Security: max-age=31536000; includeSubDomains\n  X-Frame-Options: SAMEORIGIN\n",
            encoding="utf-8",
        )

        # Astro / HTML layout with Schema.org JSON-LD and trust signals
        src_pages = tmp_path / "src" / "pages"
        src_pages.mkdir(parents=True, exist_ok=True)
        (src_pages / "index.astro").write_text(
            """
            ---
            // Acme SaaS Main Page
            ---
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <title>Acme Cloud Platform</title>
                <script type="application/ld+json">
                {
                    "@context": "https://schema.org",
                    "@type": "Organization",
                    "name": "Acme Cloud Platform Inc.",
                    "address": {
                        "@type": "PostalAddress",
                        "streetAddress": "100 Tech Blvd, Suite 200",
                        "addressLocality": "Austin",
                        "addressRegion": "TX",
                        "postalCode": "78701",
                        "addressCountry": "US"
                    },
                    "contactPoint": {
                        "@type": "ContactPoint",
                        "telephone": "+1-800-555-0199",
                        "contactType": "customer service"
                    }
                }
                </script>
            </head>
            <body>
                <footer>
                    <p>Company Registration: 12345678-TX | VAT: US12345678</p>
                    <p>Contact: <a href="mailto:support@acme-cloud.io">support@acme-cloud.io</a></p>
                    <p><a href="/privacy">Privacy Policy</a> | <a href="/terms">Terms of Service</a></p>
                    <p><a href="/refund">Refund &amp; Cancellation Policy</a></p>
                    <div style="display:none;" aria-hidden="true">
                        <label for="fax_decoy">Do not fill</label>
                        <input type="text" id="fax_decoy" name="fax_decoy" tabindex="-1" />
                    </div>
                </footer>
            </body>
            </html>
            """,
            encoding="utf-8",
        )

        scanner = CodebaseScanner(
            root_dir=str(tmp_path),
            archetype="saas",
            max_workers=4,
        )
        report = scanner.scan()

        print(f"[*] Audited Target: sample-saas-platform ({report.target_type})")
        print(f"[*] Business Archetype: {report.archetype.upper()}")
        print(f"[*] Composite Trust Score: {report.score.total_score} / 100.0 (Grade: {report.score.grade})")
        print(f"[*] White-Hat Covenant: {report.score.covenant_status}")
        print(f"[*] Verified Signals Discovered: {report.score.total_signals_found}")
        print(f"[*] Improvement Opportunities: {report.score.total_opportunities}")
        print("\n[*] Category Performance Breakdown:")
        for cat_name, score_pct in report.score.category_scores.items():
            print(f"    * {cat_name:<28}: {score_pct:5.1f}%")


def example_automated_remediation() -> None:
    """Demonstrates automated generation of drop-in remediation assets."""
    print("\n" + "=" * 70)
    print("3. SHOWCASE: Automated Trust Remediation Generator")
    print("=" * 70)

    # Use a temporary directory to demonstrate artifact generation safely
    with tempfile.TemporaryDirectory() as tmp_dir:
        remediator = TrustRemediator(target_dir=tmp_dir)

        # 1. Generate RFC 9116 security.txt
        sec_txt = remediator.generate_security_txt(
            security_email="security@company.com",
            policy_url="https://company.com/security",
        )
        print("[+] Generated RFC 9116 security.txt sample:")
        for line in sec_txt.strip().splitlines()[:3]:
            print(f"    {line}")

        # 2. Generate Cloudflare / Netlify modern security headers
        headers_cfg = remediator.generate_security_headers_cloudflare()
        print("\n[+] Generated Security Headers (_headers) sample:")
        for line in headers_cfg.strip().splitlines()[:3]:
            print(f"    {line}")

        # 3. Generate accessible form honeypot HTML
        honeypot = remediator.generate_honeypot_snippet()
        print("\n[+] Generated Accessible Form Honeypot HTML:")
        print(f"    {honeypot.strip()}")


def example_multi_format_reporting() -> None:
    """Demonstrates rendering across Markdown, SARIF, and SVG badge formats."""
    print("\n" + "=" * 70)
    print("4. SHOWCASE: Multi-Format Reporting (SARIF, Markdown, SVG Badge)")
    print("=" * 70)

    current_dir = Path(__file__).resolve().parent
    scanner = CodebaseScanner(root_dir=str(current_dir), archetype="general")
    report = scanner.scan()

    # Generate Markdown preview
    md_content = TrustReportGenerator.render_markdown(report)
    first_heading = md_content.splitlines()[0] if md_content else ""
    print(f"[+] Markdown Report Header: {first_heading}")

    # Generate SARIF v2.1.0 JSON preview
    sarif_str = TrustReportGenerator.render_sarif(report)
    print(f"[+] Generated OASIS SARIF v2.1.0 ({len(sarif_str)} bytes) for CI/CD integration")

    # Generate SVG Badge preview
    svg_badge = TrustReportGenerator.render_svg_badge(report)
    print(f"[+] Generated SVG Trust Badge ({len(svg_badge)} bytes)")


def main() -> None:
    """Main method acting as the entry point to showcase functionality."""
    print("\n[*] STARTING TRUST SIGNAL AUDITOR SHOWCASE")
    example_dark_pattern_detection()
    example_codebase_scan()
    example_automated_remediation()
    example_multi_format_reporting()
    print("\n[OK] All showcase examples completed successfully.")


if __name__ == "__main__":
    main()
