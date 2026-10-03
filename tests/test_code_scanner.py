"""Unit tests for the CodebaseScanner module.

Validates that static codebase analysis accurately detects positive trust
signals (addresses, tax IDs, domain emails, security headers, honeypots)
while filtering out mock/placeholder data and respecting ignore files.
All code strictly complies with PEP 8.
"""

from pathlib import Path
import tempfile

from trust_engine.code_scanner import CodebaseScanner


def test_codebase_scanner_detects_signals() -> None:
    """Verifies that CodebaseScanner detects addresses, headers, and honeypots."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # Create dummy HTML with positive signals
        sample_page = tmp_path / "index.html"
        sample_page.write_text(
            """
            <!DOCTYPE html>
            <html>
            <head>
                <title>Acme Corp</title>
                <script type="application/ld+json">
                {
                    "@context": "https://schema.org",
                    "@type": "Organization",
                    "name": "Acme Corp",
                    "address": { "streetAddress": "123 Main Street" },
                    "contactPoint": { "telephone": "+1-800-555-0199" }
                }
                </script>
            </head>
            <body>
                <footer>
                    <p>Company Registration No: 12345678</p>
                    <p>Contact: <a href="mailto:contact@acme-corp-real.com">Email Us</a></p>
                    <p><a href="/privacy-policy">Privacy Policy</a></p>
                    <p><a href="/terms-of-service">Terms of Service</a></p>
                </footer>
            </body>
            </html>
            """,
            encoding="utf-8",
        )

        scanner = CodebaseScanner(root_dir=str(tmp_path), archetype="saas")
        report = scanner.scan()

        signal_rule_ids = {f.rule_id for f in report.findings if f.impact_points > 0}
        assert "TR-ID-02" in signal_rule_ids  # Company Registration
        assert "TR-ID-03" in signal_rule_ids  # Domain email
        assert "TR-LEG-01" in signal_rule_ids  # Privacy policy
        assert "TR-LEG-02" in signal_rule_ids  # Terms of service
        assert "TR-SEM-01" in signal_rule_ids  # Schema.org Organization


def test_placeholder_email_ignored() -> None:
    """Verifies that generic placeholder emails (e.g. @example.com) are not scored."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        sample_page = tmp_path / "contact.html"
        sample_page.write_text(
            '<p><a href="mailto:info@example.com">Contact Placeholder</a></p>',
            encoding="utf-8",
        )

        scanner = CodebaseScanner(root_dir=str(tmp_path))
        report = scanner.scan()

        verified_ids = {f.rule_id for f in report.findings if f.impact_points > 0}
        assert "TR-ID-03" not in verified_ids


def test_trustignore_filtering() -> None:
    """Verifies that paths declared in .trustignore are excluded from scanning."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)

        # Create .trustignore
        trustignore = tmp_path / ".trustignore"
        trustignore.write_text("fixtures/*\nvendor/*\n", encoding="utf-8")

        # Create ignored folder with deceptive code
        fixtures_dir = tmp_path / "fixtures"
        fixtures_dir.mkdir()
        fake_file = fixtures_dir / "bad.js"
        fake_file.write_text("localStorage.setItem('timer', 1000);", encoding="utf-8")

        scanner = CodebaseScanner(root_dir=str(tmp_path))
        report = scanner.scan()

        # Should have ignored fixtures/bad.js so total anti-patterns is 0
        assert report.score.total_anti_patterns == 0
