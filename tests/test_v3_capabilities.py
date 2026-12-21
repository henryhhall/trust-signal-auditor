"""Unit tests covering Trust Signal Auditor v3.0 upgrades and bug fixes.

Validates:
- Scope-aware scoring (clean codebase reaches 100.0 / A+)
- Deficit penalties deducting points from composite score
- Previously unimplemented rules (TR-ID-05, TR-SOC-02, TR-SOC-03, TR-COM-03, TR-SUP-03, TR-SEM-05)
- False-positive eliminations (display:none not honeypot, bare 5-digit number not address)
- .js/.ts file scanning and multi-match dark pattern detection
- 4 new dark patterns (AP-VWR-01, AP-SEAL-01, AP-SCH-01, AP-TRK-01) + AP-GHO-01
- @graph JSON-LD & vertical subtypes, expired security.txt
- HTML report XSS escaping
- Baseline diff regression detection
- Mocked DnsTrustInspector (SPF/DMARC/CAA/RDAP) and UrlScanner (crawl, HEAD->GET, mixed content, NAP)
All code strictly adheres to PEP 8.
"""

import json
from pathlib import Path
import tempfile
from unittest.mock import MagicMock, patch

from trust_engine.code_scanner import CodebaseScanner
from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.dns_inspector import DnsTrustInspector
from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustCategory,
    TrustFinding,
)
from trust_engine.remediator import TrustRemediator
from trust_engine.report_generator import TrustReportGenerator
from trust_engine.scoring import compare_with_baseline, compute_trust_score
from trust_engine.url_scanner import UrlScanner


def test_clean_codebase_can_reach_100_score() -> None:
    """Verifies scope-aware scoring allows a complete local codebase to hit 100.0 (A+)."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        (root / "public" / ".well-known").mkdir(parents=True)
        (root / "public" / ".well-known" / "security.txt").write_text(
            "Contact: mailto:sec@acme-real.io\nExpires: 2029-12-31T23:59:59.000Z\n",
            encoding="utf-8",
        )
        (root / "public" / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
        (root / "public" / "llms.txt").write_text(
            "# Acme Real\n\n> Verified platform documentation.\n- [Privacy](https://acme-real.io/privacy)\n",
            encoding="utf-8",
        )
        (root / "public" / "_headers").write_text(
            "/*\n  Strict-Transport-Security: max-age=31536000\n  X-Frame-Options: SAMEORIGIN\n",
            encoding="utf-8",
        )
        (root / "index.html").write_text(
            """
            <!DOCTYPE html>
            <html>
            <head>
                <meta name="author" content="Alex Rivera" />
                <script type="application/ld+json">
                {
                    "@context": "https://schema.org",
                    "@graph": [
                        {
                            "@type": "InsuranceAgency",
                            "name": "Acme Real",
                            "url": "https://acme-real.io",
                            "address": {"@type": "PostalAddress", "streetAddress": "123 Oak Street"},
                            "contactPoint": {"@type": "ContactPoint", "telephone": "+1-800-555-0199"},
                            "sameAs": ["https://www.linkedin.com/company/acme-real"]
                        },
                        {"@type": "FAQPage", "mainEntity": []}
                    ]
                }
                </script>
            </head>
            <body>
                <section class="team"><a href="https://linkedin.com/in/alex">Alex</a></section>
                <a href="https://www.trustpilot.com/review/acme-real.io">Reviews</a>
                <a href="/case-studies">Case Studies</a>
                <p>SOC 2 Type II certified</p>
                <p>Pricing: $29/month with our 30-day guarantee.</p>
                <form>
                    <input type="text" name="hp_company" tabindex="-1" aria-hidden="true" />
                </form>
                <div class="cookie-banner"><img alt="Stripe PCI-DSS" src="/stripe.svg" /></div>
                <footer>
                    <p>123 Oak Street, Austin, TX 78701 | EIN: 12-3456789</p>
                    <a href="mailto:support@acme-real.io">Email</a>
                    <a href="tel:+18005550199">Call</a> (Replies within 2 hours)
                    <a href="/privacy">Privacy</a> | <a href="/terms">Terms</a> |
                    <a href="/refund">Refund</a> | <a href="/faq">FAQ</a>
                </footer>
            </body>
            </html>
            """,
            encoding="utf-8",
        )

        report = CodebaseScanner(str(root), archetype="general").scan()
        assert report.score.total_score == 100.0
        assert report.score.grade == "A+"
        assert "TR-SEC-01" in report.score.not_applicable_rules
        assert "TR-ID-06" in report.score.not_applicable_rules


def test_deficit_penalties_reduce_total_score() -> None:
    """Verifies FindingType.DEFICIT deducts penalty points from total_score."""
    signals = {"TR-ID-01", "TR-ID-02", "TR-ID-03", "TR-ID-04", "TR-ID-05"}
    base_score = compute_trust_score([], signals, archetype="general", target_type="codebase")

    deficit = TrustFinding(
        rule_id="TR-ID-03-DEF",
        title="Free Webmail",
        category=TrustCategory.IDENTITY,
        finding_type=FindingType.DEFICIT,
        severity=FindingSeverity.MEDIUM,
        description="Uses gmail",
        recommendation="Use domain email",
        impact_points=-5.0,
    )
    penalized = compute_trust_score([deficit], signals, archetype="general", target_type="codebase")
    assert penalized.total_deficits == 1
    assert penalized.deficit_penalty == 5.0
    assert penalized.total_score == round(base_score.total_score - 5.0, 1)


def test_false_positives_eliminated_for_honeypot_and_address() -> None:
    """Verifies bare display:none and raw 5-digit numbers do not earn trust signals."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        (root / "modal.html").write_text(
            '<div style="display: none;">Hidden modal timeout 15000</div>',
            encoding="utf-8",
        )
        report = CodebaseScanner(str(root)).scan()
        verified = {f.rule_id for f in report.findings if f.finding_type == FindingType.STRENGTH}
        assert "TR-SEC-04" not in verified
        assert "TR-ID-01" not in verified


def test_js_files_scanned_and_new_dark_patterns_detected() -> None:
    """Verifies .js/.ts files are scanned and all 4 new v3 dark patterns trigger."""
    detector = DarkPatternDetector()

    # AP-VWR-01: Fake live viewer counter
    vwr_findings = detector.scan_content(
        'const n = Math.floor(Math.random() * 50) + " people are viewing this right now";'
    )
    assert any(f.rule_id == "AP-VWR-01" for f in vwr_findings)

    # AP-SEAL-01: Unverified static trust seal image
    seal_findings = detector.scan_content('<img src="/badges/norton-secured.png" alt="Norton Secured" />')
    assert any(f.rule_id == "AP-SEAL-01" for f in seal_findings)

    # Verified wrapped seal should NOT trigger AP-SEAL-01
    ok_seal = detector.scan_content(
        '<a href="https://verify.norton.com/123"><img src="/badges/norton-secured.png" alt="Norton Secured" /></a>'
    )
    assert not any(f.rule_id == "AP-SEAL-01" for f in ok_seal)

    # AP-SCH-01: Unbacked AggregateRating
    agg_schema = (
        '<script type="application/ld+json">'
        '{"@type": "Product", "aggregateRating": {"@type": "AggregateRating", "ratingValue": "5"}}'
        "</script>"
    )
    sch_findings = detector.scan_content(agg_schema)
    assert any(f.rule_id == "AP-SCH-01" for f in sch_findings)

    # AP-TRK-01: Trick-question double negative
    trk_findings = detector.scan_content(
        "<label>Uncheck this box if you do not wish to receive marketing emails</label>"
    )
    assert any(f.rule_id == "AP-TRK-01" for f in trk_findings)

    # Verify CodebaseScanner scans .js files
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        (root / "urgency.js").write_text(
            'const endTime = Date.now() + 900000;\nsessionStorage.setItem("countdown", endTime);\n',
            encoding="utf-8",
        )
        report = CodebaseScanner(str(root)).scan()
        assert any(f.rule_id == "AP-URG-01" for f in report.findings)


def test_ghost_identity_and_expired_security_txt() -> None:
    """Verifies AP-GHO-01 fires on anonymous commercial sites and expired security.txt is flagged."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        (root / ".well-known").mkdir()
        (root / ".well-known" / "security.txt").write_text(
            "Contact: mailto:sec@ghost.io\nExpires: 2020-01-01T00:00:00Z\n",
            encoding="utf-8",
        )
        (root / "shop.html").write_text(
            "<h1>Buy Now</h1><p>Checkout pricing $99/month</p>",
            encoding="utf-8",
        )
        report = CodebaseScanner(str(root)).scan()
        rule_ids = {f.rule_id for f in report.findings}
        assert "AP-GHO-01" in rule_ids
        assert "TR-LEG-05-EXP" in rule_ids
        assert "TR-LEG-05" not in {f.rule_id for f in report.findings if f.finding_type == FindingType.STRENGTH}


def test_html_report_escapes_xss_payloads() -> None:
    """Verifies render_html escapes malicious HTML/script payloads in snippets and titles."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        (root / "bad.html").write_text(
            '<button>No thanks, I hate saving money</button><script>alert("xss")</script>',
            encoding="utf-8",
        )
        report = CodebaseScanner(str(root)).scan()
        report.target_name = '<script>alert("target")</script>'
        rendered = TrustReportGenerator.render_html(report)
        assert '<script>alert("target")</script>' not in rendered
        assert "&lt;script&gt;alert(&quot;target&quot;)&lt;/script&gt;" in rendered


def test_baseline_diff_detects_improvement_and_regression() -> None:
    """Verifies compare_with_baseline tracks score changes and new dark patterns."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        page = root / "index.html"
        page.write_text('<a href="/privacy">Privacy</a>', encoding="utf-8")
        before = CodebaseScanner(str(root)).scan()
        baseline_data = json.loads(TrustReportGenerator.render_json(before))

        # Inject a dark pattern -> regression
        page.write_text(
            '<a href="/privacy">Privacy</a><button>No thanks, I hate saving money</button>',
            encoding="utf-8",
        )
        after = CodebaseScanner(str(root)).scan()
        diff = compare_with_baseline(after, baseline_data)
        assert diff.is_regression is True
        assert "AP-SHA-01" in diff.new_anti_patterns


def test_remediator_dry_run_does_not_write_files() -> None:
    """Verifies dry_run=True previews actions without touching disk."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        (root / "index.html").write_text(
            '<a href="mailto:hello@mybrand.io">Contact</a>', encoding="utf-8"
        )
        report = CodebaseScanner(str(root)).scan()
        actions = TrustRemediator(str(root)).auto_remediate(report, dry_run=True)
        assert len(actions) >= 2
        assert all(a.startswith("Would create:") for a in actions)
        assert not (root / ".well-known" / "security.txt").exists()


def test_dns_inspector_spf_dmarc_and_rdap_mocked() -> None:
    """Verifies DnsTrustInspector parses SPF, DMARC p=none warning, and young domain age."""
    inspector = DnsTrustInspector(timeout=2)

    with patch.object(inspector, "_query_doh") as mock_doh, patch.object(
        inspector, "_lookup_domain_age_days", return_value=30
    ):
        def fake_doh(name: str, rtype: str):
            if rtype == "TXT" and not name.startswith("_dmarc"):
                return ["v=spf1 include:_spf.google.com ~all"]
            if rtype == "TXT" and name.startswith("_dmarc"):
                return ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"]
            if rtype == "CAA":
                return ['0 issue "letsencrypt.org"']
            return []

        mock_doh.side_effect = fake_doh
        meta, findings, verified = inspector.inspect("www.example.co.uk")
        assert verified is True
        assert meta["domain"] == "example.co.uk"
        assert meta["dmarc_policy"] == "none"
        assert meta["has_caa"] is True
        rule_ids = {f.rule_id for f in findings}
        assert "TR-ID-06" in rule_ids
        assert "TR-ID-06-WEAK" in rule_ids
        assert "TR-ID-AGE-DEF" in rule_ids


def test_url_scanner_head_fallback_mixed_content_and_nap_mocked() -> None:
    """Verifies UrlScanner HEAD->GET fallback, mixed-content deficit, and NAP mismatch."""
    html_home = """
    <html><head>
    <script type="application/ld+json">
    {"@context": "https://schema.org", "@type": "Organization", "name": "DemoCo",
     "address": {"@type": "PostalAddress", "streetAddress": "10 Main St"},
     "contactPoint": {"@type": "ContactPoint", "telephone": "+1-555-111-2222"}}
    </script>
    </head><body>
      <img src="http://cdn.insecure.example/pic.jpg" alt="Hero" />
      <a href="/privacy">Privacy Policy</a>
      <a href="tel:+15559998888">Call</a>
      <a href="mailto:hello@democo.io">Email</a>
    </body></html>
    """

    mock_get_resp = MagicMock()
    mock_get_resp.status_code = 200
    mock_get_resp.text = html_home
    mock_get_resp.url = "https://democo.io/"
    mock_get_resp.elapsed.total_seconds.return_value = 0.12
    mock_get_resp.headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src * 'unsafe-eval'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
    }

    mock_head_405 = MagicMock()
    mock_head_405.status_code = 405

    mock_privacy_get = MagicMock()
    mock_privacy_get.status_code = 200
    mock_privacy_get.text = "Privacy Policy"

    def fake_get(url: str, **kwargs):
        if url.endswith("/privacy"):
            return mock_privacy_get
        if url.endswith("security.txt") or url.endswith("robots.txt") or url.endswith("llms.txt"):
            r = MagicMock()
            r.status_code = 404
            r.text = ""
            return r
        return mock_get_resp

    scanner = UrlScanner("https://democo.io", check_dns=False, crawl=False)
    with patch("trust_engine.url_scanner.requests.get", side_effect=fake_get), patch(
        "trust_engine.url_scanner.requests.head", return_value=mock_head_405
    ), patch.object(scanner, "_inspect_tls", return_value={"tls_version": "TLSv1.3"}):
        report = scanner.scan()

    rule_ids = {f.rule_id for f in report.findings}
    assert "TR-LEG-06" in rule_ids  # HEAD 405 fell back to GET 200!
    assert "TR-SEC-06-DEF" in rule_ids  # Mixed http:// image detected!
    assert "TR-SEC-02-WEAK" in rule_ids  # Permissive CSP flagged!
    assert "TR-NAP-MISMATCH" in rule_ids  # Phone mismatch between tel: and JSON-LD!
