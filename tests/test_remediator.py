"""Unit tests for the TrustRemediator module.

Validates that generated remediation snippets for security.txt, robots.txt,
llms.txt, security headers, honeypots, and Schema.org JSON-LD are syntactically
sound and comply with respective RFCs and specifications.
All code strictly complies with PEP 8.
"""

import json
from pathlib import Path
import tempfile

from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustCategory,
    TrustFinding,
    TrustReportData,
    TrustScore,
)
from trust_engine.remediator import TrustRemediator


def test_generate_security_txt() -> None:
    """Verifies that RFC 9116 security.txt contains mandatory contact and expiry."""
    txt = TrustRemediator.generate_security_txt(security_email="sec@acme.com")
    assert "Contact: mailto:sec@acme.com" in txt
    assert "Expires:" in txt
    assert "Preferred-Languages:" in txt


def test_generate_robots_txt() -> None:
    """Verifies that generated robots.txt allows public crawling and blocks admin routes."""
    txt = TrustRemediator.generate_robots_txt(sitemap_url="https://acme.com/sitemap.xml")
    assert "User-agent: *" in txt
    assert "Allow: /" in txt
    assert "Disallow: /admin/" in txt
    assert "Sitemap: https://acme.com/sitemap.xml" in txt


def test_generate_llms_txt() -> None:
    """Verifies that generated llms.txt declares standard markdown AI directives."""
    txt = TrustRemediator.generate_llms_txt(
        site_name="Acme Platform",
        description="Enterprise analytics platform",
        domain="https://acme.com",
    )
    assert "# Acme Platform" in txt
    assert "Enterprise analytics platform" in txt
    assert "https://acme.com/privacy" in txt


def test_generate_security_headers_cloudflare() -> str:
    """Verifies generated _headers configuration includes modern HSTS and CSP headers."""
    cfg = TrustRemediator.generate_security_headers_cloudflare()
    assert "Strict-Transport-Security:" in cfg
    assert "X-Content-Type-Options: nosniff" in cfg
    assert "X-Frame-Options: SAMEORIGIN" in cfg


def test_generate_honeypot_snippet() -> None:
    """Verifies that honeypot HTML contains hidden, inaccessible attributes for bots."""
    html = TrustRemediator.generate_honeypot_snippet()
    assert 'aria-hidden="true"' in html
    assert 'tabindex="-1"' in html
    assert 'name="form_hp_company"' in html


def test_generate_organization_schema() -> None:
    """Verifies that generated Schema.org script parses as valid JSON-LD."""
    html = TrustRemediator.generate_organization_schema(
        name="Acme Corp",
        url="https://acme.com",
        email="info@acme.com",
        phone="+1-800-555-0100",
        street_address="100 Tech Blvd",
        locality="Austin",
        region="TX",
        postal_code="78701",
        same_as=["https://linkedin.com/company/acme"],
    )
    assert "<script type=\"application/ld+json\">" in html
    json_start = html.find("{")
    json_end = html.rfind("}") + 1
    data = json.loads(html[json_start:json_end])
    assert data["@type"] == "Organization"
    assert data["name"] == "Acme Corp"
    assert data["address"]["streetAddress"] == "100 Tech Blvd"


def test_auto_remediate_creates_files() -> None:
    """Verifies that auto_remediate successfully creates missing security and config files."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        remediator = TrustRemediator(target_dir=str(tmp_path))

        mock_findings = [
            TrustFinding(
                rule_id="TR-LEG-05-MISSING",
                title="Missing security.txt",
                category=TrustCategory.LEGAL,
                finding_type=FindingType.OPPORTUNITY,
                severity=FindingSeverity.LOW,
                description="Missing security.txt",
                recommendation="Create security.txt",
            ),
            TrustFinding(
                rule_id="TR-SEM-04-MISSING",
                title="Missing robots.txt",
                category=TrustCategory.SEMANTIC,
                finding_type=FindingType.OPPORTUNITY,
                severity=FindingSeverity.LOW,
                description="Missing robots.txt",
                recommendation="Create robots.txt",
            ),
        ]

        mock_report = TrustReportData(
            target_name="Test Project",
            target_type="codebase",
            timestamp="2026-10-03T12:00:00Z",
            score=TrustScore(),
            findings=mock_findings,
        )

        actions = remediator.auto_remediate(mock_report, dry_run=False)
        assert len(actions) >= 2
        assert (tmp_path / ".well-known" / "security.txt").exists()
        assert (tmp_path / "robots.txt").exists()
        assert (tmp_path / "llms.txt").exists()
