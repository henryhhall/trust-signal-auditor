"""Unit tests for the TrustReportGenerator module.

Validates that Markdown, JSON, SARIF, HTML, and SVG badge renderers
produce well-formed, compliant report documents.
All code strictly complies with PEP 8.
"""

import json
from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustCategory,
    TrustFinding,
    TrustReportData,
    TrustScore,
)
from trust_engine.report_generator import TrustReportGenerator


def _create_mock_report() -> TrustReportData:
    """Helper to construct a realistic test report with strengths and anti-patterns."""
    score = TrustScore(
        total_score=85.5,
        category_scores={
            TrustCategory.IDENTITY.value: 80.0,
            TrustCategory.SECURITY.value: 90.0,
        },
        total_signals_found=5,
        total_opportunities=2,
        total_anti_patterns=1,
        grade="C (Penalized for Deceptive Patterns)",
        covenant_status="NON-COMPLIANT",
        archetype="saas",
    )

    findings = [
        TrustFinding(
            rule_id="TR-SEC-01",
            title="HTTPS Transport Encryption Enforcement",
            category=TrustCategory.SECURITY,
            finding_type=FindingType.STRENGTH,
            severity=FindingSeverity.CRITICAL,
            description="Enforced HTTPS",
            recommendation="Maintain implementation",
            impact_points=30.0,
            file_path="src/server.ts",
            line_number=10,
        ),
        TrustFinding(
            rule_id="AP-SHA-01",
            title="Confirmshaming Dismissal Button",
            category=TrustCategory.COMMERCIAL,
            finding_type=FindingType.ANTI_PATTERN,
            severity=FindingSeverity.HIGH,
            description="Manipulative dismiss copy",
            recommendation="Change to neutral dismiss",
            impact_points=-15.0,
            file_path="components/Modal.tsx",
            line_number=45,
            snippet="<button>No thanks, I hate saving money</button>",
        ),
    ]

    return TrustReportData(
        target_name="Acme Platform",
        target_type="codebase",
        timestamp="2026-10-03T12:00:00Z",
        score=score,
        findings=findings,
        archetype="saas",
    )


def test_render_markdown() -> None:
    """Verifies that generated Markdown contains scorecard table and sections."""
    report = _create_mock_report()
    md = TrustReportGenerator.render_markdown(report)
    assert "# White-Hat Trust & Credibility Audit: Acme Platform" in md
    assert "85.5 / 100.0" in md
    assert "Confirmshaming Dismissal Button" in md


def test_render_json() -> None:
    """Verifies that JSON export parses correctly and contains score metadata."""
    report = _create_mock_report()
    json_str = TrustReportGenerator.render_json(report)
    data = json.loads(json_str)
    assert data["target_name"] == "Acme Platform"
    assert data["archetype"] == "saas"
    assert data["score"]["total_score"] == 85.5
    assert len(data["findings"]) == 2


def test_render_sarif() -> None:
    """Verifies that SARIF export adheres to OASIS SARIF 2.1.0 specifications."""
    report = _create_mock_report()
    sarif_str = TrustReportGenerator.render_sarif(report)
    sarif_data = json.loads(sarif_str)
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"]) == 1
    run = sarif_data["runs"][0]
    assert run["tool"]["driver"]["name"] == "Antigravity Trust & Credibility Auditor"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "AP-SHA-01"


def test_render_svg_badge() -> None:
    """Verifies that SVG badge generator outputs valid XML containing the score."""
    report = _create_mock_report()
    svg = TrustReportGenerator.render_svg_badge(report)
    assert "<svg" in svg
    assert "</svg>" in svg
    assert "trust score" in svg
    assert "85.5" in svg


def test_render_html() -> None:
    """Verifies that standalone HTML dashboard renders valid HTML structure."""
    report = _create_mock_report()
    html = TrustReportGenerator.render_html(report)
    assert "<!DOCTYPE html>" in html
    assert "Acme Platform" in html
    assert "85.5" in html
    assert "Confirmshaming Dismissal Button" in html
