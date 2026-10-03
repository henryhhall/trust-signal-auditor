"""Unit tests for the DarkPatternDetector module.

Validates that manipulative dark patterns (fake urgency, confirmshaming,
fake buyer toasts, roach motels, drip pricing, and fake scarcity) are
accurately identified and penalized.
All code strictly complies with PEP 8.
"""

from trust_engine.dark_pattern_detector import DarkPatternDetector


def test_detect_fake_urgency_timer() -> None:
    """Verifies detection of JavaScript countdown timers that reset on reload."""
    code = """
    function startTimer() {
        let deadline = new Date().getTime() + 15 * 60 * 1000;
        localStorage.setItem('timer', deadline);
    }
    """
    detector = DarkPatternDetector()
    findings = detector.scan_content(code)
    rule_ids = [f.rule_id for f in findings]
    assert "AP-URG-01" in rule_ids


def test_detect_fake_buyer_toast() -> None:
    """Verifies detection of simulated client-side purchase notifications."""
    code = """
    const recentBuyers = ["Sarah from Austin", "David from Chicago"];
    setInterval(() => { showToast(recentBuyers[0]); }, 5000);
    """
    detector = DarkPatternDetector()
    findings = detector.scan_content(code)
    rule_ids = [f.rule_id for f in findings]
    assert "AP-POP-01" in rule_ids


def test_detect_prechecked_upsell() -> None:
    """Verifies detection of pre-checked recurring warranty or subscription inputs."""
    html = """
    <form>
        <input type="checkbox" checked name="warranty"> Add recurring protection plan
    </form>
    """
    detector = DarkPatternDetector()
    findings = detector.scan_content(html)
    rule_ids = [f.rule_id for f in findings]
    assert "AP-SUB-01" in rule_ids


def test_detect_roach_motel_cancellation() -> None:
    """Verifies detection of obstructed phone-only cancellation policies."""
    text = "To cancel your membership, you must call our toll-free support line during business hours."
    detector = DarkPatternDetector()
    findings = detector.scan_content(text)
    rule_ids = [f.rule_id for f in findings]
    assert "AP-FOR-01" in rule_ids


def test_detect_confirmshaming() -> None:
    """Verifies detection of manipulative opt-out copy that guilts the user."""
    html = '<button class="dismiss">No thanks, I hate saving money</button>'
    detector = DarkPatternDetector()
    findings = detector.scan_content(html)
    rule_ids = [f.rule_id for f in findings]
    assert "AP-SHA-01" in rule_ids


def test_detect_fake_scarcity() -> None:
    """Verifies detection of hardcoded low-stock pressure warnings."""
    html = '<div class="stock-warning">Only 2 items left in stock! Hurry!</div>'
    detector = DarkPatternDetector()
    findings = detector.scan_content(html)
    rule_ids = [f.rule_id for f in findings]
    assert "AP-STK-01" in rule_ids


def test_detect_drip_pricing() -> None:
    """Verifies detection of concealed mandatory fees disclosed late."""
    text = "Please note: mandatory resort fee added at checkout."
    detector = DarkPatternDetector()
    findings = detector.scan_content(text)
    rule_ids = [f.rule_id for f in findings]
    assert "AP-DRP-01" in rule_ids


def test_clean_code_yields_zero_anti_patterns() -> None:
    """Verifies that clean white-hat code produces no false-positive dark pattern flags."""
    clean_code = """
    <section class="offer">
        <h2>Special Promotion</h2>
        <p>Offer valid until October 31, 2026. Terms and conditions apply.</p>
        <a href="/terms">Review Terms of Service</a>
    </section>
    """
    detector = DarkPatternDetector()
    findings = detector.scan_content(clean_code)
    assert len(findings) == 0
