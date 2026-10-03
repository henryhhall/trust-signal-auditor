"""Dark pattern and deceptive trust anti-pattern detector.

This module analyzes source code and HTML templates to detect manipulative,
black-hat, or grey-hat tactics such as fake urgency timers, randomized buyer
toasts, unverified review blocks, and negative option billing traps.
All code strictly adheres to PEP 8.
"""

import re
from pathlib import Path
from typing import List, Optional
from trust_engine.heuristics import ANTI_PATTERNS
from trust_engine.models import TrustFinding


class DarkPatternDetector:
    """Detects manipulative dark patterns and deceptive marketing gimmicks."""

    def __init__(self) -> None:
        """Initializes regex patterns for identifying deceptive practices."""
        # Detect resetting countdown timers in JS
        self._countdown_regex = re.compile(
            r"(?:setInterval\s*\(\s*function\s*\(\)\s*\{.*?countDown|timer\s*=\s*(?:15|10|5)\s*\*\s*60|"
            r"(?:var|let|const)\s+(?:distance|countdown|deadline)\s*=\s*new\s+Date\(\)\.getTime\(\)\s*\+\s*\d+|"
            r"localStorage\.getItem\(['\"](?:timer|countdown|deal_time)['\"]\))",
            re.IGNORECASE | re.DOTALL,
        )

        # Detect fake buyer notification toast arrays
        self._fake_buyer_toast_regex = re.compile(
            r"(?:const|var|let)\s+(?:recentBuyers|fakeBuyers|names|purchasers|cities)\s*=\s*\[.*?"
            r"(?:Sarah|John|Michael|Jessica|David|Emma|Robert).*?\]|"
            r"(?:just\s+purchased|bought\s+this|minutes\s+ago).*?(?:Math\.random|setInterval)",
            re.IGNORECASE | re.DOTALL,
        )

        # Detect pre-checked checkboxes for upsells, warranties, or recurring charges
        self._prechecked_upsell_regex = re.compile(
            r"<input[^>]+type=['\"]checkbox['\"][^>]*checked[^>]*>.*?"
            r"(?:recurring|subscribe|auto-renew|warranty|protection plan|newsletter|monthly)",
            re.IGNORECASE | re.DOTALL,
        )

        # Detect obstructed cancellation language (Roach motel)
        self._roach_motel_regex = re.compile(
            r"(?:to cancel.*?(?:call our toll-free|call during business hours|must call by phone|"
            r"cancellations accepted by phone only))",
            re.IGNORECASE,
        )

        # Detect hardcoded testimonials lacking verifiable 3rd-party origin
        self._hardcoded_testimonial_block = re.compile(
            r"(?:class=['\"][^'\"]*(?:testimonial|review-card|customer-quote)[^'\"]*['\"]).*?"
            r"(?:★★★★★|5/5|5\s*stars|★\s*★\s*★\s*★\s*★|(?:<svg[^>]*star[^>]*>.*?){4,5})",
            re.IGNORECASE | re.DOTALL,
        )

        # Detect confirmshaming / manipulative opt-out copy
        self._confirmshaming_regex = re.compile(
            r"(?:no\s+thanks,?\s+i\s+(?:hate\s+saving|don'?t\s+want|prefer\s+paying|hate\s+discounts)|"
            r"no,?\s+i\s+prefer\s+paying\s+full\s+price|"
            r"i\s+don'?t\s+care\s+about\s+security|"
            r"i'll\s+risk\s+it|"
            r"no,?\s+i\s+hate\s+free|"
            r"i\s+like\s+wasting\s+money)",
            re.IGNORECASE,
        )

        # Detect hardcoded fake low-stock scarcity warnings
        self._fake_scarcity_regex = re.compile(
            r"(?:only\s+(?:1|2|3|4|5)\s+(?:items?\s+)?left\s+in\s+stock|"
            r"almost\s+sold\s+out!?\s+only\s+\d+\s+left|"
            r"hurry,?\s+only\s+\d+\s+remaining|"
            r"in\s+high\s+demand\s*-\s*only\s+\d+\s+left)",
            re.IGNORECASE,
        )

        # Detect drip pricing / concealed mandatory fees
        self._drip_pricing_regex = re.compile(
            r"(?:mandatory\s+(?:resort|processing|convenience|handling)\s+fee\s+added\s+at\s+checkout|"
            r"additional\s+service\s+fee\s+applied\s+at\s+final\s+step|"
            r"service\s+fees?\s+revealed\s+at\s+payment)",
            re.IGNORECASE,
        )

        # Detect asymmetric cookie banners (reject hidden/obscured)
        self._asymmetric_cookie_regex = re.compile(
            r"(?:class=['\"][^'\"]*cookie[^'\"]*['\"]).*?"
            r"(?:style=['\"][^'\"]*(?:display:\s*none|opacity:\s*0|visibility:\s*hidden)[^'\"]*>[^<]*reject)",
            re.IGNORECASE | re.DOTALL,
        )

    def scan_content(
        self,
        content: str,
        file_path: Optional[str] = None,
    ) -> List[TrustFinding]:
        """Scans raw file content or rendered HTML for anti-patterns.

        Args:
            content: The text/code content to analyze.
            file_path: Optional file path string for locating findings.

        Returns:
            List of detected TrustFinding objects representing anti-patterns.
        """
        findings: List[TrustFinding] = []

        # 1. Check for Resetting Countdown Timers / Fake Urgency
        if countdown_match := self._countdown_regex.search(content):
            rule_info = ANTI_PATTERNS["AP-URG-01"]
            line_no = content[: countdown_match.start()].count("\n") + 1
            snippet = countdown_match.group(0)[:120].strip()
            findings.append(
                TrustFinding(
                    rule_id="AP-URG-01",
                    title=rule_info["title"],
                    category=rule_info["category"],
                    finding_type=rule_info["type"],
                    severity=rule_info["severity"],
                    description=rule_info["description"],
                    recommendation=rule_info["recommendation"],
                    impact_points=-rule_info["penalty_points"],
                    file_path=file_path,
                    line_number=line_no,
                    snippet=snippet,
                )
            )

        # 2. Check for Fake Buyer / Social Proof Toast Arrays
        if buyer_match := self._fake_buyer_toast_regex.search(content):
            rule_info = ANTI_PATTERNS["AP-POP-01"]
            line_no = content[: buyer_match.start()].count("\n") + 1
            snippet = buyer_match.group(0)[:120].strip()
            findings.append(
                TrustFinding(
                    rule_id="AP-POP-01",
                    title=rule_info["title"],
                    category=rule_info["category"],
                    finding_type=rule_info["type"],
                    severity=rule_info["severity"],
                    description=rule_info["description"],
                    recommendation=rule_info["recommendation"],
                    impact_points=-rule_info["penalty_points"],
                    file_path=file_path,
                    line_number=line_no,
                    snippet=snippet,
                )
            )

        # 3. Check for Pre-Checked Upsells or Negative Option Billing
        if prechecked_match := self._prechecked_upsell_regex.search(content):
            rule_info = ANTI_PATTERNS["AP-SUB-01"]
            line_no = content[: prechecked_match.start()].count("\n") + 1
            snippet = prechecked_match.group(0)[:120].strip()
            findings.append(
                TrustFinding(
                    rule_id="AP-SUB-01",
                    title=rule_info["title"],
                    category=rule_info["category"],
                    finding_type=rule_info["type"],
                    severity=rule_info["severity"],
                    description=rule_info["description"],
                    recommendation=rule_info["recommendation"],
                    impact_points=-rule_info["penalty_points"],
                    file_path=file_path,
                    line_number=line_no,
                    snippet=snippet,
                )
            )

        # 4. Check for Roach Motel / Phone-Only Cancellation
        if roach_match := self._roach_motel_regex.search(content):
            rule_info = ANTI_PATTERNS["AP-FOR-01"]
            line_no = content[: roach_match.start()].count("\n") + 1
            snippet = roach_match.group(0)[:120].strip()
            findings.append(
                TrustFinding(
                    rule_id="AP-FOR-01",
                    title=rule_info["title"],
                    category=rule_info["category"],
                    finding_type=rule_info["type"],
                    severity=rule_info["severity"],
                    description=rule_info["description"],
                    recommendation=rule_info["recommendation"],
                    impact_points=-rule_info["penalty_points"],
                    file_path=file_path,
                    line_number=line_no,
                    snippet=snippet,
                )
            )

        # 5. Check for Hardcoded Reviews without 3rd-Party Verification Link
        if match := self._hardcoded_testimonial_block.search(content):
            # Check if verified third-party review platforms are referenced
            has_verified_link = bool(
                re.search(
                    r"(?:trustpilot\.com|google\.com/maps|g2\.com|capterra\.com|"
                    r"bbb\.org|yelp\.com|clutch\.co)",
                    content,
                    re.IGNORECASE,
                )
            )
            if not has_verified_link:
                rule_info = ANTI_PATTERNS["AP-REV-01"]
                line_no = content[: match.start()].count("\n") + 1
                snippet = match.group(0)[:120].strip()
                findings.append(
                    TrustFinding(
                        rule_id="AP-REV-01",
                        title=rule_info["title"],
                        category=rule_info["category"],
                        finding_type=rule_info["type"],
                        severity=rule_info["severity"],
                        description=rule_info["description"],
                        recommendation=rule_info["recommendation"],
                        impact_points=-rule_info["penalty_points"],
                        file_path=file_path,
                        line_number=line_no,
                        snippet=snippet,
                    )
                )

        # 6. Check for Confirmshaming / Manipulative Opt-Out Copy
        if shame_match := self._confirmshaming_regex.search(content):
            rule_info = ANTI_PATTERNS["AP-SHA-01"]
            line_no = content[: shame_match.start()].count("\n") + 1
            snippet = shame_match.group(0)[:120].strip()
            findings.append(
                TrustFinding(
                    rule_id="AP-SHA-01",
                    title=rule_info["title"],
                    category=rule_info["category"],
                    finding_type=rule_info["type"],
                    severity=rule_info["severity"],
                    description=rule_info["description"],
                    recommendation=rule_info["recommendation"],
                    impact_points=-rule_info["penalty_points"],
                    file_path=file_path,
                    line_number=line_no,
                    snippet=snippet,
                )
            )

        # 7. Check for Fabricated Scarcity / Hardcoded Low-Stock Alerts
        if scarcity_match := self._fake_scarcity_regex.search(content):
            rule_info = ANTI_PATTERNS["AP-STK-01"]
            line_no = content[: scarcity_match.start()].count("\n") + 1
            snippet = scarcity_match.group(0)[:120].strip()
            findings.append(
                TrustFinding(
                    rule_id="AP-STK-01",
                    title=rule_info["title"],
                    category=rule_info["category"],
                    finding_type=rule_info["type"],
                    severity=rule_info["severity"],
                    description=rule_info["description"],
                    recommendation=rule_info["recommendation"],
                    impact_points=-rule_info["penalty_points"],
                    file_path=file_path,
                    line_number=line_no,
                    snippet=snippet,
                )
            )

        # 8. Check for Drip Pricing / Concealed Mandatory Fees
        if drip_match := self._drip_pricing_regex.search(content):
            rule_info = ANTI_PATTERNS["AP-DRP-01"]
            line_no = content[: drip_match.start()].count("\n") + 1
            snippet = drip_match.group(0)[:120].strip()
            findings.append(
                TrustFinding(
                    rule_id="AP-DRP-01",
                    title=rule_info["title"],
                    category=rule_info["category"],
                    finding_type=rule_info["type"],
                    severity=rule_info["severity"],
                    description=rule_info["description"],
                    recommendation=rule_info["recommendation"],
                    impact_points=-rule_info["penalty_points"],
                    file_path=file_path,
                    line_number=line_no,
                    snippet=snippet,
                )
            )

        # 9. Check for Asymmetric Cookie Banners
        if cookie_match := self._asymmetric_cookie_regex.search(content):
            rule_info = ANTI_PATTERNS["AP-CKW-01"]
            line_no = content[: cookie_match.start()].count("\n") + 1
            snippet = cookie_match.group(0)[:120].strip()
            findings.append(
                TrustFinding(
                    rule_id="AP-CKW-01",
                    title=rule_info["title"],
                    category=rule_info["category"],
                    finding_type=rule_info["type"],
                    severity=rule_info["severity"],
                    description=rule_info["description"],
                    recommendation=rule_info["recommendation"],
                    impact_points=-rule_info["penalty_points"],
                    file_path=file_path,
                    line_number=line_no,
                    snippet=snippet,
                )
            )

        return findings

    def scan_file(self, file_path: Path) -> List[TrustFinding]:
        """Reads and scans a single source file for anti-patterns.

        Args:
            file_path: Pathlib object pointing to the file.

        Returns:
            List of detected TrustFinding anti-patterns.
        """
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            return self.scan_content(content, str(file_path))
        except OSError:
            return []
