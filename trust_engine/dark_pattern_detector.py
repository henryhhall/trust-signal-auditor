"""Dark pattern and deceptive trust anti-pattern detector.

This module analyzes source code, JavaScript/TypeScript bundles, and rendered
HTML templates to detect manipulative, black-hat, or grey-hat tactics such as
fake urgency timers, randomized buyer toasts, fake viewer counters, unverified
review blocks, unverified static seals, trick-question consent labels, and
negative option billing traps. All code strictly adheres to PEP 8.
"""

import json
from pathlib import Path
import re
from typing import List, Optional, Set, Tuple

from trust_engine.heuristics import ANTI_PATTERNS
from trust_engine.models import TrustFinding

# Trusted third-party review platform domains for verification checks
VERIFIED_REVIEW_DOMAINS_REGEX = re.compile(
    r"(?:trustpilot\.com|google\.com/maps|g\.page|g2\.com|capterra\.com|"
    r"bbb\.org|yelp\.com|clutch\.co|yotpo\.com|stamped\.io|judge\.me|"
    r"reviews\.io|feefo\.com)",
    re.IGNORECASE,
)


class DarkPatternDetector:
    """Detects manipulative dark patterns and deceptive marketing gimmicks."""

    def __init__(self) -> None:
        """Initializes compiled regex patterns for identifying deceptive practices."""
        # 1. Resetting countdown timers in JS/TS (supports arrow functions, Date.now, sessionStorage)
        self._countdown_regex = re.compile(
            r"(?:setInterval\s*\(\s*(?:function\s*\(\)|(?:\(\s*\)|[a-zA-Z_$][\w$]*)\s*=>)"
            r"\s*\{[^}]{0,400}?(?:countDown|countdown|timeLeft|remainingTime)|"
            r"(?:var|let|const)\s+(?:timer|timeLeft)\s*=\s*(?:15|10|5|30)\s*\*\s*60\b|"
            r"(?:var|let|const)\s+(?:distance|countdown|deadline|endTime)\s*=\s*"
            r"(?:new\s+Date\(\)\.getTime\(\)|Date\.now\(\))\s*\+\s*\d+|"
            r"(?:localStorage|sessionStorage)\.(?:get|set)Item\(['\"]"
            r"(?:timer|countdown|deal_time|offer_expiry|flash_timer)['\"])",
            re.IGNORECASE | re.DOTALL,
        )

        # 2. Fake buyer notification toast arrays / randomized purchase alerts
        self._fake_buyer_toast_regex = re.compile(
            r"(?:const|var|let)\s+(?:recentBuyers|fakeBuyers|buyers|purchasers|socialProofNames)"
            r"\s*=\s*\[[^\]]{1,500}?(?:Sarah|John|Michael|Jessica|David|Emma|Robert|Alex|Emily)"
            r"[^\]]*\]|"
            r"(?:just\s+purchased|just\s+bought|bought\s+this|signed\s+up\s+\d+\s+minutes\s+ago)"
            r".{0,240}?(?:Math\.random|setInterval)",
            re.IGNORECASE | re.DOTALL,
        )

        # 3. Pre-checked checkboxes (HTML checked, React defaultChecked, Vue :checked="true")
        self._prechecked_upsell_regex = re.compile(
            r"<input[^>]+type=['\"]checkbox['\"][^>]*"
            r"(?:\bchecked\b|defaultChecked(?:\s*=\s*\{?\s*true\s*\}?)?|:checked=['\"]true['\"])"
            r"[^>]*>.{0,240}?(?:recurring|subscribe|auto-?renew|warranty|"
            r"protection\s+plan|newsletter|monthly|membership|insurance|add-?on)",
            re.IGNORECASE | re.DOTALL,
        )

        # 4. Obstructed cancellation language (Roach Motel)
        self._roach_motel_regex = re.compile(
            r"(?:to\s+cancel.{0,120}?(?:call\s+our\s+toll-?free|call\s+during\s+business\s+hours|"
            r"must\s+call\s+by\s+phone|call\s+customer\s+service\s+to\s+cancel|"
            r"send\s+a\s+certified\s+letter|fax\s+your\s+cancellation)|"
            r"cancellations?\s+(?:are\s+)?accepted\s+by\s+phone\s+only)",
            re.IGNORECASE,
        )

        # 5. Hardcoded testimonials lacking verifiable 3rd-party origin
        self._hardcoded_testimonial_block = re.compile(
            r"(?:class(?:Name)?=['\"][^'\"]*(?:testimonial|review-card|customer-quote)[^'\"]*['\"])"
            r".{0,400}?(?:★★★★★|5/5|5\s*stars|★\s*★\s*★\s*★\s*★|(?:<svg[^>]*star[^>]*>.*?){4,5})",
            re.IGNORECASE | re.DOTALL,
        )

        # 6. Confirmshaming / manipulative opt-out copy
        self._confirmshaming_regex = re.compile(
            r"(?:no\s+thanks,?\s+i\s+(?:hate\s+saving|don'?t\s+want\s+to\s+save|"
            r"prefer\s+paying|hate\s+discounts|don'?t\s+like\s+saving|"
            r"prefer\s+to\s+miss\s+out|want\s+to\s+stay\s+behind)|"
            r"no,?\s+i\s+prefer\s+paying\s+full\s+price|"
            r"i\s+don'?t\s+care\s+about\s+(?:security|privacy|growing|saving)|"
            r"no\s+thanks,?\s+i'?ll\s+risk\s+it|"
            r"no,?\s+i\s+hate\s+free|"
            r"i\s+like\s+wasting\s+money)",
            re.IGNORECASE,
        )

        # 7. Hardcoded fake low-stock scarcity warnings (avoids dynamic template vars)
        self._fake_scarcity_regex = re.compile(
            r"(?:only\s+(?:1|2|3|4|5)\s+(?:items?\s+)?left\s+in\s+stock|"
            r"almost\s+sold\s+out!?\s+only\s+\d+\s+left|"
            r"hurry,?\s+only\s+\d+\s+remaining|"
            r"in\s+high\s+demand\s*[-–—]\s*only\s+\d+\s+left)",
            re.IGNORECASE,
        )

        # 8. Drip pricing / concealed mandatory fees
        self._drip_pricing_regex = re.compile(
            r"(?:mandatory\s+(?:resort|processing|convenience|handling|admin(?:istrative)?)"
            r"\s+fee\s+(?:added|applied)\s+at\s+(?:checkout|payment)|"
            r"additional\s+service\s+fee\s+applied\s+at\s+final\s+step|"
            r"service\s+fees?\s+revealed\s+at\s+payment)",
            re.IGNORECASE,
        )

        # 9. Asymmetric cookie banners (reject button hidden or visually obscured)
        self._asymmetric_cookie_regex = re.compile(
            r"(?:class(?:Name)?=['\"][^'\"]*cookie[^'\"]*['\"]).{0,600}?"
            r"(?:style=['\"][^'\"]*(?:display:\s*none|opacity:\s*0(?:\.0)?\b|"
            r"visibility:\s*hidden|font-size:\s*[0-7]px)[^'\"]*['\"][^>]*>[^<]*reject)",
            re.IGNORECASE | re.DOTALL,
        )

        # 10. Fake live viewer / activity counter backed by Math.random or hardcoded text
        self._fake_viewer_regex = re.compile(
            r"(?:Math\.floor\s*\(\s*Math\.random\s*\(\s*\).{0,160}?"
            r"(?:viewing\s+this|people\s+(?:are\s+)?(?:watching|viewing|looking)|in\s+cart)|"
            r"(?:people|visitors|shoppers)\s+are\s+(?:currently\s+)?viewing\s+this.{0,120}?"
            r"(?:Math\.random|setInterval))",
            re.IGNORECASE | re.DOTALL,
        )

        # 11. Unverified static third-party security seal image without clickable link
        self._unverified_seal_regex = re.compile(
            r"<img[^>]+(?:src|alt)=['\"][^'\"]*"
            r"(?:norton[-_\s]?secured|mcafee[-_\s]?secure|truste[-_\s]?certified|"
            r"bbb[-_\s]?accredited|ssl[-_\s]?trust[-_\s]?seal)[^'\"]*['\"][^>]*>",
            re.IGNORECASE,
        )

        # 12. Trick-question / double-negative consent copy
        self._trick_question_regex = re.compile(
            r"(?:uncheck\s+(?:this\s+)?box\s+if\s+you\s+do\s+not\s+(?:want|wish)|"
            r"do\s+not\s+check\s+(?:this\s+)?box\s+if\s+you\s+(?:do\s+not|don'?t)\s+want|"
            r"check\s+(?:this\s+)?box\s+to\s+opt\s+out\s+of\s+not\s+receiving)",
            re.IGNORECASE,
        )

        # JSON-LD block matcher for AP-SCH-01 (unbacked AggregateRating)
        self._jsonld_regex = re.compile(
            r"<script[^>]+type=['\"]application/ld\+json['\"][^>]*>(.*?)</script>",
            re.IGNORECASE | re.DOTALL,
        )

    def _build_finding(
        self,
        rule_id: str,
        file_path: Optional[str],
        line_number: Optional[int],
        snippet: Optional[str],
    ) -> TrustFinding:
        """Constructs a TrustFinding from an ANTI_PATTERNS catalogue entry."""
        rule_info = ANTI_PATTERNS[rule_id]
        return TrustFinding(
            rule_id=rule_id,
            title=rule_info["title"],
            category=rule_info["category"],
            finding_type=rule_info["type"],
            severity=rule_info["severity"],
            description=rule_info["description"],
            recommendation=rule_info["recommendation"],
            impact_points=-rule_info["penalty_points"],
            file_path=file_path,
            line_number=line_number,
            snippet=snippet,
        )

    def scan_content(
        self,
        content: str,
        file_path: Optional[str] = None,
    ) -> List[TrustFinding]:
        """Scans raw file content or rendered HTML for deceptive anti-patterns.

        Uses finditer() so multiple distinct violations within the same file
        are captured while deduplicating repeated hits on the same line.

        Args:
            content: The text/code content to analyze.
            file_path: Optional file path string for locating findings.

        Returns:
            List of detected TrustFinding objects representing anti-patterns.
        """
        findings: List[TrustFinding] = []
        seen_hits: Set[Tuple[str, Optional[int]]] = set()

        def record_matches(rule_id: str, pattern: re.Pattern) -> None:
            for match in pattern.finditer(content):
                line_no = content[: match.start()].count("\n") + 1
                if (rule_id, line_no) in seen_hits:
                    continue
                seen_hits.add((rule_id, line_no))
                snippet = " ".join(match.group(0)[:140].split()).strip()
                findings.append(
                    self._build_finding(rule_id, file_path, line_no, snippet)
                )

        # Standard pattern detections
        record_matches("AP-URG-01", self._countdown_regex)
        record_matches("AP-POP-01", self._fake_buyer_toast_regex)
        record_matches("AP-SUB-01", self._prechecked_upsell_regex)
        record_matches("AP-FOR-01", self._roach_motel_regex)
        record_matches("AP-SHA-01", self._confirmshaming_regex)
        record_matches("AP-STK-01", self._fake_scarcity_regex)
        record_matches("AP-DRP-01", self._drip_pricing_regex)
        record_matches("AP-CKW-01", self._asymmetric_cookie_regex)
        record_matches("AP-VWR-01", self._fake_viewer_regex)
        record_matches("AP-TRK-01", self._trick_question_regex)

        has_verified_review_link = bool(VERIFIED_REVIEW_DOMAINS_REGEX.search(content))

        # AP-REV-01: Hardcoded 5-star testimonials without 3rd-party verification link
        if not has_verified_review_link:
            record_matches("AP-REV-01", self._hardcoded_testimonial_block)

        # AP-SEAL-01: Self-hosted trust seal image not wrapped inside an external verifier <a>
        for seal_match in self._unverified_seal_regex.finditer(content):
            start_idx = max(0, seal_match.start() - 180)
            end_idx = min(len(content), seal_match.end() + 40)
            surrounding = content[start_idx:end_idx]
            has_external_verifier = bool(
                re.search(r"<a[^>]+href=['\"]https?://", surrounding, re.IGNORECASE)
            )
            if not has_external_verifier:
                line_no = content[: seal_match.start()].count("\n") + 1
                if ("AP-SEAL-01", line_no) not in seen_hits:
                    seen_hits.add(("AP-SEAL-01", line_no))
                    snippet = " ".join(seal_match.group(0)[:140].split()).strip()
                    findings.append(
                        self._build_finding("AP-SEAL-01", file_path, line_no, snippet)
                    )

        # AP-SCH-01: Unbacked Schema.org AggregateRating without reviews or platform link
        if not has_verified_review_link:
            for block_match in self._jsonld_regex.finditer(content):
                raw_json = block_match.group(1).strip()
                if "AggregateRating" not in raw_json:
                    continue
                has_visible_reviews = bool(
                    re.search(
                        r"(?:customer\s+reviews|verified\s+reviews|review-list|itemprop=['\"]review['\"])",
                        content,
                        re.IGNORECASE,
                    )
                )
                if not has_visible_reviews and self._contains_aggregate_rating(raw_json):
                    line_no = content[: block_match.start()].count("\n") + 1
                    if ("AP-SCH-01", line_no) not in seen_hits:
                        seen_hits.add(("AP-SCH-01", line_no))
                        findings.append(
                            self._build_finding(
                                "AP-SCH-01",
                                file_path,
                                line_no,
                                "Schema.org AggregateRating declared without visible or third-party reviews",
                            )
                        )

        return findings

    @staticmethod
    def _contains_aggregate_rating(raw_json: str) -> bool:
        """Checks whether a JSON-LD script declares an AggregateRating node."""
        try:
            data = json.loads(raw_json)
            serialized = json.dumps(data)
            return '"AggregateRating"' in serialized
        except (json.JSONDecodeError, TypeError):
            return "AggregateRating" in raw_json

    def check_ghost_identity(
        self,
        signals_found: Set[str],
        has_commercial_intent: bool,
        target_source: Optional[str] = None,
    ) -> Optional[TrustFinding]:
        """Detects AP-GHO-01 when a commercial site lacks all core identity anchors.

        Args:
            signals_found: Set of verified positive rule IDs across the audit.
            has_commercial_intent: Whether checkout, pricing, or payment markers exist.
            target_source: Target path or URL for the finding.

        Returns:
            A TrustFinding for AP-GHO-01 if ghost identity conditions are met, else None.
        """
        if not has_commercial_intent:
            return None

        identity_anchors = {"TR-ID-01", "TR-ID-02", "TR-ID-03", "TR-SUP-01"}
        if signals_found.intersection(identity_anchors):
            return None

        return self._build_finding(
            rule_id="AP-GHO-01",
            file_path=target_source,
            line_number=None,
            snippet=(
                "Commercial pricing/payment markers detected with zero physical address, "
                "corporate registration, or domain-matched contact channels."
            ),
        )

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
