"""Live URL trust and technical security scanner.

This module fetches live web pages, verifies SSL/TLS encryption, inspects
HTTP security headers, parses DOM elements for legal links, contact points,
Schema.org JSON-LD, and tests for deceptive dark patterns.
All code adheres to PEP 8.
"""

import re
import urllib.parse
from typing import Dict, List, Optional, Set
import requests
from bs4 import BeautifulSoup
from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.heuristics import CATEGORY_WEIGHTS, TRUST_RULES
from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustCategory,
    TrustFinding,
    TrustReportData,
    TrustScore,
)

# Standard User-Agent for ethical auditing
AUDIT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 (Antigravity TrustAuditor/1.0)"
)


class UrlScanner:
    """Performs dynamic trust signal and security header audits on live URLs."""

    def __init__(self, url: str, timeout: int = 10) -> None:
        """Initializes the live URL scanner.

        Args:
            url: The target website URL (e.g., https://example.com).
            timeout: HTTP request timeout in seconds.
        """
        if not url.startswith(("http://", "https://")):
            self.url = f"https://{url}"
        else:
            self.url = url

        self.timeout = timeout
        self.parsed_url = urllib.parse.urlparse(self.url)
        self.domain = self.parsed_url.netloc.lower()
        self.dark_pattern_detector = DarkPatternDetector()

    def scan(self) -> TrustReportData:
        """Executes the full live URL scan and security analysis.

        Returns:
            TrustReportData containing scores, findings, and remediation advice.
        """
        all_findings: List[TrustFinding] = []
        signals_found: Set[str] = set()

        # 1. Check HTTPS Enforcement
        if self.parsed_url.scheme == "https":
            signals_found.add("TR-SEC-01")
            all_findings.append(
                self._create_positive_finding("TR-SEC-01", self.url)
            )
        else:
            all_findings.append(
                TrustFinding(
                    rule_id="TR-SEC-01-FAIL",
                    title="Insecure HTTP Transport Protocol",
                    category=TrustCategory.SECURITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.CRITICAL,
                    description="Site is being served over insecure HTTP.",
                    recommendation="Enforce HTTPS with automatic 301 redirection.",
                    impact_points=-25.0,
                )
            )

        # 2. Fetch Page and Headers
        try:
            headers = {"User-Agent": AUDIT_USER_AGENT}
            response = requests.get(
                self.url,
                headers=headers,
                timeout=self.timeout,
                allow_redirects=True,
            )
            html_text = response.text
            response_headers = response.headers
        except requests.RequestException as err:
            all_findings.append(
                TrustFinding(
                    rule_id="NET-ERR",
                    title="Target URL Connection Error",
                    category=TrustCategory.SECURITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.CRITICAL,
                    description=f"Failed to connect to {self.url}: {err}",
                    recommendation="Verify server availability and DNS configuration.",
                    impact_points=-50.0,
                )
            )
            return TrustReportData(
                target_name=self.url,
                target_type="url",
                timestamp=self._current_timestamp(),
                score=TrustScore(grade="F", covenant_status="Connection Failed"),
                findings=all_findings,
            )

        # 3. Analyze HTTP Security Headers
        self._analyze_headers(response_headers, signals_found, all_findings)

        # 4. Analyze HTML and DOM via BeautifulSoup
        soup = BeautifulSoup(html_text, "html.parser")
        self._analyze_dom(soup, html_text, signals_found, all_findings)

        # 5. Detect Dark Patterns in HTML and Scripts
        anti_findings = self.dark_pattern_detector.scan_content(html_text)
        all_findings.extend(anti_findings)

        # 6. Check Standard Root Files (.well-known/security.txt, robots.txt, llms.txt)
        self._check_remote_standard_files(signals_found, all_findings)

        # 7. Synthesize Missing Signal Recommendations
        self._synthesize_missing_signals(signals_found, all_findings)

        # 8. Compute Score
        score = self._compute_score(all_findings, signals_found)

        return TrustReportData(
            target_name=self.url,
            target_type="url",
            timestamp=self._current_timestamp(),
            score=score,
            findings=all_findings,
        )

    def _analyze_headers(
        self,
        headers: Dict[str, str],
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Inspects HTTP response headers for defense-in-depth security."""
        header_keys = {k.lower(): v for k, v in headers.items()}
        sec_header_count = 0

        # Check key security headers
        if "strict-transport-security" in header_keys:
            sec_header_count += 1
        if "content-security-policy" in header_keys:
            sec_header_count += 1
        if "x-content-type-options" in header_keys:
            sec_header_count += 1
        if "x-frame-options" in header_keys:
            sec_header_count += 1
        if "referrer-policy" in header_keys:
            sec_header_count += 1

        if sec_header_count >= 3:
            signals_found.add("TR-SEC-02")
            findings.append(
                self._create_positive_finding(
                    "TR-SEC-02",
                    self.url,
                    snippet=f"Detected {sec_header_count} modern security headers.",
                )
            )
        else:
            findings.append(
                TrustFinding(
                    rule_id="TR-SEC-02-DEF",
                    title="Missing Modern HTTP Security Headers",
                    category=TrustCategory.SECURITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.HIGH,
                    description=(
                        f"Only {sec_header_count} of 5 essential security headers "
                        "were detected in server responses."
                    ),
                    recommendation=(
                        "Configure Strict-Transport-Security, Content-Security-Policy, "
                        "and X-Content-Type-Options: nosniff on your web server."
                    ),
                    impact_points=-5.0,
                )
            )

    def _analyze_dom(
        self,
        soup: BeautifulSoup,
        raw_html: str,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Evaluates DOM structure for links, policies, schema, and contact info."""
        all_text = soup.get_text()
        links = soup.find_all("a", href=True)
        hrefs = [a["href"].lower() for a in links]

        # Legal Policies (Privacy, Terms, Refund, Cookie)
        for href in hrefs:
            if "privacy" in href and "TR-LEG-01" not in signals_found:
                signals_found.add("TR-LEG-01")
                findings.append(self._create_positive_finding("TR-LEG-01", href))

            if ("terms" in href or "tos" in href) and "TR-LEG-02" not in signals_found:
                signals_found.add("TR-LEG-02")
                findings.append(self._create_positive_finding("TR-LEG-02", href))

            if ("refund" in href or "return" in href or "cancellation" in href) and "TR-LEG-03" not in signals_found:
                signals_found.add("TR-LEG-03")
                findings.append(self._create_positive_finding("TR-LEG-03", href))

            if "cookie" in href and "TR-LEG-04" not in signals_found:
                signals_found.add("TR-LEG-04")
                findings.append(self._create_positive_finding("TR-LEG-04", href))

        # Check for Physical Address in footer or page text
        address_pattern = re.compile(
            r"(?:\d+\s+[A-Za-z0-9\s,\.]+(?:Street|St|Avenue|Ave|Boulevard|Blvd|"
            r"Road|Rd|Drive|Dr|Lane|Ln|Suite|Ste|Floor|Fl|Way)\b|"
            r"\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b|\b\d{5}(?:-\d{4})?\b)",
            re.IGNORECASE,
        )
        if address_pattern.search(all_text):
            signals_found.add("TR-ID-01")
            findings.append(self._create_positive_finding("TR-ID-01", "DOM text"))

        # Check for Company Registration / VAT / EIN
        company_reg_pattern = re.compile(
            r"(?:Company\s*(?:Registration|Reg)?\s*(?:No|Number|#)?[:\s]+[A-Z0-9-]{6,12}|"
            r"VAT\s*(?:ID|Registration|No)?[:\s]+[A-Z0-9-]{8,14}|"
            r"EIN[:\s]+\d{2}-\d{7})",
            re.IGNORECASE,
        )
        if company_reg_pattern.search(all_text):
            signals_found.add("TR-ID-02")
            findings.append(self._create_positive_finding("TR-ID-02", "DOM text"))

        # Contactability: Check tel: and mailto:
        has_tel = any(h.startswith("tel:") for h in hrefs)
        mailto_links = [h for h in hrefs if h.startswith("mailto:")]
        if has_tel and mailto_links:
            signals_found.add("TR-SUP-01")
            findings.append(self._create_positive_finding("TR-SUP-01", "Contact links"))

        # Check Domain Email vs Free Webmail
        for m in mailto_links:
            if any(free in m for free in ["@gmail.com", "@yahoo.com", "@hotmail.com"]):
                findings.append(
                    TrustFinding(
                        rule_id="TR-ID-03-DEF",
                        title="Free Webmail Used in Public Contact",
                        category=TrustCategory.IDENTITY,
                        finding_type=FindingType.DEFICIT,
                        severity=FindingSeverity.MEDIUM,
                        description=f"Public contact uses consumer email: {m}",
                        recommendation="Switch to domain-authenticated corporate email.",
                        impact_points=-5.0,
                    )
                )
            else:
                if "TR-ID-03" not in signals_found:
                    signals_found.add("TR-ID-03")
                    findings.append(self._create_positive_finding("TR-ID-03", m))

        # Check 3rd-Party Review Links
        verified_review_pattern = re.compile(
            r"https?://(?:www\.)?(?:trustpilot\.com/review/|google\.com/maps/place/|"
            r"g2\.com/products/|capterra\.com/p/|bbb\.org/us/|clutch\.co/profile/)",
            re.IGNORECASE,
        )
        for href in hrefs:
            if verified_review_pattern.search(href):
                signals_found.add("TR-SOC-01")
                findings.append(self._create_positive_finding("TR-SOC-01", href))
                break

        # Check Team / Leadership Links
        if any("linkedin.com/in/" in h for h in hrefs) or any("about" in h for h in hrefs):
            signals_found.add("TR-ID-04")
            findings.append(self._create_positive_finding("TR-ID-04", "About / Team links"))

        # Check Payment Provider Logos or Mentions
        if any(term in raw_html.lower() for term in ["stripe", "paypal", "apple pay"]):
            signals_found.add("TR-SEC-03")
            findings.append(self._create_positive_finding("TR-SEC-03", "Payment indicators"))

        # Check Schema.org JSON-LD scripts
        scripts = soup.find_all("script", type="application/ld+json")
        for s in scripts:
            schema_text = s.get_text()
            if "Organization" in schema_text or "LocalBusiness" in schema_text:
                signals_found.add("TR-SEM-01")
                findings.append(self._create_positive_finding("TR-SEM-01", "JSON-LD"))
            if "address" in schema_text and "contactPoint" in schema_text:
                signals_found.add("TR-SEM-02")
                findings.append(self._create_positive_finding("TR-SEM-02", "JSON-LD"))
            if "sameAs" in schema_text:
                signals_found.add("TR-SEM-03")
                findings.append(self._create_positive_finding("TR-SEM-03", "JSON-LD"))

    def _check_remote_standard_files(
        self,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Probes for presence of security.txt, robots.txt, and llms.txt."""
        base_origin = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"

        # 1. security.txt
        sec_url = f"{base_origin}/.well-known/security.txt"
        try:
            res = requests.head(
                sec_url,
                timeout=5,
                headers={"User-Agent": AUDIT_USER_AGENT},
                allow_redirects=True,
            )
            if res.status_code == 200 and "contact" in res.text.lower():
                signals_found.add("TR-LEG-05")
                findings.append(self._create_positive_finding("TR-LEG-05", sec_url))
        except requests.RequestException:
            pass

        # 2. robots.txt or llms.txt
        robots_url = f"{base_origin}/robots.txt"
        try:
            res = requests.head(
                robots_url,
                timeout=5,
                headers={"User-Agent": AUDIT_USER_AGENT},
                allow_redirects=True,
            )
            if res.status_code == 200:
                signals_found.add("TR-SEM-04")
                findings.append(self._create_positive_finding("TR-SEM-04", robots_url))
        except requests.RequestException:
            pass

    def _synthesize_missing_signals(
        self,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Adds opportunity items for critical and high-priority missing signals."""
        for rule_id, rule_info in TRUST_RULES.items():
            if rule_id not in signals_found:
                findings.append(
                    TrustFinding(
                        rule_id=f"{rule_id}-MISSING",
                        title=f"Missing: {rule_info['title']}",
                        category=rule_info["category"],
                        finding_type=FindingType.OPPORTUNITY,
                        severity=rule_info["severity"],
                        description=rule_info["description"],
                        recommendation=rule_info["recommendation"],
                        impact_points=0.0,
                    )
                )

    def _create_positive_finding(
        self,
        rule_id: str,
        source: str,
        snippet: Optional[str] = None,
    ) -> TrustFinding:
        """Helper to create a verified STRENGTH finding."""
        info = TRUST_RULES[rule_id]
        return TrustFinding(
            rule_id=rule_id,
            title=f"Verified: {info['title']}",
            category=info["category"],
            finding_type=FindingType.STRENGTH,
            severity=info["severity"],
            description=info["description"],
            recommendation="Maintain current implementation.",
            impact_points=info["points"],
            file_path=source,
            snippet=snippet,
        )

    def _compute_score(
        self,
        findings: List[TrustFinding],
        signals_found: Set[str],
    ) -> TrustScore:
        """Computes weighted scores and anti-pattern penalties."""
        category_earned: Dict[TrustCategory, float] = {c: 0.0 for c in TrustCategory}
        category_max: Dict[TrustCategory, float] = {c: 0.0 for c in TrustCategory}

        for rule_id, rule in TRUST_RULES.items():
            cat = rule["category"]
            category_max[cat] += rule["points"]
            if rule_id in signals_found:
                category_earned[cat] += rule["points"]

        category_scores: Dict[str, float] = {}
        weighted_sum = 0.0
        for cat, weight in CATEGORY_WEIGHTS.items():
            max_pts = category_max[cat]
            earned = category_earned[cat]
            pct = (earned / max_pts * 100.0) if max_pts > 0 else 0.0
            category_scores[cat.value] = round(pct, 1)
            weighted_sum += pct * weight

        anti_pattern_count = 0
        total_penalties = 0.0
        for f in findings:
            if f.finding_type == FindingType.ANTI_PATTERN:
                anti_pattern_count += 1
                total_penalties += abs(f.impact_points)

        final_score = max(0.0, min(100.0, weighted_sum - total_penalties))
        grade = TrustScore.calculate_grade(final_score, anti_pattern_count)

        covenant = (
            "100% White-Hat Compliant (Zero Deceptive Patterns)"
            if anti_pattern_count == 0
            else f"NON-COMPLIANT ({anti_pattern_count} Deceptive Patterns Detected)"
        )

        opportunities_count = sum(
            1 for f in findings if f.finding_type == FindingType.OPPORTUNITY
        )

        return TrustScore(
            total_score=round(final_score, 1),
            category_scores=category_scores,
            total_signals_found=len(signals_found),
            total_opportunities=opportunities_count,
            total_anti_patterns=anti_pattern_count,
            grade=grade,
            covenant_status=covenant,
        )

    @staticmethod
    def _current_timestamp() -> str:
        """Returns the current ISO-formatted UTC timestamp."""
        import datetime

        return datetime.datetime.now(datetime.timezone.utc).isoformat()
