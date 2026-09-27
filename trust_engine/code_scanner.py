"""Static codebase scanner for website trust signals and credibility vectors.

This module traverses project directories, parses template files (HTML, JSX,
TSX, Astro, PHP, Vue, Svelte, Markdown), inspects configuration files, and
evaluates the presence of white-hat trust signals alongside deceptive anti-patterns.
All code adheres to PEP 8.
"""

import json
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set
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

# Supported file extensions for static codebase scanning
CODE_EXTENSIONS: Set[str] = {
    ".html",
    ".htm",
    ".jsx",
    ".tsx",
    ".astro",
    ".vue",
    ".svelte",
    ".php",
    ".md",
    ".json",
}

# Directories typically excluded from inspection
EXCLUDED_DIRS: Set[str] = {
    "node_modules",
    ".git",
    "dist",
    "build",
    ".next",
    ".astro",
    "__pycache__",
    ".venv",
    "venv",
}


class CodebaseScanner:
    """Performs static analysis across repository files to audit trust signals."""

    def __init__(self, root_dir: str) -> None:
        """Initializes the scanner with the target root directory.

        Args:
            root_dir: The path to the root folder of the project codebase.
        """
        self.root_path = Path(root_dir).resolve()
        self.dark_pattern_detector = DarkPatternDetector()

        # Regular expressions for identifying positive trust signals
        self._address_pattern = re.compile(
            r"(?:\d+\s+[A-Za-z0-9\s,\.]+(?:Street|St|Avenue|Ave|Boulevard|Blvd|"
            r"Road|Rd|Drive|Dr|Lane|Ln|Suite|Ste|Floor|Fl|Way|Highway|Hwy|Box)\b|"
            r"\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b|"  # UK Postcode
            r"\b\d{5}(?:-\d{4})?\b)",  # US Zip code
            re.IGNORECASE,
        )

        self._company_reg_pattern = re.compile(
            r"(?:Company\s*(?:Registration|Reg)?\s*(?:No|Number|#)?[:\s]+[A-Z0-9-]{6,12}|"
            r"VAT\s*(?:ID|Registration|No)?[:\s]+[A-Z0-9-]{8,14}|"
            r"EIN[:\s]+\d{2}-\d{7})",
            re.IGNORECASE,
        )

        self._domain_email_pattern = re.compile(
            r"mailto:[a-zA-Z0-9._%+-]+@(?!gmail\.com|yahoo\.com|hotmail\.com|"
            r"outlook\.com|aol\.com)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
            re.IGNORECASE,
        )

        self._free_email_pattern = re.compile(
            r"mailto:[a-zA-Z0-9._%+-]+@(?:gmail\.com|yahoo\.com|hotmail\.com|"
            r"outlook\.com|aol\.com)",
            re.IGNORECASE,
        )

        self._security_headers_pattern = re.compile(
            r"(?:Strict-Transport-Security|Content-Security-Policy|"
            r"X-Content-Type-Options|X-Frame-Options)",
            re.IGNORECASE,
        )

        self._verified_reviews_pattern = re.compile(
            r"https?://(?:www\.)?(?:trustpilot\.com/review/|"
            r"google\.com/maps/place/|g2\.com/products/|capterra\.com/p/|"
            r"bbb\.org/us/|clutch\.co/profile/)",
            re.IGNORECASE,
        )

        self._turnstile_recaptcha_pattern = re.compile(
            r"(?:challenges\.cloudflare\.com/turnstile|google\.com/recaptcha|"
            r"hcaptcha\.com|cf-turnstile|g-recaptcha)",
            re.IGNORECASE,
        )

        self._honeypot_pattern = re.compile(
            r"(?:id|name)=['\"][^'\"]*honeypot[^'\"]*['\"]|"
            r"(?:tabindex=['\"]-1['\"][^>]*aria-hidden=['\"]true['\"])|"
            r"(?:style=['\"][^'\"]*(?:display:\s*none|opacity:\s*0|left:\s*-9999px))",
            re.IGNORECASE,
        )

    def scan(self) -> TrustReportData:
        """Executes a full static audit over the codebase.

        Returns:
            A populated TrustReportData instance containing score and findings.
        """
        all_findings: List[TrustFinding] = []
        files_to_scan = self._collect_files()

        # Track signals discovered across the entire project
        signals_found: Set[str] = set()

        for file_path in files_to_scan:
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                rel_path = str(file_path.relative_to(self.root_path))
            except OSError:
                continue

            # 1. Detect anti-patterns in file
            anti_findings = self.dark_pattern_detector.scan_content(
                content, file_path=rel_path
            )
            all_findings.extend(anti_findings)

            # 2. Check for Positive Trust Signals
            self._evaluate_file_signals(content, rel_path, signals_found, all_findings)

        # 3. Check for specific root standard files (security.txt, robots.txt, llms.txt)
        self._check_standard_files(signals_found, all_findings)

        # 4. Synthesize missing recommendations (opportunities / deficits)
        self._synthesize_missing_signals(signals_found, all_findings)

        # 5. Compute the final TrustScore
        score = self._compute_score(all_findings, signals_found)

        return TrustReportData(
            target_name=self.root_path.name or str(self.root_path),
            target_type="codebase",
            timestamp=self._current_timestamp(),
            score=score,
            findings=all_findings,
        )

    def _collect_files(self) -> List[Path]:
        """Discovers eligible files across the codebase, respecting exclusions.

        Returns:
            List of Path objects for inspectable files.
        """
        collected: List[Path] = []
        for root, dirs, files in os.walk(self.root_path):
            dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS]
            for file_name in files:
                ext = os.path.splitext(file_name)[1].lower()
                if ext in CODE_EXTENSIONS or file_name in {
                    "security.txt",
                    "robots.txt",
                    "llms.txt",
                    "_headers",
                    "vercel.json",
                    "netlify.toml",
                }:
                    collected.append(Path(root) / file_name)
        return collected

    def _evaluate_file_signals(
        self,
        content: str,
        rel_path: str,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Evaluates single-file content against positive trust heuristics."""
        lower_content = content.lower()

        # TR-ID-01: Physical Address
        if "TR-ID-01" not in signals_found and self._address_pattern.search(content):
            match = self._address_pattern.search(content)
            signals_found.add("TR-ID-01")
            findings.append(
                self._create_positive_finding(
                    "TR-ID-01",
                    rel_path,
                    snippet=match.group(0) if match else None,
                )
            )

        # TR-ID-02: Company Registration Number / VAT / EIN
        if "TR-ID-02" not in signals_found and self._company_reg_pattern.search(content):
            match = self._company_reg_pattern.search(content)
            signals_found.add("TR-ID-02")
            findings.append(
                self._create_positive_finding(
                    "TR-ID-02",
                    rel_path,
                    snippet=match.group(0) if match else None,
                )
            )

        # TR-ID-03: Domain-matched email vs generic webmail
        if "TR-ID-03" not in signals_found:
            if self._domain_email_pattern.search(content):
                signals_found.add("TR-ID-03")
                findings.append(
                    self._create_positive_finding("TR-ID-03", rel_path)
                )
            elif self._free_email_pattern.search(content):
                # Flag free webmail usage on business site as a deficit
                findings.append(
                    TrustFinding(
                        rule_id="TR-ID-03-DEF",
                        title="Free Webmail Used for Official Contact",
                        category=TrustCategory.IDENTITY,
                        finding_type=FindingType.DEFICIT,
                        severity=FindingSeverity.MEDIUM,
                        description=(
                            "Public contact uses a consumer email provider (e.g. @gmail.com) "
                            "rather than a branded domain address."
                        ),
                        recommendation=(
                            "Upgrade to a domain-matched corporate email address "
                            "(e.g. contact@yourdomain.com)."
                        ),
                        impact_points=-5.0,
                        file_path=rel_path,
                    )
                )

        # TR-ID-04: Team / Leadership page or LinkedIn links
        if "TR-ID-04" not in signals_found:
            if "linkedin.com/in/" in lower_content or (
                "team" in lower_content and "leadership" in lower_content
            ):
                signals_found.add("TR-ID-04")
                findings.append(
                    self._create_positive_finding("TR-ID-04", rel_path)
                )

        # TR-LEG-01: Privacy Policy
        if "TR-LEG-01" not in signals_found:
            if "privacy policy" in lower_content or "privacy-policy" in lower_content:
                signals_found.add("TR-LEG-01")
                findings.append(
                    self._create_positive_finding("TR-LEG-01", rel_path)
                )

        # TR-LEG-02: Terms of Service
        if "TR-LEG-02" not in signals_found:
            if (
                "terms of service" in lower_content
                or "terms of use" in lower_content
                or "terms-and-conditions" in lower_content
            ):
                signals_found.add("TR-LEG-02")
                findings.append(
                    self._create_positive_finding("TR-LEG-02", rel_path)
                )

        # TR-LEG-03: Refund & Cancellation Policy
        if "TR-LEG-03" not in signals_found:
            if (
                "refund policy" in lower_content
                or "return policy" in lower_content
                or "cancellation policy" in lower_content
            ):
                signals_found.add("TR-LEG-03")
                findings.append(
                    self._create_positive_finding("TR-LEG-03", rel_path)
                )

        # TR-LEG-04: Cookie Consent
        if "TR-LEG-04" not in signals_found:
            if "cookie policy" in lower_content or "cookieconsent" in lower_content:
                signals_found.add("TR-LEG-04")
                findings.append(
                    self._create_positive_finding("TR-LEG-04", rel_path)
                )

        # TR-SEC-02: Modern Security Headers in configs
        if "TR-SEC-02" not in signals_found and self._security_headers_pattern.search(content):
            signals_found.add("TR-SEC-02")
            findings.append(
                self._create_positive_finding("TR-SEC-02", rel_path)
            )

        # TR-SEC-03: Secure Payment Provider Badges
        if "TR-SEC-03" not in signals_found:
            if any(term in lower_content for term in ["stripe", "paypal", "apple pay", "pci-dss"]):
                signals_found.add("TR-SEC-03")
                findings.append(
                    self._create_positive_finding("TR-SEC-03", rel_path)
                )

        # TR-SEC-04: Form Bot Defense (Honeypot or Turnstile/reCAPTCHA)
        if "TR-SEC-04" not in signals_found:
            if (
                self._turnstile_recaptcha_pattern.search(content)
                or self._honeypot_pattern.search(content)
            ):
                signals_found.add("TR-SEC-04")
                findings.append(
                    self._create_positive_finding("TR-SEC-04", rel_path)
                )

        # TR-SOC-01: Verifiable Third-Party Review Embeds
        if "TR-SOC-01" not in signals_found and self._verified_reviews_pattern.search(content):
            signals_found.add("TR-SOC-01")
            findings.append(
                self._create_positive_finding("TR-SOC-01", rel_path)
            )

        # TR-COM-01: Transparent Pricing
        if "TR-COM-01" not in signals_found:
            if (
                "pricing" in lower_content
                and ("$" in content or "€" in content or "£" in content)
                and ("month" in lower_content or "year" in lower_content)
            ):
                signals_found.add("TR-COM-01")
                findings.append(
                    self._create_positive_finding("TR-COM-01", rel_path)
                )

        # TR-COM-02: Money-Back Guarantee
        if "TR-COM-02" not in signals_found:
            if (
                "money-back guarantee" in lower_content
                or "30-day guarantee" in lower_content
                or "satisfaction guarantee" in lower_content
            ):
                signals_found.add("TR-COM-02")
                findings.append(
                    self._create_positive_finding("TR-COM-02", rel_path)
                )

        # TR-SUP-01: Multi-Channel Direct Contact
        if "TR-SUP-01" not in signals_found:
            has_phone = bool(re.search(r"tel:\+?[0-9\-\s\(\)]{7,}", content))
            has_email = bool(re.search(r"mailto:[a-zA-Z0-9._%+-]+@", content))
            if has_phone and has_email:
                signals_found.add("TR-SUP-01")
                findings.append(
                    self._create_positive_finding("TR-SUP-01", rel_path)
                )

        # TR-SUP-02: Response SLA
        if "TR-SUP-02" not in signals_found:
            if re.search(
                r"(?:respond(?:s)?\s+within|reply\s+within|response\s+time\s*[:<]|"
                r"<24\s*hours|within\s+(?:1|2|4|24)\s*hours)",
                content,
                re.IGNORECASE,
            ):
                signals_found.add("TR-SUP-02")
                findings.append(
                    self._create_positive_finding("TR-SUP-02", rel_path)
                )

        # TR-SEM-01 to TR-SEM-03: Schema.org structured data
        if "application/ld+json" in content:
            if "Organization" in content or "LocalBusiness" in content:
                signals_found.add("TR-SEM-01")
                findings.append(
                    self._create_positive_finding("TR-SEM-01", rel_path)
                )
            if "address" in content and "contactPoint" in content:
                signals_found.add("TR-SEM-02")
                findings.append(
                    self._create_positive_finding("TR-SEM-02", rel_path)
                )
            if "sameAs" in content:
                signals_found.add("TR-SEM-03")
                findings.append(
                    self._create_positive_finding("TR-SEM-03", rel_path)
                )

    def _check_standard_files(
        self,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Verifies presence of standard root files (security.txt, robots.txt, llms.txt)."""
        # Security.txt (RFC 9116)
        sec_paths = [
            self.root_path / "security.txt",
            self.root_path / ".well-known" / "security.txt",
            self.root_path / "public" / ".well-known" / "security.txt",
            self.root_path / "static" / ".well-known" / "security.txt",
        ]
        if any(p.exists() for p in sec_paths):
            signals_found.add("TR-LEG-05")
            findings.append(self._create_positive_finding("TR-LEG-05", ".well-known/security.txt"))

        # Robots.txt and llms.txt
        robots_paths = [
            self.root_path / "robots.txt",
            self.root_path / "public" / "robots.txt",
            self.root_path / "static" / "robots.txt",
        ]
        llms_paths = [
            self.root_path / "llms.txt",
            self.root_path / "public" / "llms.txt",
        ]
        if any(p.exists() for p in robots_paths) or any(p.exists() for p in llms_paths):
            signals_found.add("TR-SEM-04")
            findings.append(self._create_positive_finding("TR-SEM-04", "robots.txt / llms.txt"))

    def _synthesize_missing_signals(
        self,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Generates recommendations for critical and high severity missing signals."""
        for rule_id, rule_info in TRUST_RULES.items():
            if rule_id not in signals_found:
                # Add opportunity finding for missing signal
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
        file_path: str,
        snippet: Optional[str] = None,
    ) -> TrustFinding:
        """Helper to create a verified STRENGTH finding from a rule ID."""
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
            file_path=file_path,
            snippet=snippet,
        )

    def _compute_score(
        self,
        findings: List[TrustFinding],
        signals_found: Set[str],
    ) -> TrustScore:
        """Computes weighted category scores and composite credibility score (0-100)."""
        category_earned: Dict[TrustCategory, float] = {c: 0.0 for c in TrustCategory}
        category_max: Dict[TrustCategory, float] = {c: 0.0 for c in TrustCategory}

        # Calculate max possible points per category
        for rule_id, rule in TRUST_RULES.items():
            cat = rule["category"]
            category_max[cat] += rule["points"]
            if rule_id in signals_found:
                category_earned[cat] += rule["points"]

        # Calculate percentages per category
        category_scores: Dict[str, float] = {}
        weighted_sum = 0.0
        for cat, weight in CATEGORY_WEIGHTS.items():
            max_pts = category_max[cat]
            earned = category_earned[cat]
            pct = (earned / max_pts * 100.0) if max_pts > 0 else 0.0
            category_scores[cat.value] = round(pct, 1)
            weighted_sum += pct * weight

        # Count anti-patterns and calculate penalties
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
