"""Static codebase scanner for website trust signals and credibility vectors.

This module traverses project directories, parses template files (HTML, JSX,
TSX, Astro, PHP, Vue, Svelte, Markdown), inspects configuration files, and
evaluates the presence of white-hat trust signals alongside deceptive anti-patterns.
All code strictly adheres to PEP 8.
"""

from concurrent.futures import ThreadPoolExecutor
import fnmatch
import json
import os
from pathlib import Path
import re
from typing import Dict, List, Optional, Set, Tuple

from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.heuristics import ARCHETYPE_WEIGHTS, CATEGORY_WEIGHTS, TRUST_RULES
from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustArchetype,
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
    ".turbo",
    ".svelte-kit",
    ".cache",
    "coverage",
    "vendor",
    "Pods",
    "target",
    "bin",
    "obj",
    "tests",
    "test",
    "spec",
    ".pytest_cache",
}

# Domains commonly used as placeholders or in documentation examples
PLACEHOLDER_DOMAINS: Set[str] = {
    "example.com",
    "example.org",
    "example.net",
    "domain.com",
    "yourdomain.com",
    "company.com",
    "mycompany.com",
    "placeholder.com",
    "test.com",
    "site.com",
    "localhost",
}


class CodebaseScanner:
    """Performs static analysis across repository files to audit trust signals."""

    def __init__(
        self,
        root_dir: str,
        archetype: str = "general",
        max_workers: int = 4,
    ) -> None:
        """Initializes the scanner with the target root directory and archetype.

        Args:
            root_dir: Path to the root folder of the project codebase.
            archetype: Target business model archetype (e.g., saas, ecommerce).
            max_workers: Maximum worker threads for concurrent file scanning.
        """
        self.root_path = Path(root_dir).resolve()
        self.archetype = archetype.lower()
        self.max_workers = max(1, max_workers)
        self.dark_pattern_detector = DarkPatternDetector()
        self.ignore_patterns: List[str] = self._load_ignore_patterns()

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
            r"mailto:([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))",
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

        self._jsonld_pattern = re.compile(
            r"<script[^>]+type=['\"]application/ld\+json['\"][^>]*>(.*?)</script>",
            re.IGNORECASE | re.DOTALL,
        )

    def _load_ignore_patterns(self) -> List[str]:
        """Loads path ignore rules from .gitignore and .trustignore if present.

        Returns:
            List of glob patterns to ignore during file discovery.
        """
        patterns: List[str] = []
        for ignore_file in [self.root_path / ".gitignore", self.root_path / ".trustignore"]:
            if ignore_file.exists():
                try:
                    for line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                        stripped = line.strip()
                        if stripped and not stripped.startswith("#"):
                            patterns.append(stripped)
                except OSError:
                    continue
        return patterns

    def _is_ignored(self, path: Path) -> bool:
        """Determines if a file path matches any active ignore rule.

        Args:
            path: Target file Path.

        Returns:
            True if path should be skipped, False otherwise.
        """
        rel_str = str(path.relative_to(self.root_path)).replace("\\", "/")
        for pat in self.ignore_patterns:
            pat_clean = pat.rstrip("/")
            if fnmatch.fnmatch(rel_str, pat_clean) or fnmatch.fnmatch(path.name, pat_clean):
                return True
            if pat.endswith("/") and fnmatch.fnmatch(f"{rel_str}/", f"*{pat_clean}/*"):
                return True
        return False

    def scan(self) -> TrustReportData:
        """Executes a full static audit over the codebase.

        Returns:
            A populated TrustReportData instance containing score and findings.
        """
        all_findings: List[TrustFinding] = []
        files_to_scan = self._collect_files()

        # Track signals discovered across the entire project
        signals_found: Set[str] = set()

        # Read and analyze files in parallel using worker threads
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            file_results = list(executor.map(self._process_single_file, files_to_scan))

        for file_findings, file_signals in file_results:
            all_findings.extend(file_findings)
            signals_found.update(file_signals)

        # Check for specific root standard files (security.txt, robots.txt, llms.txt)
        self._check_standard_files(signals_found, all_findings)

        # Synthesize missing recommendations (opportunities / deficits)
        self._synthesize_missing_signals(signals_found, all_findings)

        # Compute the final TrustScore using archetype weights
        score = self._compute_score(all_findings, signals_found)

        return TrustReportData(
            target_name=self.root_path.name or str(self.root_path),
            target_type="codebase",
            timestamp=self._current_timestamp(),
            score=score,
            findings=all_findings,
            archetype=self.archetype,
        )

    def _process_single_file(self, file_path: Path) -> Tuple[List[TrustFinding], Set[str]]:
        """Processes a single file for anti-patterns and trust signals.

        Args:
            file_path: Path to target file.

        Returns:
            Tuple of (findings list, signals found set).
        """
        findings: List[TrustFinding] = []
        signals: Set[str] = set()

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            rel_path = str(file_path.relative_to(self.root_path)).replace("\\", "/")
        except OSError:
            return findings, signals

        # 1. Detect anti-patterns in file
        anti_findings = self.dark_pattern_detector.scan_content(
            content, file_path=rel_path
        )
        findings.extend(anti_findings)

        # 2. Check for positive trust signals
        self._evaluate_file_signals(content, rel_path, signals, findings)

        return findings, signals

    def _collect_files(self) -> List[Path]:
        """Discovers eligible files across the codebase, respecting exclusions.

        Returns:
            List of Path objects for inspectable files.
        """
        collected: List[Path] = []
        for root, dirs, files in os.walk(self.root_path):
            dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS]
            for file_name in files:
                file_p = Path(root) / file_name
                if self._is_ignored(file_p):
                    continue

                ext = os.path.splitext(file_name)[1].lower()
                if ext in CODE_EXTENSIONS or file_name in {
                    "security.txt",
                    "robots.txt",
                    "llms.txt",
                    "_headers",
                    "vercel.json",
                    "netlify.toml",
                }:
                    collected.append(file_p)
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
        file_basename = os.path.basename(rel_path).lower()

        # Skip package dependency manifests for frontend visual checks
        is_manifest = file_basename in {
            "package.json",
            "composer.json",
            "requirements.txt",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        }

        # TR-ID-01: Physical Address
        if "TR-ID-01" not in signals_found and (match := self._address_pattern.search(content)):
            signals_found.add("TR-ID-01")
            findings.append(
                self._create_positive_finding(
                    "TR-ID-01",
                    rel_path,
                    snippet=match.group(0),
                )
            )

        # TR-ID-02: Company Registration Number / VAT / EIN
        if "TR-ID-02" not in signals_found and (match := self._company_reg_pattern.search(content)):
            signals_found.add("TR-ID-02")
            findings.append(
                self._create_positive_finding(
                    "TR-ID-02",
                    rel_path,
                    snippet=match.group(0),
                )
            )

        # TR-ID-03: Domain-matched email vs generic webmail
        if "TR-ID-03" not in signals_found:
            if email_match := self._domain_email_pattern.search(content):
                full_email = email_match.group(1).lower()
                domain_part = email_match.group(2).lower()
                # Verify email is not a generic placeholder
                if domain_part not in PLACEHOLDER_DOMAINS:
                    signals_found.add("TR-ID-03")
                    findings.append(
                        self._create_positive_finding("TR-ID-03", rel_path, snippet=full_email)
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
            has_linkedin = "linkedin.com/in/" in lower_content
            has_team_section = bool(
                re.search(
                    r"<(?:section|div|h[1-6]|nav)[^>]*class=['\"][^'\"]*(?:team|leadership|about-us)",
                    content,
                    re.IGNORECASE,
                )
            )
            if has_linkedin or has_team_section:
                signals_found.add("TR-ID-04")
                findings.append(
                    self._create_positive_finding("TR-ID-04", rel_path)
                )

        # TR-LEG-01: Privacy Policy
        if "TR-LEG-01" not in signals_found:
            if re.search(r"href=['\"][^'\"]*(?:privacy|privacy-policy)", content, re.IGNORECASE):
                signals_found.add("TR-LEG-01")
                findings.append(
                    self._create_positive_finding("TR-LEG-01", rel_path)
                )

        # TR-LEG-02: Terms of Service
        if "TR-LEG-02" not in signals_found:
            if re.search(r"href=['\"][^'\"]*(?:terms|terms-of-service|terms-of-use|tos)", content, re.IGNORECASE):
                signals_found.add("TR-LEG-02")
                findings.append(
                    self._create_positive_finding("TR-LEG-02", rel_path)
                )

        # TR-LEG-03: Refund & Cancellation Policy
        if "TR-LEG-03" not in signals_found:
            if re.search(r"href=['\"][^'\"]*(?:refund|return-policy|cancellation)", content, re.IGNORECASE):
                signals_found.add("TR-LEG-03")
                findings.append(
                    self._create_positive_finding("TR-LEG-03", rel_path)
                )

        # TR-LEG-04: Cookie Consent
        if "TR-LEG-04" not in signals_found:
            if "cookieconsent" in lower_content or "cookie-banner" in lower_content or "cookie_notice" in lower_content:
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

        # TR-SEC-03: Secure Payment Provider Badges (require UI context, ignore npm manifest)
        if "TR-SEC-03" not in signals_found and not is_manifest:
            has_badge_ui = bool(
                re.search(
                    r"(?:alt=['\"][^'\"]*(?:stripe|paypal|apple\s+pay|pci-dss)[^'\"]*['\"]|"
                    r"class=['\"][^'\"]*(?:payment-badge|checkout-badge|trust-badge)[^'\"]*['\"])",
                    content,
                    re.IGNORECASE,
                )
            )
            if has_badge_ui:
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
        if "TR-COM-01" not in signals_found and not is_manifest:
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

        # TR-SEM-01 to TR-SEM-03: Schema.org structured data (validated via json parsing)
        for schema_block in self._jsonld_pattern.findall(content):
            try:
                schema_data = json.loads(schema_block.strip())
                items = schema_data if isinstance(schema_data, list) else [schema_data]
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    schema_type = str(item.get("@type", ""))
                    if "Organization" in schema_type or "LocalBusiness" in schema_type:
                        if "TR-SEM-01" not in signals_found:
                            signals_found.add("TR-SEM-01")
                            findings.append(self._create_positive_finding("TR-SEM-01", rel_path))
                        if "address" in item and "contactPoint" in item:
                            if "TR-SEM-02" not in signals_found:
                                signals_found.add("TR-SEM-02")
                                findings.append(self._create_positive_finding("TR-SEM-02", rel_path))
                        if "sameAs" in item:
                            if "TR-SEM-03" not in signals_found:
                                signals_found.add("TR-SEM-03")
                                findings.append(self._create_positive_finding("TR-SEM-03", rel_path))
            except (json.JSONDecodeError, AttributeError):
                # Fallback to string matching if JSON contains template expressions
                if "Organization" in schema_block or "LocalBusiness" in schema_block:
                    signals_found.add("TR-SEM-01")
                    findings.append(self._create_positive_finding("TR-SEM-01", rel_path))
                if "address" in schema_block and "contactPoint" in schema_block:
                    signals_found.add("TR-SEM-02")
                    findings.append(self._create_positive_finding("TR-SEM-02", rel_path))
                if "sameAs" in schema_block:
                    signals_found.add("TR-SEM-03")
                    findings.append(self._create_positive_finding("TR-SEM-03", rel_path))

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

        # Resolve archetype weights
        archetype_key = TrustArchetype.GENERAL
        for arch in TrustArchetype:
            if arch.value == self.archetype:
                archetype_key = arch
                break
        weights = ARCHETYPE_WEIGHTS.get(archetype_key, CATEGORY_WEIGHTS)

        # Calculate percentages per category
        category_scores: Dict[str, float] = {}
        weighted_sum = 0.0
        for cat, weight in weights.items():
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
            archetype=self.archetype,
        )

    @staticmethod
    def _current_timestamp() -> str:
        """Returns the current ISO-formatted UTC timestamp."""
        import datetime

        return datetime.datetime.now(datetime.timezone.utc).isoformat()
