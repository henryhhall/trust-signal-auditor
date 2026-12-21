"""Static codebase scanner for website trust signals and credibility vectors.

This module traverses project directories, parses template and script files
(HTML, JSX, TSX, JS, TS, Astro, PHP, Vue, Svelte, Markdown, MDX, configs),
evaluates white-hat trust signals across all 7 pillars, detects 14 deceptive
anti-patterns, extracts project metadata for smart remediation, and computes
scope-aware weighted trust scores. All code strictly adheres to PEP 8.
"""

from concurrent.futures import ThreadPoolExecutor
import datetime
import fnmatch
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Set, Tuple

from bs4 import BeautifulSoup

from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustCategory,
    TrustFinding,
    TrustReportData,
)
from trust_engine.scoring import (
    compute_trust_score,
    create_positive_finding,
    deduplicate_findings,
    synthesize_missing_signals,
)

# Supported file extensions for static codebase scanning
CODE_EXTENSIONS: Set[str] = {
    ".html",
    ".htm",
    ".jsx",
    ".tsx",
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
    ".astro",
    ".vue",
    ".svelte",
    ".php",
    ".md",
    ".mdx",
    ".json",
    ".liquid",
    ".twig",
    ".erb",
    ".jinja",
    ".jinja2",
    ".toml",
    ".yaml",
    ".yml",
    ".conf",
}

# Explicit config and governance filenames always inspected regardless of extension
SPECIAL_FILENAMES: Set[str] = {
    "security.txt",
    "robots.txt",
    "llms.txt",
    "llms-full.txt",
    "_headers",
    "vercel.json",
    "netlify.toml",
    "nginx.conf",
    ".htaccess",
    "SECURITY.md",
    "LICENSE",
    "LICENSE.md",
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

# Recognized Schema.org organization and local business subtypes
SCHEMA_ORG_TYPES: Set[str] = {
    "organization",
    "corporation",
    "localbusiness",
    "insuranceagency",
    "financialservice",
    "legalservice",
    "medicalbusiness",
    "medicalorganization",
    "physician",
    "dentist",
    "hospital",
    "professionalservice",
    "store",
    "onlinestore",
    "restaurant",
    "homeandconstructionbusiness",
    "accountingservice",
    "realestateagent",
    "educationalorganization",
    "governmentorganization",
    "ngo",
}

# Manifest filenames skipped for frontend visual/commercial heuristics
MANIFEST_FILENAMES: Set[str] = {
    "package.json",
    "composer.json",
    "requirements.txt",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "tsconfig.json",
    "jsconfig.json",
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

        # Street address / PO Box / City-State-ZIP (avoids matching raw 5-digit numbers)
        self._address_pattern = re.compile(
            r"(?:\b\d{1,5}\s+[A-Za-z0-9\.\-\s]{2,45}\b"
            r"(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|"
            r"Lane|Ln\.?|Way|Parkway|Pkwy\.?|Court|Ct\.?|Plaza|Terrace|Highway|Hwy\.?)\b|"
            r"\bP\.?\s*O\.?\s*Box\s+\d+\b|"
            r"\b[A-Z][a-z]+(?:[\s-][A-Z][a-z]+)?,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?\b|"
            r"\b[A-Z]{1,2}\d[A-Z\d]?\s+\d[A-Z]{2}\b)",
            re.IGNORECASE,
        )

        self._company_reg_pattern = re.compile(
            r"(?:Company\s*(?:Registration|Reg\.?)?\s*(?:No\.?|Number|#)?[:\s]+[A-Z0-9-]{6,14}|"
            r"VAT\s*(?:ID|Registration|No\.?)?[:\s]+[A-Z0-9-]{8,14}|"
            r"EIN[:\s]+\d{2}-\d{7}|"
            r"(?:State\s+)?License\s*(?:No\.?|Number|#)[:\s]+[A-Z0-9-]{4,14}|"
            r"NMLS\s*(?:ID|#)?[:\s]+\d{5,9})",
            re.IGNORECASE,
        )

        self._domain_email_pattern = re.compile(
            r"mailto:([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))",
            re.IGNORECASE,
        )

        self._free_email_pattern = re.compile(
            r"mailto:[a-zA-Z0-9._%+-]+@(?:gmail\.com|yahoo\.com|hotmail\.com|"
            r"outlook\.com|aol\.com|icloud\.com)",
            re.IGNORECASE,
        )

        self._security_headers_pattern = re.compile(
            r"(?:Strict-Transport-Security|Content-Security-Policy|"
            r"X-Content-Type-Options|X-Frame-Options)",
            re.IGNORECASE,
        )

        self._verified_reviews_pattern = re.compile(
            r"https?://(?:www\.)?(?:trustpilot\.com/review/|google\.com/maps/place/|"
            r"g\.page/|g2\.com/products/|capterra\.com/p/|bbb\.org/|clutch\.co/profile/|"
            r"yotpo\.com|stamped\.io|judge\.me|reviews\.io)",
            re.IGNORECASE,
        )

        self._turnstile_recaptcha_pattern = re.compile(
            r"(?:challenges\.cloudflare\.com/turnstile|google\.com/recaptcha|"
            r"hcaptcha\.com|cf-turnstile|g-recaptcha|altcha-widget|altcha)",
            re.IGNORECASE,
        )

        # Focused honeypot check (requires explicit honeypot/decoy input, not any display:none)
        self._honeypot_input_pattern = re.compile(
            r"<input[^>]+(?:id|name)=['\"][^'\"]*(?:honeypot|hp_|_hp|bot[-_]?field|"
            r"fax_decoy|gotcha|website_url_hp)[^'\"]*['\"][^>]*>",
            re.IGNORECASE,
        )

        self._jsonld_pattern = re.compile(
            r"<script[^>]+type=['\"]application/ld\+json['\"][^>]*>(.*?)</script>",
            re.IGNORECASE | re.DOTALL,
        )

        self._certification_pattern = re.compile(
            r"\b(?:SOC\s*2(?:\s*Type\s*II?)?|ISO\s*27001|HIPAA\s+Compliant|"
            r"PCI-?DSS\s+(?:Level\s*1|Compliant)|FedRAMP|BBB\s+Accredited|"
            r"GDPR\s+Compliant|AICPA\s+SOC)\b",
            re.IGNORECASE,
        )

        self._author_eeat_pattern = re.compile(
            r"(?:rel=['\"]author['\"]|<meta[^>]+name=['\"]author['\"]|"
            r"itemprop=['\"]author['\"]|dateModified|last\s+updated\s*[:on]|"
            r"medically\s+reviewed\s+by|fact-?checked\s+by|written\s+by\s+[A-Z])",
            re.IGNORECASE,
        )

        self._case_study_pattern = re.compile(
            r"(?:href=['\"][^'\"]*(?:case-stud(?:y|ies)|customer-stories|success-stories)|"
            r"class(?:Name)?=['\"][^'\"]*case-study[^'\"]*['\"]|"
            r"(?:CEO|CTO|VP|Director|Founder|Head\s+of)\s+(?:at|,)\s+[A-Z][A-Za-z0-9&\s]{2,30})",
            re.IGNORECASE,
        )

        self._faq_pattern = re.compile(
            r"(?:href=['\"][^'\"]*(?:/faq|help-center|knowledge-base|/docs\b|/support\b)|"
            r"frequently\s+asked\s+questions|\"@type\"\s*:\s*\"FAQPage\")",
            re.IGNORECASE,
        )

        self._ai_transparency_pattern = re.compile(
            r"(?:ai\s+(?:transparency|disclosure|ethics|policy)|"
            r"powered\s+by\s+ai|content\s+credentials|c2pa|"
            r"human-?reviewed\s+ai|generated\s+with\s+ai\s+assistance)",
            re.IGNORECASE,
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
                        if stripped and not stripped.startswith("#") and not stripped.startswith("!"):
                            patterns.append(stripped)
                except OSError:
                    continue
        return patterns

    def _is_ignored(self, path: Path) -> bool:
        """Determines if a file or directory path matches any active ignore rule.

        Args:
            path: Target file or directory Path.

        Returns:
            True if path should be skipped, False otherwise.
        """
        rel_str = str(path.relative_to(self.root_path)).replace("\\", "/")
        for pat in self.ignore_patterns:
            pat_clean = pat.lstrip("/").rstrip("/")
            if not pat_clean:
                continue
            if fnmatch.fnmatch(rel_str, pat_clean) or fnmatch.fnmatch(path.name, pat_clean):
                return True
            if pat.endswith("/") and (
                rel_str == pat_clean
                or rel_str.startswith(f"{pat_clean}/")
                or f"/{pat_clean}/" in f"/{rel_str}/"
            ):
                return True
            if fnmatch.fnmatch(rel_str, f"*/{pat_clean}"):
                return True
        return False

    def scan(self) -> TrustReportData:
        """Executes a full static audit over the codebase.

        Returns:
            A populated TrustReportData instance containing score, metadata, and findings.
        """
        raw_findings: List[TrustFinding] = []
        files_to_scan = self._collect_files()

        signals_found: Set[str] = set()
        project_meta: Dict[str, Any] = {
            "files_scanned": len(files_to_scan),
            "framework": self._detect_framework(),
        }
        has_commercial_intent = False
        has_forms = False

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            file_results = list(executor.map(self._process_single_file, files_to_scan))

        for file_findings, file_signals, file_meta in file_results:
            raw_findings.extend(file_findings)
            signals_found.update(file_signals)
            if file_meta.get("commercial"):
                has_commercial_intent = True
            if file_meta.get("has_form"):
                has_forms = True
            for key in ("detected_domain", "detected_email", "detected_site_name"):
                if key not in project_meta and file_meta.get(key):
                    project_meta[key] = file_meta[key]

        # Check standard root/public files (security.txt, robots.txt, llms.txt, SECURITY.md)
        self._check_standard_files(signals_found, raw_findings)

        # Deduplicate multi-threaded findings before finalizing commercial/ghost rules
        all_findings = deduplicate_findings(raw_findings)

        # TR-COM-03: Award clean opt-in compliance if forms/commerce exist and zero AP-SUB-01
        has_prechecked = any(f.rule_id == "AP-SUB-01" for f in all_findings)
        if not has_prechecked and (has_forms or has_commercial_intent):
            signals_found.add("TR-COM-03")
            all_findings.append(
                create_positive_finding(
                    "TR-COM-03",
                    self.root_path.name,
                    snippet="Forms/checkout inspected with zero pre-checked opt-in inputs.",
                )
            )

        # AP-GHO-01: Flag ghost identity on commercial sites (skip opensource/content docs)
        if self.archetype not in {"opensource", "content"}:
            ghost_finding = self.dark_pattern_detector.check_ghost_identity(
                signals_found=signals_found,
                has_commercial_intent=has_commercial_intent,
                target_source=self.root_path.name,
            )
            if ghost_finding:
                all_findings.append(ghost_finding)

        # Synthesize missing signal opportunities (scope-aware for codebase)
        not_applicable = synthesize_missing_signals(
            signals_found, all_findings, target_type="codebase"
        )

        # Compute final TrustScore using shared scoring engine
        score = compute_trust_score(
            findings=all_findings,
            signals_found=signals_found,
            archetype=self.archetype,
            target_type="codebase",
            not_applicable_rules=not_applicable,
        )

        return TrustReportData(
            target_name=self.root_path.name or str(self.root_path),
            target_type="codebase",
            timestamp=self._current_timestamp(),
            score=score,
            findings=all_findings,
            archetype=self.archetype,
            metadata=project_meta,
        )

    def _detect_framework(self) -> str:
        """Infers the web framework or hosting stack from root configuration files."""
        if (self.root_path / "astro.config.mjs").exists() or (self.root_path / "astro.config.ts").exists():
            return "astro"
        if any((self.root_path / name).exists() for name in ("next.config.js", "next.config.mjs", "next.config.ts")):
            return "nextjs"
        if (self.root_path / "netlify.toml").exists():
            return "netlify"
        if (self.root_path / "vercel.json").exists():
            return "vercel"
        if (self.root_path / "wp-config.php").exists() or (self.root_path / "style.css").exists():
            return "wordpress"
        if (self.root_path / "public").exists():
            return "static-public"
        return "generic"

    def _process_single_file(
        self, file_path: Path
    ) -> Tuple[List[TrustFinding], Set[str], Dict[str, Any]]:
        """Processes a single file for anti-patterns, trust signals, and metadata.

        Args:
            file_path: Path to target file.

        Returns:
            Tuple of (findings list, signals found set, file metadata dict).
        """
        findings: List[TrustFinding] = []
        signals: Set[str] = set()
        meta: Dict[str, Any] = {}

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            rel_path = str(file_path.relative_to(self.root_path)).replace("\\", "/")
        except OSError:
            return findings, signals, meta

        file_basename = os.path.basename(rel_path).lower()
        is_manifest = file_basename in MANIFEST_FILENAMES

        # 1. Detect anti-patterns (skip dependency manifests to avoid false hits)
        if not is_manifest:
            anti_findings = self.dark_pattern_detector.scan_content(
                content, file_path=rel_path
            )
            findings.extend(anti_findings)

        # 2. Evaluate positive trust signals & capture metadata
        self._evaluate_file_signals(content, rel_path, signals, findings, meta)

        return findings, signals, meta

    def _collect_files(self) -> List[Path]:
        """Discovers eligible files across the codebase, respecting exclusions.

        Returns:
            List of Path objects for inspectable files.
        """
        collected: List[Path] = []
        for root, dirs, files in os.walk(self.root_path):
            dirs[:] = [
                d
                for d in dirs
                if d not in EXCLUDED_DIRS and not self._is_ignored(Path(root) / d)
            ]
            for file_name in files:
                file_p = Path(root) / file_name
                if self._is_ignored(file_p):
                    continue

                ext = os.path.splitext(file_name)[1].lower()
                if ext in CODE_EXTENSIONS or file_name in SPECIAL_FILENAMES:
                    collected.append(file_p)
        return collected

    def _has_form_honeypot(self, content: str, ext: str) -> bool:
        """Detects hidden form honeypot inputs without triggering on general CSS."""
        if self._honeypot_input_pattern.search(content):
            return True

        # For HTML/template files, inspect <input> inside aria-hidden/offscreen containers
        html_like_exts = {".html", ".htm", ".astro", ".php", ".vue", ".svelte", ".jsx", ".tsx"}
        if ext in html_like_exts and "<input" in content.lower():
            soup = BeautifulSoup(content, "html.parser")
            for inp in soup.find_all("input"):
                tabindex = str(inp.get("tabindex", "")).strip()
                inp_type = str(inp.get("type", "text")).lower()
                if inp_type in {"hidden", "submit", "button"}:
                    continue
                parent = inp.parent
                parent_aria = str(parent.get("aria-hidden", "")).lower() if parent else ""
                parent_style = str(parent.get("style", "")).lower() if parent else ""
                inp_aria = str(inp.get("aria-hidden", "")).lower()
                if tabindex == "-1" and (
                    inp_aria == "true"
                    or parent_aria == "true"
                    or "display:none" in parent_style.replace(" ", "")
                    or "-9999px" in parent_style
                ):
                    return True
        return False

    def _parse_jsonld_blocks(
        self,
        content: str,
        rel_path: str,
        signals_found: Set[str],
        findings: List[TrustFinding],
        meta: Dict[str, Any],
    ) -> None:
        """Extracts and validates Schema.org JSON-LD including @graph arrays."""
        for schema_block in self._jsonld_pattern.findall(content):
            raw = schema_block.strip()
            try:
                schema_data = json.loads(raw)
                nodes = self._flatten_jsonld_nodes(schema_data)
                has_graph = isinstance(schema_data, dict) and "@graph" in schema_data
                if has_graph and len(nodes) >= 2 and "TR-SEM-05" not in signals_found:
                    signals_found.add("TR-SEM-05")
                    findings.append(
                        create_positive_finding(
                            "TR-SEM-05", rel_path, snippet="Interconnected Schema.org @graph detected"
                        )
                    )

                for item in nodes:
                    types = item.get("@type", [])
                    if isinstance(types, str):
                        types = [types]
                    norm_types = {str(t).lower() for t in types}

                    if norm_types.intersection(SCHEMA_ORG_TYPES):
                        if "TR-SEM-01" not in signals_found:
                            signals_found.add("TR-SEM-01")
                            findings.append(create_positive_finding("TR-SEM-01", rel_path))
                        if item.get("name") and "detected_site_name" not in meta:
                            meta["detected_site_name"] = str(item["name"])
                        if item.get("url") and "detected_domain" not in meta:
                            meta["detected_domain"] = str(item["url"])
                        if "address" in item and ("contactPoint" in item or "telephone" in item):
                            if "TR-SEM-02" not in signals_found:
                                signals_found.add("TR-SEM-02")
                                findings.append(create_positive_finding("TR-SEM-02", rel_path))
                        if item.get("sameAs"):
                            if "TR-SEM-03" not in signals_found:
                                signals_found.add("TR-SEM-03")
                                findings.append(create_positive_finding("TR-SEM-03", rel_path))

                    if "faqpage" in norm_types and "TR-SUP-03" not in signals_found:
                        signals_found.add("TR-SUP-03")
                        findings.append(create_positive_finding("TR-SUP-03", rel_path, snippet="FAQPage JSON-LD"))

                    if norm_types.intersection({"article", "blogposting", "newsarticle"}) and item.get("author"):
                        if "TR-ID-05" not in signals_found:
                            signals_found.add("TR-ID-05")
                            findings.append(
                                create_positive_finding("TR-ID-05", rel_path, snippet="Article author JSON-LD")
                            )
            except (json.JSONDecodeError, AttributeError, TypeError):
                # Fallback for dynamic template expressions inside JSON-LD
                if "Organization" in raw or "LocalBusiness" in raw:
                    if "TR-SEM-01" not in signals_found:
                        signals_found.add("TR-SEM-01")
                        findings.append(create_positive_finding("TR-SEM-01", rel_path))
                if "address" in raw and ("contactPoint" in raw or "telephone" in raw):
                    if "TR-SEM-02" not in signals_found:
                        signals_found.add("TR-SEM-02")
                        findings.append(create_positive_finding("TR-SEM-02", rel_path))
                if "sameAs" in raw and "TR-SEM-03" not in signals_found:
                    signals_found.add("TR-SEM-03")
                    findings.append(create_positive_finding("TR-SEM-03", rel_path))

    @staticmethod
    def _flatten_jsonld_nodes(data: Any) -> List[Dict[str, Any]]:
        """Flattens single dicts, lists, and @graph containers into a list of dicts."""
        nodes: List[Dict[str, Any]] = []
        if isinstance(data, list):
            for entry in data:
                nodes.extend(CodebaseScanner._flatten_jsonld_nodes(entry))
        elif isinstance(data, dict):
            if "@graph" in data and isinstance(data["@graph"], list):
                for entry in data["@graph"]:
                    if isinstance(entry, dict):
                        nodes.append(entry)
            nodes.append(data)
        return nodes

    def _evaluate_file_signals(
        self,
        content: str,
        rel_path: str,
        signals_found: Set[str],
        findings: List[TrustFinding],
        meta: Dict[str, Any],
    ) -> None:
        """Evaluates single-file content against positive trust heuristics."""
        lower_content = content.lower()
        file_basename = os.path.basename(rel_path).lower()
        ext = os.path.splitext(file_basename)[1].lower()
        is_manifest = file_basename in MANIFEST_FILENAMES

        # Skip raw metadata/header files from customer-facing DOM heuristics
        if file_basename in {"security.txt", "robots.txt", "llms.txt", "llms-full.txt"}:
            return

        web_template_exts = {".html", ".htm", ".jsx", ".tsx", ".astro", ".vue", ".svelte", ".php", ".liquid", ".twig"}
        if "<form" in lower_content:
            meta["has_form"] = True
        if ext in web_template_exts and any(
            kw in lower_content for kw in ("checkout", "add to cart", "buy now", "subscribe now", "pricing")
        ):
            meta["commercial"] = True

        # TR-ID-01: Physical Address
        if not is_manifest and "TR-ID-01" not in signals_found:
            if match := self._address_pattern.search(content):
                signals_found.add("TR-ID-01")
                findings.append(create_positive_finding("TR-ID-01", rel_path, snippet=match.group(0)))

        # TR-ID-02: Company Registration Number / VAT / EIN / License
        if not is_manifest and "TR-ID-02" not in signals_found:
            if match := self._company_reg_pattern.search(content):
                signals_found.add("TR-ID-02")
                findings.append(create_positive_finding("TR-ID-02", rel_path, snippet=match.group(0)))

        # TR-ID-03: Domain-matched email vs generic webmail
        if "TR-ID-03" not in signals_found:
            if email_match := self._domain_email_pattern.search(content):
                full_email = email_match.group(1).lower()
                domain_part = email_match.group(2).lower()
                if domain_part not in PLACEHOLDER_DOMAINS:
                    signals_found.add("TR-ID-03")
                    findings.append(create_positive_finding("TR-ID-03", rel_path, snippet=full_email))
                    meta["detected_email"] = full_email
                    meta.setdefault("detected_domain", f"https://{domain_part}")
            elif self._free_email_pattern.search(content):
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
                    r"<(?:section|div|h[1-6]|nav)[^>]*class(?:Name)?=['\"][^'\"]*(?:team|leadership|about-us)",
                    content,
                    re.IGNORECASE,
                )
            )
            if has_linkedin or has_team_section:
                signals_found.add("TR-ID-04")
                findings.append(create_positive_finding("TR-ID-04", rel_path))

        # TR-ID-05: Content Authorship & E-E-A-T Disclosures
        if not is_manifest and "TR-ID-05" not in signals_found:
            if match := self._author_eeat_pattern.search(content):
                signals_found.add("TR-ID-05")
                findings.append(create_positive_finding("TR-ID-05", rel_path, snippet=match.group(0)))

        # TR-LEG-01: Privacy Policy
        if "TR-LEG-01" not in signals_found:
            if re.search(r"href=['\"][^'\"]*(?:privacy|privacy-policy)", content, re.IGNORECASE):
                signals_found.add("TR-LEG-01")
                findings.append(create_positive_finding("TR-LEG-01", rel_path))

        # TR-LEG-02: Terms of Service
        if "TR-LEG-02" not in signals_found:
            if re.search(r"href=['\"][^'\"]*(?:terms|terms-of-service|terms-of-use|tos)", content, re.IGNORECASE):
                signals_found.add("TR-LEG-02")
                findings.append(create_positive_finding("TR-LEG-02", rel_path))

        # TR-LEG-03: Refund & Cancellation Policy
        if "TR-LEG-03" not in signals_found:
            if re.search(r"href=['\"][^'\"]*(?:refund|return-policy|cancellation)", content, re.IGNORECASE):
                signals_found.add("TR-LEG-03")
                findings.append(create_positive_finding("TR-LEG-03", rel_path))

        # TR-LEG-04: Cookie Consent
        if "TR-LEG-04" not in signals_found:
            cookie_markers = ("cookieconsent", "cookie-banner", "cookie_notice", "onetrust", "cookiebot")
            if any(k in lower_content for k in cookie_markers):
                signals_found.add("TR-LEG-04")
                findings.append(create_positive_finding("TR-LEG-04", rel_path))

        # TR-SEC-02: Modern Security Headers in configs
        if "TR-SEC-02" not in signals_found and self._security_headers_pattern.search(content):
            signals_found.add("TR-SEC-02")
            findings.append(create_positive_finding("TR-SEC-02", rel_path))

        # TR-SEC-03: Secure Payment Provider Badges (UI context, supports HTML & JSX className)
        if "TR-SEC-03" not in signals_found and not is_manifest:
            has_badge_ui = bool(
                re.search(
                    r"(?:alt=['\"][^'\"]*(?:stripe|paypal|apple\s+pay|pci-dss)[^'\"]*['\"]|"
                    r"class(?:Name)?=['\"][^'\"]*(?:payment-badge|checkout-badge|trust-badge)[^'\"]*['\"]|"
                    r"aria-label=['\"][^'\"]*(?:stripe|paypal|apple\s+pay|secure\s+checkout)[^'\"]*['\"])",
                    content,
                    re.IGNORECASE,
                )
            )
            if has_badge_ui:
                signals_found.add("TR-SEC-03")
                findings.append(create_positive_finding("TR-SEC-03", rel_path))

        # TR-SEC-04: Form Bot Defense (Honeypot or Turnstile/reCAPTCHA/ALTCHA)
        if "TR-SEC-04" not in signals_found and not is_manifest:
            if self._turnstile_recaptcha_pattern.search(content) or self._has_form_honeypot(content, ext):
                signals_found.add("TR-SEC-04")
                findings.append(create_positive_finding("TR-SEC-04", rel_path))

        # TR-SOC-01: Verifiable Third-Party Review Embeds
        if "TR-SOC-01" not in signals_found and self._verified_reviews_pattern.search(content):
            signals_found.add("TR-SOC-01")
            findings.append(create_positive_finding("TR-SOC-01", rel_path))

        # TR-SOC-02: Attributed Case Studies & Client Testimonials
        if not is_manifest and "TR-SOC-02" not in signals_found:
            if match := self._case_study_pattern.search(content):
                signals_found.add("TR-SOC-02")
                findings.append(create_positive_finding("TR-SOC-02", rel_path, snippet=match.group(0)))

        # TR-SOC-03: Accredited Certifications & Industry Seals
        if not is_manifest and "TR-SOC-03" not in signals_found:
            if match := self._certification_pattern.search(content):
                signals_found.add("TR-SOC-03")
                findings.append(create_positive_finding("TR-SOC-03", rel_path, snippet=match.group(0)))

        # TR-COM-01: Transparent Pricing
        if "TR-COM-01" not in signals_found and not is_manifest:
            if (
                "pricing" in lower_content
                and ("$" in content or "€" in content or "£" in content)
                and ("month" in lower_content or "year" in lower_content or "annual" in lower_content)
            ):
                signals_found.add("TR-COM-01")
                findings.append(create_positive_finding("TR-COM-01", rel_path))

        # TR-COM-02: Money-Back Guarantee
        if "TR-COM-02" not in signals_found:
            guarantee_phrases = (
                "money-back guarantee",
                "30-day guarantee",
                "satisfaction guarantee",
                "full refund within",
            )
            if any(phrase in lower_content for phrase in guarantee_phrases):
                signals_found.add("TR-COM-02")
                findings.append(create_positive_finding("TR-COM-02", rel_path))

        # TR-SUP-01: Multi-Channel Direct Contact
        if "TR-SUP-01" not in signals_found:
            has_phone = bool(re.search(r"tel:\+?[0-9\-\s\(\)]{7,}", content))
            has_email = bool(re.search(r"mailto:[a-zA-Z0-9._%+-]+@", content))
            if has_phone and has_email:
                signals_found.add("TR-SUP-01")
                findings.append(create_positive_finding("TR-SUP-01", rel_path))

        # TR-SUP-02: Response SLA
        if "TR-SUP-02" not in signals_found:
            if re.search(
                r"(?:respond(?:s)?\s+within|reply\s+within|response\s+time\s*[:<]|"
                r"<24\s*hours|within\s+(?:1|2|4|24)\s*(?:business\s+)?hours)",
                content,
                re.IGNORECASE,
            ):
                signals_found.add("TR-SUP-02")
                findings.append(create_positive_finding("TR-SUP-02", rel_path))

        # TR-SUP-03: Comprehensive FAQ / Knowledge Base
        if not is_manifest and "TR-SUP-03" not in signals_found:
            if self._faq_pattern.search(content):
                signals_found.add("TR-SUP-03")
                findings.append(create_positive_finding("TR-SUP-03", rel_path))

        # TR-SEM-05: AI Transparency Disclosure
        if not is_manifest and "TR-SEM-05" not in signals_found:
            if match := self._ai_transparency_pattern.search(content):
                signals_found.add("TR-SEM-05")
                findings.append(create_positive_finding("TR-SEM-05", rel_path, snippet=match.group(0)))

        # TR-SEM-01 to TR-SEM-03 (+ @graph TR-SEM-05): Schema.org structured data
        if "application/ld+json" in lower_content:
            self._parse_jsonld_blocks(content, rel_path, signals_found, findings, meta)

    def _check_standard_files(
        self,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Verifies presence and validity of standard root files."""
        sec_paths = [
            self.root_path / "security.txt",
            self.root_path / ".well-known" / "security.txt",
            self.root_path / "public" / ".well-known" / "security.txt",
            self.root_path / "static" / ".well-known" / "security.txt",
            self.root_path / "SECURITY.md",
        ]
        for sec_p in sec_paths:
            if sec_p.exists():
                rel = str(sec_p.relative_to(self.root_path)).replace("\\", "/")
                is_expired = False
                if sec_p.name == "security.txt":
                    is_expired = self._is_security_txt_expired(
                        sec_p.read_text(encoding="utf-8", errors="ignore")
                    )
                if is_expired:
                    findings.append(
                        TrustFinding(
                            rule_id="TR-LEG-05-EXP",
                            title="Expired RFC 9116 security.txt",
                            category=TrustCategory.LEGAL,
                            finding_type=FindingType.DEFICIT,
                            severity=FindingSeverity.LOW,
                            description=(
                                f"{rel} has an Expires timestamp in the past, violating RFC 9116."
                            ),
                            recommendation="Update the Expires directive to a valid future ISO 8601 date.",
                            impact_points=-3.0,
                            file_path=rel,
                        )
                    )
                else:
                    signals_found.add("TR-LEG-05")
                    findings.append(create_positive_finding("TR-LEG-05", rel))
                break

        robots_paths = [
            self.root_path / "robots.txt",
            self.root_path / "public" / "robots.txt",
            self.root_path / "static" / "robots.txt",
        ]
        llms_paths = [
            self.root_path / "llms.txt",
            self.root_path / "public" / "llms.txt",
            self.root_path / "static" / "llms.txt",
        ]
        has_robots = any(p.exists() for p in robots_paths)
        existing_llms = next((p for p in llms_paths if p.exists()), None)

        if has_robots or existing_llms:
            signals_found.add("TR-SEM-04")
            findings.append(create_positive_finding("TR-SEM-04", "robots.txt / llms.txt"))

        # Validate substantive llms.txt content for TR-SEM-05
        if existing_llms and "TR-SEM-05" not in signals_found:
            llms_text = existing_llms.read_text(encoding="utf-8", errors="ignore")
            has_links = "http://" in llms_text or "https://" in llms_text or "- [" in llms_text
            if len(llms_text.strip()) >= 80 and has_links:
                signals_found.add("TR-SEM-05")
                rel_llms = str(existing_llms.relative_to(self.root_path)).replace("\\", "/")
                findings.append(
                    create_positive_finding("TR-SEM-05", rel_llms, snippet="Substantive llms.txt index")
                )

    @staticmethod
    def _is_security_txt_expired(content: str) -> bool:
        """Checks if an RFC 9116 security.txt Expires field is in the past."""
        match = re.search(r"^Expires:\s*(\S+)", content, re.IGNORECASE | re.MULTILINE)
        if not match:
            return False
        raw_ts = match.group(1).strip().replace("Z", "+00:00")
        try:
            exp_dt = datetime.datetime.fromisoformat(raw_ts)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
            return exp_dt < datetime.datetime.now(datetime.timezone.utc)
        except ValueError:
            return False

    @staticmethod
    def _current_timestamp() -> str:
        """Returns the current ISO-formatted UTC timestamp."""
        return datetime.datetime.now(datetime.timezone.utc).isoformat()
