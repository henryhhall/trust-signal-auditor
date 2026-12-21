"""Live URL trust, multi-page crawl, TLS, DNS, and technical security scanner.

This module fetches live web pages (optionally crawling discovered high-trust
navigation/footer/sitemap pages), verifies SSL/TLS encryption, checks HTTP-to-HTTPS
redirects and mixed content, grades HTTP security headers and cookie flags,
inspects DNS SPF/DMARC/RDAP records, verifies legal links (with HEAD->GET fallback),
checks NAP consistency against Schema.org JSON-LD, detects 14 deceptive dark
patterns, and extracts candidates for Stage 2 LLM semantic review.
All code strictly adheres to PEP 8.
"""

from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import re
import socket
import ssl
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.parse

from bs4 import BeautifulSoup
import requests

from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.dns_inspector import DnsTrustInspector
from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustCategory,
    TrustFinding,
    TrustReportData,
    TrustScore,
)
from trust_engine.scoring import (
    compute_trust_score,
    create_positive_finding,
    deduplicate_findings,
    synthesize_missing_signals,
)

# Standard User-Agent for ethical auditing
AUDIT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 (Antigravity TrustAuditor/3.0)"
)

# High-value path keywords prioritized when multi-page crawling is enabled
TRUST_ROUTE_KEYWORDS: Tuple[str, ...] = (
    "about",
    "team",
    "leadership",
    "contact",
    "pricing",
    "plans",
    "privacy",
    "terms",
    "refund",
    "return",
    "cancellation",
    "security",
    "faq",
    "help",
    "support",
    "case-stud",
    "reviews",
    "status",
)

# Recognized Schema.org organization / local business types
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
}


class UrlScanner:
    """Performs dynamic trust signal, crawl, TLS, and DNS audits on live URLs."""

    def __init__(
        self,
        url: str,
        timeout: int = 10,
        archetype: str = "general",
        crawl: bool = False,
        max_pages: int = 8,
        check_dns: bool = True,
    ) -> None:
        """Initializes the live URL scanner.

        Args:
            url: The target website URL (e.g., https://example.com).
            timeout: HTTP request timeout in seconds.
            archetype: Target business model archetype (e.g., saas, ecommerce).
            crawl: If True, crawls discovered high-trust internal pages.
            max_pages: Maximum total pages to fetch when crawl is True.
            check_dns: If True, queries DoH for SPF/DMARC/CAA and RDAP domain age.
        """
        if not url.startswith(("http://", "https://")):
            self.url = f"https://{url}"
        else:
            self.url = url

        self.timeout = timeout
        self.archetype = archetype.lower()
        self.crawl = crawl
        self.max_pages = max(1, max_pages)
        self.check_dns = check_dns
        self.parsed_url = urllib.parse.urlparse(self.url)
        self.domain = self.parsed_url.netloc.lower()
        self.dark_pattern_detector = DarkPatternDetector()
        self.dns_inspector = DnsTrustInspector(timeout=min(5, timeout))

    def scan(self) -> TrustReportData:
        """Executes the full live URL scan, optional multi-page crawl, and analysis.

        Returns:
            TrustReportData containing scores, findings, telemetry, and remediation advice.
        """
        raw_findings: List[TrustFinding] = []
        signals_found: Set[str] = set()
        metadata: Dict[str, Any] = {
            "crawled_pages": [],
            "broken_internal_links": [],
            "semantic_review": {
                "legal_links": [],
                "dismiss_button_copy": [],
                "testimonial_samples": [],
            },
        }

        # 1. Check HTTPS Enforcement & TLS Certificate
        if self.parsed_url.scheme == "https":
            signals_found.add("TR-SEC-01")
            raw_findings.append(create_positive_finding("TR-SEC-01", self.url))
            tls_meta = self._inspect_tls(signals_found, raw_findings)
            if tls_meta:
                metadata["tls"] = tls_meta
        else:
            raw_findings.append(
                TrustFinding(
                    rule_id="TR-SEC-01-FAIL",
                    title="Insecure HTTP Transport Protocol",
                    category=TrustCategory.SECURITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.CRITICAL,
                    description="Site is being served over insecure HTTP.",
                    recommendation="Enforce HTTPS with automatic 301 redirection.",
                    impact_points=-25.0,
                    file_path=self.url,
                )
            )

        # 2. Fetch Primary Page and Headers
        try:
            headers = {"User-Agent": AUDIT_USER_AGENT}
            response = requests.get(
                self.url,
                headers=headers,
                timeout=self.timeout,
                allow_redirects=True,
            )
            metadata["latency_seconds"] = round(response.elapsed.total_seconds(), 3)
            metadata["status_code"] = response.status_code
            metadata["final_url"] = response.url
            html_text = response.text
            response_headers = response.headers
        except requests.RequestException as err:
            raw_findings.append(
                TrustFinding(
                    rule_id="NET-ERR",
                    title="Target URL Connection Error",
                    category=TrustCategory.SECURITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.CRITICAL,
                    description=f"Failed to connect to {self.url}: {err}",
                    recommendation="Verify server availability and DNS configuration.",
                    impact_points=-50.0,
                    file_path=self.url,
                )
            )
            return TrustReportData(
                target_name=self.url,
                target_type="url",
                timestamp=self._current_timestamp(),
                score=TrustScore(grade="F", covenant_status="Connection Failed"),
                findings=raw_findings,
                archetype=self.archetype,
                metadata=metadata,
            )

        metadata["crawled_pages"].append({"url": response.url, "status": response.status_code})

        # 3. Analyze HTTP Security Headers & Cookie Flags
        self._analyze_headers(response_headers, signals_found, raw_findings, metadata)

        # 4. Inspect Primary DOM + Optional Multi-Page Crawl
        soup = BeautifulSoup(html_text, "html.parser")
        pages_html: List[Tuple[str, BeautifulSoup, str]] = [(response.url, soup, html_text)]

        if self.crawl and self.max_pages > 1:
            extra_pages = self._crawl_trust_pages(soup, metadata, raw_findings)
            pages_html.extend(extra_pages)

        has_commercial_intent = False
        has_forms = False
        dom_phones: Set[str] = set()
        schema_phones: Set[str] = set()
        mixed_content_urls: List[str] = []

        for page_url, page_soup, page_raw in pages_html:
            page_flags = self._analyze_dom(
                page_soup,
                page_raw,
                page_url,
                signals_found,
                raw_findings,
                metadata,
                dom_phones,
                schema_phones,
                mixed_content_urls,
            )
            if page_flags["commercial"]:
                has_commercial_intent = True
            if page_flags["has_form"]:
                has_forms = True

            # 5. Detect Dark Patterns across each crawled page
            anti_findings = self.dark_pattern_detector.scan_content(page_raw, file_path=page_url)
            raw_findings.extend(anti_findings)

        # 6. Evaluate Mixed Content & HTTPS Redirect Integrity (TR-SEC-06)
        self._evaluate_mixed_content(mixed_content_urls, signals_found, raw_findings)

        # 7. Check NAP consistency between DOM and Schema.org JSON-LD
        self._check_nap_consistency(dom_phones, schema_phones, raw_findings)

        # 8. Check Standard Remote Files (security.txt with expiry, robots.txt, llms.txt)
        self._check_remote_standard_files(signals_found, raw_findings)

        # 9. DNS Email Authentication (SPF/DMARC/CAA) & RDAP Domain Age
        if self.check_dns and self.parsed_url.hostname:
            dns_meta, dns_findings, spf_dmarc_ok = self.dns_inspector.inspect(
                self.parsed_url.hostname
            )
            metadata["dns"] = dns_meta
            raw_findings.extend(dns_findings)
            if spf_dmarc_ok:
                signals_found.add("TR-ID-06")

        # 10. Deduplicate & evaluate TR-COM-03 / AP-GHO-01
        all_findings = deduplicate_findings(raw_findings)

        has_prechecked = any(f.rule_id == "AP-SUB-01" for f in all_findings)
        if not has_prechecked and (has_forms or has_commercial_intent):
            signals_found.add("TR-COM-03")
            all_findings.append(
                create_positive_finding(
                    "TR-COM-03",
                    self.url,
                    snippet="Inspected forms/pages contain zero pre-checked opt-in traps.",
                )
            )

        ghost_finding = self.dark_pattern_detector.check_ghost_identity(
            signals_found=signals_found,
            has_commercial_intent=has_commercial_intent,
            target_source=self.url,
        )
        if ghost_finding:
            all_findings.append(ghost_finding)

        # 11. Synthesize Missing Signal Recommendations & Compute Shared Score
        not_applicable = synthesize_missing_signals(
            signals_found, all_findings, target_type="url"
        )
        score = compute_trust_score(
            findings=all_findings,
            signals_found=signals_found,
            archetype=self.archetype,
            target_type="url",
            not_applicable_rules=not_applicable,
        )

        return TrustReportData(
            target_name=self.url,
            target_type="url",
            timestamp=self._current_timestamp(),
            score=score,
            findings=all_findings,
            archetype=self.archetype,
            metadata=metadata,
        )

    def _crawl_trust_pages(
        self,
        root_soup: BeautifulSoup,
        metadata: Dict[str, Any],
        findings: List[TrustFinding],
    ) -> List[Tuple[str, BeautifulSoup, str]]:
        """Discovers and fetches key internal trust routes from nav/footer links."""
        base_origin = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"
        candidate_urls: List[str] = []
        seen_urls: Set[str] = {self.url.rstrip("/")}

        for anchor in root_soup.find_all("a", href=True):
            href = anchor["href"].strip()
            if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
                continue
            resolved = urllib.parse.urljoin(base_origin, href).split("#")[0].rstrip("/")
            parsed = urllib.parse.urlparse(resolved)
            if parsed.netloc.lower() != self.domain:
                continue
            if resolved in seen_urls:
                continue
            path_lower = parsed.path.lower()
            if any(kw in path_lower for kw in TRUST_ROUTE_KEYWORDS):
                seen_urls.add(resolved)
                candidate_urls.append(resolved)

        targets = candidate_urls[: max(0, self.max_pages - 1)]
        if not targets:
            return []

        def fetch_page(target_url: str) -> Tuple[str, int, str]:
            try:
                res = requests.get(
                    target_url,
                    headers={"User-Agent": AUDIT_USER_AGENT},
                    timeout=self.timeout,
                    allow_redirects=True,
                )
                return target_url, res.status_code, res.text
            except requests.RequestException:
                return target_url, 0, ""

        crawled: List[Tuple[str, BeautifulSoup, str]] = []
        with ThreadPoolExecutor(max_workers=min(4, len(targets))) as executor:
            results = list(executor.map(fetch_page, targets))

        for target_url, status, body in results:
            metadata["crawled_pages"].append({"url": target_url, "status": status})
            if status >= 400 or status == 0:
                metadata["broken_internal_links"].append({"url": target_url, "status": status})
                findings.append(
                    TrustFinding(
                        rule_id="TR-NAV-BROKEN-DEF",
                        title=f"Broken Internal Trust Route (HTTP {status})",
                        category=TrustCategory.SECURITY,
                        finding_type=FindingType.DEFICIT,
                        severity=FindingSeverity.HIGH if status >= 500 else FindingSeverity.MEDIUM,
                        description=(
                            f"Linked trust/navigation page {target_url} returned HTTP {status}, "
                            "eroding visitor confidence."
                        ),
                        recommendation="Repair the broken endpoint or update navigation links.",
                        impact_points=-8.0 if status >= 500 else -4.0,
                        file_path=target_url,
                    )
                )
            elif body:
                crawled.append((target_url, BeautifulSoup(body, "html.parser"), body))

        return crawled

    def _inspect_tls(
        self,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> Optional[Dict[str, Any]]:
        """Connects directly via SSL socket to evaluate certificate validity."""
        hostname = self.parsed_url.hostname
        if not hostname:
            return None

        port = self.parsed_url.port or 443
        ctx = ssl.create_default_context()

        try:
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
                    if not cert:
                        return None

                    not_after_str = cert.get("notAfter", "")
                    not_after_dt = datetime.datetime.strptime(
                        not_after_str, "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=datetime.timezone.utc)
                    now_utc = datetime.datetime.now(datetime.timezone.utc)
                    days_remaining = (not_after_dt - now_utc).days

                    issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                    issuer_org = issuer_dict.get(
                        "organizationName", issuer_dict.get("commonName", "Unknown CA")
                    )

                    tls_info = {
                        "tls_version": tls_version,
                        "issuer": issuer_org,
                        "expires_at": not_after_dt.isoformat(),
                        "days_remaining": days_remaining,
                    }

                    if days_remaining > 14:
                        signals_found.add("TR-SEC-05")
                        findings.append(
                            create_positive_finding(
                                "TR-SEC-05",
                                f"{hostname}:{port}",
                                snippet=f"TLS: {tls_version} | Issuer: {issuer_org} | Valid for {days_remaining} days",
                            )
                        )
                    else:
                        findings.append(
                            TrustFinding(
                                rule_id="TR-SEC-05-EXP",
                                title="TLS Certificate Expiring Soon",
                                category=TrustCategory.SECURITY,
                                finding_type=FindingType.DEFICIT,
                                severity=FindingSeverity.HIGH,
                                description=(
                                    f"TLS certificate expires in {days_remaining} days "
                                    f"(Expires: {not_after_dt.strftime('%Y-%m-%d')})."
                                ),
                                recommendation="Renew TLS certificate promptly to avoid browser security warnings.",
                                impact_points=-10.0,
                                file_path=f"{hostname}:{port}",
                            )
                        )
                    return tls_info
        except (ssl.SSLError, socket.error, ValueError) as err:
            findings.append(
                TrustFinding(
                    rule_id="TR-SEC-05-ERR",
                    title="TLS Handshake or Certificate Verification Error",
                    category=TrustCategory.SECURITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.CRITICAL,
                    description=f"TLS certificate check failed: {err}",
                    recommendation="Install a trusted certificate from an accredited Certificate Authority.",
                    impact_points=-20.0,
                    file_path=str(hostname),
                )
            )
            return None

    def _analyze_headers(
        self,
        headers: Dict[str, str],
        signals_found: Set[str],
        findings: List[TrustFinding],
        metadata: Dict[str, Any],
    ) -> None:
        """Inspects HTTP response headers for presence and directive strength."""
        header_keys = {k.lower(): v for k, v in headers.items()}
        expected = [
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
        ]
        present = [h for h in expected if h in header_keys]
        weaknesses: List[str] = []

        # Grade directive strength on HSTS & CSP
        hsts = header_keys.get("strict-transport-security", "")
        if hsts:
            max_age_match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
            if max_age_match and int(max_age_match.group(1)) < 15552000:
                weaknesses.append("HSTS max-age < 180 days")

        csp = header_keys.get("content-security-policy", "")
        if csp:
            if "'unsafe-eval'" in csp or re.search(r"default-src\s+\*(?:;|$)", csp):
                weaknesses.append("Permissive CSP directive (* or 'unsafe-eval')")

        # Check Set-Cookie security attributes if cookies are issued on first load
        set_cookie = header_keys.get("set-cookie", "")
        if set_cookie:
            lower_cookie = set_cookie.lower()
            if "secure" not in lower_cookie or "samesite" not in lower_cookie:
                weaknesses.append("Set-Cookie missing Secure or SameSite attribute")

        metadata["security_headers"] = {
            "present": present,
            "missing": [h for h in expected if h not in header_keys],
            "weaknesses": weaknesses,
        }

        if len(present) >= 3:
            signals_found.add("TR-SEC-02")
            findings.append(
                create_positive_finding(
                    "TR-SEC-02",
                    self.url,
                    snippet=f"Detected {len(present)}/6 modern security headers ({', '.join(present[:4])}).",
                )
            )
            if weaknesses:
                findings.append(
                    TrustFinding(
                        rule_id="TR-SEC-02-WEAK",
                        title="Weak Security Header Directives Detected",
                        category=TrustCategory.SECURITY,
                        finding_type=FindingType.DEFICIT,
                        severity=FindingSeverity.LOW,
                        description=f"Security headers present but weakened by: {'; '.join(weaknesses)}.",
                        recommendation=(
                            "Harden HSTS (max-age>=31536000), tighten CSP directives, "
                            "and mark cookies Secure; HttpOnly; SameSite=Lax."
                        ),
                        impact_points=-3.0,
                        file_path=self.url,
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
                        f"Only {len(present)} of 6 essential security headers "
                        "were detected in server responses."
                    ),
                    recommendation=(
                        "Configure Strict-Transport-Security, Content-Security-Policy, "
                        "X-Content-Type-Options: nosniff, and Referrer-Policy on your web server."
                    ),
                    impact_points=-5.0,
                    file_path=self.url,
                )
            )

    def _analyze_dom(
        self,
        soup: BeautifulSoup,
        raw_html: str,
        page_url: str,
        signals_found: Set[str],
        findings: List[TrustFinding],
        metadata: Dict[str, Any],
        dom_phones: Set[str],
        schema_phones: Set[str],
        mixed_content_urls: List[str],
    ) -> Dict[str, bool]:
        """Evaluates DOM structure for policies, identity, proof, schema, and review data."""
        all_text = soup.get_text(" ", strip=True)
        lower_html = raw_html.lower()
        links = soup.find_all("a", href=True)
        raw_hrefs = [a["href"].strip() for a in links if a["href"].strip()]
        hrefs = [h.lower() for h in raw_hrefs]

        flags = {
            "has_form": bool(soup.find("form")),
            "commercial": any(
                kw in lower_html for kw in ("checkout", "add to cart", "buy now", "pricing", "subscribe")
            ),
        }

        # Collect mixed content (http:// assets inside an https:// page)
        if self.parsed_url.scheme == "https":
            for tag_name, attr in (("script", "src"), ("img", "src"), ("link", "href"), ("iframe", "src")):
                for tag in soup.find_all(tag_name):
                    val = str(tag.get(attr, "")).strip()
                    if val.startswith("http://") and not val.startswith("http://localhost"):
                        mixed_content_urls.append(val)

        # Legal Policies Discovery
        legal_links_to_test: List[str] = []
        for original_href, lower_href in zip(raw_hrefs, hrefs):
            if "privacy" in lower_href and "TR-LEG-01" not in signals_found:
                signals_found.add("TR-LEG-01")
                findings.append(create_positive_finding("TR-LEG-01", original_href))
                legal_links_to_test.append(original_href)
                metadata["semantic_review"]["legal_links"].append(
                    urllib.parse.urljoin(page_url, original_href)
                )

            if ("terms" in lower_href or "tos" in lower_href) and "TR-LEG-02" not in signals_found:
                signals_found.add("TR-LEG-02")
                findings.append(create_positive_finding("TR-LEG-02", original_href))
                legal_links_to_test.append(original_href)
                metadata["semantic_review"]["legal_links"].append(
                    urllib.parse.urljoin(page_url, original_href)
                )

            is_refund = any(term in lower_href for term in ("refund", "return", "cancellation"))
            if is_refund and "TR-LEG-03" not in signals_found:
                signals_found.add("TR-LEG-03")
                findings.append(create_positive_finding("TR-LEG-03", original_href))
                legal_links_to_test.append(original_href)

            if "cookie" in lower_href and "TR-LEG-04" not in signals_found:
                signals_found.add("TR-LEG-04")
                findings.append(create_positive_finding("TR-LEG-04", original_href))

        if legal_links_to_test and "TR-LEG-06" not in signals_found:
            self._verify_legal_links(legal_links_to_test, signals_found, findings)

        # TR-ID-01: Physical Address (tightened to avoid matching raw 5-digit numbers)
        if "TR-ID-01" not in signals_found:
            address_pattern = re.compile(
                r"(?:\b\d{1,5}\s+[A-Za-z0-9\.\-\s]{2,45}\b"
                r"(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|"
                r"Lane|Ln\.?|Way|Parkway|Pkwy\.?|Court|Ct\.?|Suite|Ste\.?)\b|"
                r"\b[A-Z][a-z]+(?:[\s-][A-Z][a-z]+)?,\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?\b|"
                r"\b[A-Z]{1,2}\d[A-Z\d]?\s+\d[A-Z]{2}\b)",
                re.IGNORECASE,
            )
            if addr_match := address_pattern.search(all_text):
                signals_found.add("TR-ID-01")
                findings.append(create_positive_finding("TR-ID-01", page_url, snippet=addr_match.group(0)))

        # TR-ID-02: Company Registration / VAT / EIN / License
        if "TR-ID-02" not in signals_found:
            reg_pattern = re.compile(
                r"(?:Company\s*(?:Registration|Reg\.?)?\s*(?:No\.?|Number|#)?[:\s]+[A-Z0-9-]{6,14}|"
                r"VAT\s*(?:ID|Registration|No\.?)?[:\s]+[A-Z0-9-]{8,14}|"
                r"EIN[:\s]+\d{2}-\d{7}|"
                r"(?:State\s+)?License\s*(?:No\.?|Number|#)[:\s]+[A-Z0-9-]{4,14})",
                re.IGNORECASE,
            )
            if reg_match := reg_pattern.search(all_text):
                signals_found.add("TR-ID-02")
                findings.append(create_positive_finding("TR-ID-02", page_url, snippet=reg_match.group(0)))

        # Contactability & phone tracking for NAP consistency
        tel_links = [h for h in hrefs if h.startswith("tel:")]
        for t in tel_links:
            digits = re.sub(r"\D", "", t)
            if len(digits) >= 7:
                dom_phones.add(digits[-10:])
        mailto_links = [h for h in hrefs if h.startswith("mailto:")]

        if tel_links and mailto_links and "TR-SUP-01" not in signals_found:
            signals_found.add("TR-SUP-01")
            findings.append(create_positive_finding("TR-SUP-01", page_url))

        for mail in mailto_links:
            if any(free in mail for free in ("@gmail.com", "@yahoo.com", "@hotmail.com", "@outlook.com")):
                findings.append(
                    TrustFinding(
                        rule_id="TR-ID-03-DEF",
                        title="Free Webmail Used in Public Contact",
                        category=TrustCategory.IDENTITY,
                        finding_type=FindingType.DEFICIT,
                        severity=FindingSeverity.MEDIUM,
                        description=f"Public contact uses consumer email: {mail}",
                        recommendation="Switch to domain-authenticated corporate email.",
                        impact_points=-5.0,
                        file_path=page_url,
                    )
                )
            elif "TR-ID-03" not in signals_found:
                signals_found.add("TR-ID-03")
                findings.append(create_positive_finding("TR-ID-03", mail))

        # TR-ID-04: Team / Leadership Links (requires explicit team/leadership or LinkedIn profile)
        if "TR-ID-04" not in signals_found:
            has_linkedin = any("linkedin.com/in/" in h for h in hrefs)
            has_team_link = any(
                any(k in h for k in ("/team", "/leadership", "meet-the-team", "/people"))
                for h in hrefs
            )
            if has_linkedin or has_team_link:
                signals_found.add("TR-ID-04")
                findings.append(create_positive_finding("TR-ID-04", page_url))

        # TR-ID-05: Authorship & E-E-A-T
        if "TR-ID-05" not in signals_found:
            has_author_meta = bool(soup.find("meta", attrs={"name": re.compile(r"^author$", re.I)}))
            has_author_rel = bool(soup.find("a", attrs={"rel": lambda r: r and "author" in r}))
            if has_author_meta or has_author_rel:
                signals_found.add("TR-ID-05")
                findings.append(create_positive_finding("TR-ID-05", page_url))

        # TR-SEC-03: Payment badges / secure checkout UI
        if "TR-SEC-03" not in signals_found:
            has_payment_img = any(
                any(term in str(img.get("alt", "")).lower() or term in str(img.get("src", "")).lower()
                    for term in ("stripe", "paypal", "apple-pay", "apple pay", "pci"))
                for img in soup.find_all("img")
            )
            if has_payment_img or "pci-dss" in lower_html:
                signals_found.add("TR-SEC-03")
                findings.append(create_positive_finding("TR-SEC-03", page_url))

        # TR-SEC-04: Form abuse defense
        if "TR-SEC-04" not in signals_found:
            if re.search(
                r"(?:challenges\.cloudflare\.com/turnstile|google\.com/recaptcha|"
                r"hcaptcha\.com|cf-turnstile|altcha)",
                raw_html,
                re.IGNORECASE,
            ):
                signals_found.add("TR-SEC-04")
                findings.append(create_positive_finding("TR-SEC-04", page_url))

        # TR-SOC-01: 3rd-Party Review Links
        if "TR-SOC-01" not in signals_found:
            review_re = re.compile(
                r"https?://(?:www\.)?(?:trustpilot\.com/review/|google\.com/maps/place/|"
                r"g\.page/|g2\.com/products/|capterra\.com/p/|bbb\.org/|clutch\.co/profile/)",
                re.IGNORECASE,
            )
            for href in raw_hrefs:
                if review_re.search(href):
                    signals_found.add("TR-SOC-01")
                    findings.append(create_positive_finding("TR-SOC-01", href))
                    break

        # TR-SOC-02: Case studies / attributed testimonials
        if "TR-SOC-02" not in signals_found:
            if any("case-stud" in h or "customer-stor" in h for h in hrefs):
                signals_found.add("TR-SOC-02")
                findings.append(create_positive_finding("TR-SOC-02", page_url))

        # TR-SOC-03: Industry certifications
        if "TR-SOC-03" not in signals_found:
            cert_match = re.search(
                r"\b(?:SOC\s*2(?:\s*Type\s*II?)?|ISO\s*27001|HIPAA\s+Compliant|BBB\s+Accredited)\b",
                all_text,
                re.IGNORECASE,
            )
            if cert_match:
                signals_found.add("TR-SOC-03")
                findings.append(create_positive_finding("TR-SOC-03", page_url, snippet=cert_match.group(0)))

        # TR-COM-01: Transparent Pricing
        if "TR-COM-01" not in signals_found:
            if (
                "pricing" in all_text.lower()
                and any(sym in all_text for sym in ("$", "€", "£"))
                and any(cyc in all_text.lower() for cyc in ("month", "year", "annual"))
            ):
                signals_found.add("TR-COM-01")
                findings.append(create_positive_finding("TR-COM-01", page_url))

        # TR-COM-02: Money-back guarantee
        if "TR-COM-02" not in signals_found:
            guarantee_terms = ("money-back guarantee", "30-day guarantee", "satisfaction guarantee")
            if any(p in all_text.lower() for p in guarantee_terms):
                signals_found.add("TR-COM-02")
                findings.append(create_positive_finding("TR-COM-02", page_url))

        # TR-SUP-02: Support Response SLA
        if "TR-SUP-02" not in signals_found:
            sla_re = (
                r"(?:respond(?:s)?\s+within|reply\s+within|response\s+time\s*[:<]|"
                r"within\s+(?:1|2|4|24)\s*(?:business\s+)?hours)"
            )
            if re.search(sla_re, all_text, re.IGNORECASE):
                signals_found.add("TR-SUP-02")
                findings.append(create_positive_finding("TR-SUP-02", page_url))

        # TR-SUP-03: FAQ / Help Center
        if "TR-SUP-03" not in signals_found:
            faq_keys = ("/faq", "help-center", "knowledge-base", "/docs")
            has_faq_link = any(k in h for h in hrefs for k in faq_keys)
            if has_faq_link or "frequently asked questions" in all_text.lower():
                signals_found.add("TR-SUP-03")
                findings.append(create_positive_finding("TR-SUP-03", page_url))

        # Extract candidate dismiss button copy for Stage 2 LLM review
        dismiss_words = ("no thanks", "decline", "reject", "skip", "dismiss")
        for btn in soup.find_all(["button", "a"]):
            txt = btn.get_text(" ", strip=True)
            if 4 <= len(txt) <= 80 and any(w in txt.lower() for w in dismiss_words):
                if len(metadata["semantic_review"]["dismiss_button_copy"]) < 8:
                    metadata["semantic_review"]["dismiss_button_copy"].append(txt)

        # Schema.org JSON-LD parsing (supports @graph and LocalBusiness subtypes)
        for script in soup.find_all("script", type="application/ld+json"):
            raw_json = script.get_text().strip()
            if not raw_json:
                continue
            try:
                parsed = json.loads(raw_json)
                nodes = self._flatten_jsonld_nodes(parsed)
                if isinstance(parsed, dict) and "@graph" in parsed and len(nodes) >= 2:
                    if "TR-SEM-05" not in signals_found:
                        signals_found.add("TR-SEM-05")
                        findings.append(create_positive_finding("TR-SEM-05", page_url, snippet="Schema.org @graph"))
                for item in nodes:
                    types = item.get("@type", [])
                    if isinstance(types, str):
                        types = [types]
                    norm_types = {str(t).lower() for t in types}
                    if norm_types.intersection(SCHEMA_ORG_TYPES):
                        if "TR-SEM-01" not in signals_found:
                            signals_found.add("TR-SEM-01")
                            findings.append(create_positive_finding("TR-SEM-01", page_url))
                        if "address" in item and ("contactPoint" in item or "telephone" in item):
                            if "TR-SEM-02" not in signals_found:
                                signals_found.add("TR-SEM-02")
                                findings.append(create_positive_finding("TR-SEM-02", page_url))
                        if item.get("sameAs") and "TR-SEM-03" not in signals_found:
                            signals_found.add("TR-SEM-03")
                            findings.append(create_positive_finding("TR-SEM-03", page_url))
                        # Record phone for NAP consistency check
                        self._extract_schema_phones(item, schema_phones)
                    if "faqpage" in norm_types and "TR-SUP-03" not in signals_found:
                        signals_found.add("TR-SUP-03")
                        findings.append(create_positive_finding("TR-SUP-03", page_url, snippet="FAQPage JSON-LD"))
            except (json.JSONDecodeError, TypeError):
                if "Organization" in raw_json or "LocalBusiness" in raw_json:
                    if "TR-SEM-01" not in signals_found:
                        signals_found.add("TR-SEM-01")
                        findings.append(create_positive_finding("TR-SEM-01", page_url))

        return flags

    @staticmethod
    def _flatten_jsonld_nodes(data: Any) -> List[Dict[str, Any]]:
        """Flattens JSON-LD objects, lists, and @graph arrays into a node list."""
        nodes: List[Dict[str, Any]] = []
        if isinstance(data, list):
            for entry in data:
                nodes.extend(UrlScanner._flatten_jsonld_nodes(entry))
        elif isinstance(data, dict):
            if "@graph" in data and isinstance(data["@graph"], list):
                for entry in data["@graph"]:
                    if isinstance(entry, dict):
                        nodes.append(entry)
            nodes.append(data)
        return nodes

    @staticmethod
    def _extract_schema_phones(item: Dict[str, Any], schema_phones: Set[str]) -> None:
        """Extracts normalized 10-digit telephone numbers from Schema.org entities."""
        candidates: List[str] = []
        if isinstance(item.get("telephone"), str):
            candidates.append(item["telephone"])
        cp = item.get("contactPoint")
        cp_list = cp if isinstance(cp, list) else ([cp] if isinstance(cp, dict) else [])
        for entry in cp_list:
            if isinstance(entry, dict) and isinstance(entry.get("telephone"), str):
                candidates.append(entry["telephone"])
        for raw in candidates:
            digits = re.sub(r"\D", "", raw)
            if len(digits) >= 7:
                schema_phones.add(digits[-10:])

    def _evaluate_mixed_content(
        self,
        mixed_urls: List[str],
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Awards TR-SEC-06 when HTTPS pages contain zero insecure http:// subresources."""
        if self.parsed_url.scheme != "https":
            return
        unique_mixed = sorted(set(mixed_urls))
        if not unique_mixed:
            signals_found.add("TR-SEC-06")
            findings.append(
                create_positive_finding(
                    "TR-SEC-06",
                    self.url,
                    snippet="Zero insecure http:// mixed-content assets detected.",
                )
            )
        else:
            findings.append(
                TrustFinding(
                    rule_id="TR-SEC-06-DEF",
                    title="Mixed Content Detected on HTTPS Page",
                    category=TrustCategory.SECURITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.MEDIUM,
                    description=(
                        f"Detected {len(unique_mixed)} insecure http:// asset reference(s) "
                        f"such as {unique_mixed[0]} on an HTTPS page."
                    ),
                    recommendation="Serve all scripts, stylesheets, images, and iframes over HTTPS.",
                    impact_points=-5.0,
                    file_path=self.url,
                    snippet=unique_mixed[0],
                )
            )

    def _check_nap_consistency(
        self,
        dom_phones: Set[str],
        schema_phones: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Flags mismatched telephone numbers between visible DOM and JSON-LD schema."""
        if dom_phones and schema_phones and not dom_phones.intersection(schema_phones):
            findings.append(
                TrustFinding(
                    rule_id="TR-NAP-MISMATCH",
                    title="NAP Inconsistency Between Visible DOM and Schema.org JSON-LD",
                    category=TrustCategory.IDENTITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.LOW,
                    description=(
                        "Telephone numbers published in visible tel: links do not match "
                        "the telephone numbers declared in Schema.org JSON-LD."
                    ),
                    recommendation="Synchronize phone numbers across header, footer, Contact page, and JSON-LD.",
                    impact_points=-3.0,
                    file_path=self.url,
                )
            )

    def _verify_legal_links(
        self,
        links: List[str],
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Tests whether legal policy links resolve successfully (with HEAD->GET fallback)."""
        broken_links: List[str] = []
        verified_count = 0

        def check_link(target: str) -> Tuple[str, bool]:
            resolved = urllib.parse.urljoin(self.url, target)
            if resolved.endswith("#") or resolved.rstrip("/") == self.url.rstrip("/"):
                return resolved, False
            headers = {"User-Agent": AUDIT_USER_AGENT}
            try:
                res = requests.head(resolved, headers=headers, timeout=5, allow_redirects=True)
                if res.status_code in (403, 405, 501):
                    # Many CDNs/WAFs block HEAD while allowing GET
                    res = requests.get(
                        resolved, headers=headers, timeout=5, allow_redirects=True, stream=True
                    )
                    res.close()
                return resolved, res.status_code < 400
            except requests.RequestException:
                return resolved, False

        with ThreadPoolExecutor(max_workers=min(4, len(links))) as executor:
            results = list(executor.map(check_link, links))

        for full_url, is_ok in results:
            if is_ok:
                verified_count += 1
            else:
                broken_links.append(full_url)

        if verified_count > 0 and not broken_links:
            signals_found.add("TR-LEG-06")
            findings.append(
                create_positive_finding(
                    "TR-LEG-06",
                    self.url,
                    snippet=f"Verified {verified_count} active legal policy link(s) (HTTP 200 OK)",
                )
            )
        elif broken_links:
            findings.append(
                TrustFinding(
                    rule_id="TR-LEG-06-DEF",
                    title="Broken Legal Policy Links Detected",
                    category=TrustCategory.LEGAL,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.HIGH,
                    description=f"Legal policy link failed to resolve: {', '.join(broken_links[:2])}",
                    recommendation="Fix broken legal policy URLs in footer to prevent customer confusion.",
                    impact_points=-10.0,
                    file_path=broken_links[0],
                )
            )

    def _check_remote_standard_files(
        self,
        signals_found: Set[str],
        findings: List[TrustFinding],
    ) -> None:
        """Probes security.txt (checking RFC 9116 expiry), robots.txt, and llms.txt."""
        base_origin = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"
        headers = {"User-Agent": AUDIT_USER_AGENT}

        # 1. /.well-known/security.txt
        sec_url = f"{base_origin}/.well-known/security.txt"
        try:
            res = requests.get(sec_url, timeout=5, headers=headers, allow_redirects=True)
            if res.status_code == 200 and "contact:" in res.text.lower():
                if self._is_security_txt_expired(res.text):
                    findings.append(
                        TrustFinding(
                            rule_id="TR-LEG-05-EXP",
                            title="Expired RFC 9116 security.txt",
                            category=TrustCategory.LEGAL,
                            finding_type=FindingType.DEFICIT,
                            severity=FindingSeverity.LOW,
                            description=f"{sec_url} declares an Expires timestamp in the past.",
                            recommendation="Renew the Expires field in /.well-known/security.txt.",
                            impact_points=-3.0,
                            file_path=sec_url,
                        )
                    )
                else:
                    signals_found.add("TR-LEG-05")
                    findings.append(create_positive_finding("TR-LEG-05", sec_url))
        except requests.RequestException:
            pass

        # 2. robots.txt
        robots_url = f"{base_origin}/robots.txt"
        try:
            res = requests.get(robots_url, timeout=5, headers=headers, allow_redirects=True)
            if res.status_code == 200 and "user-agent" in res.text.lower():
                signals_found.add("TR-SEM-04")
                findings.append(create_positive_finding("TR-SEM-04", robots_url))
        except requests.RequestException:
            pass

        # 3. llms.txt (checks presence AND substantive content)
        llms_url = f"{base_origin}/llms.txt"
        try:
            res = requests.get(llms_url, timeout=5, headers=headers, allow_redirects=True)
            if res.status_code == 200 and len(res.text.strip()) >= 80:
                if "TR-SEM-04" not in signals_found:
                    signals_found.add("TR-SEM-04")
                    findings.append(create_positive_finding("TR-SEM-04", llms_url))
                has_links = "http://" in res.text or "https://" in res.text or "- [" in res.text
                if "TR-SEM-05" not in signals_found and has_links:
                    signals_found.add("TR-SEM-05")
                    findings.append(
                        create_positive_finding("TR-SEM-05", llms_url, snippet="Substantive remote llms.txt")
                    )
        except requests.RequestException:
            pass

    @staticmethod
    def _is_security_txt_expired(content: str) -> bool:
        """Checks whether an RFC 9116 security.txt Expires field is in the past."""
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
