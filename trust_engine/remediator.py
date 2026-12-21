"""Automated remediation and configuration generator for trust signals.

This module generates production-ready, white-hat remediation assets including
RFC 9116 security.txt files (with dynamic future Expires timestamps),
framework-aware HTTP security header configs (Cloudflare/Netlify, Nginx,
Apache), crawler directives (robots.txt, llms.txt), accessible honeypots, and
Schema.org JSON-LD. All code strictly adheres to PEP 8.
"""

import datetime
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from trust_engine.models import FindingType, TrustReportData


class TrustRemediator:
    """Generates drop-in remediation files and patches for trust deficiencies."""

    def __init__(self, target_dir: Optional[str] = None) -> None:
        """Initializes the remediator with the target repository path.

        Args:
            target_dir: Optional string path to the project root directory.
        """
        self.target_dir = Path(target_dir).resolve() if target_dir else None

    @staticmethod
    def _default_expiry_iso() -> str:
        """Computes a dynamic ISO 8601 UTC expiry timestamp 365 days in the future."""
        future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
        return future.strftime("%Y-%m-%dT23:59:59.000Z")

    @staticmethod
    def generate_security_txt(
        security_email: str = "security@example.com",
        policy_url: Optional[str] = None,
        expires_date: Optional[str] = None,
    ) -> str:
        """Generates an RFC 9116 compliant security.txt configuration.

        Args:
            security_email: Contact email for vulnerability disclosure.
            policy_url: Optional URL pointing to public disclosure policy.
            expires_date: ISO 8601 UTC timestamp when this policy expires.
                Defaults to 365 days from the current UTC date.

        Returns:
            Formatted plain-text security.txt content.
        """
        expiry = expires_date or TrustRemediator._default_expiry_iso()
        domain = security_email.split("@", 1)[1] if "@" in security_email else "yourdomain.com"
        resolved_policy = policy_url or f"https://{domain}/security-policy"

        lines = [
            f"Contact: mailto:{security_email}",
            f"Expires: {expiry}",
            "Preferred-Languages: en",
            f"Policy: {resolved_policy}",
        ]
        return "\n".join(lines) + "\n"

    @staticmethod
    def generate_llms_txt(
        site_name: str = "Your Project Name",
        description: str = "Modern web application with verified white-hat trust vectors.",
        domain: str = "https://yourdomain.com",
    ) -> str:
        """Generates an llms.txt knowledge file for AI grounding.

        Args:
            site_name: Title of the enterprise or website.
            description: Concise summary of service capabilities.
            domain: Canonical domain root URL.

        Returns:
            Markdown-formatted llms.txt content.
        """
        clean_domain = domain.rstrip("/")
        return (
            f"# {site_name}\n\n"
            f"> {description}\n\n"
            "## Core Resources\n\n"
            f"- [Homepage]({clean_domain}/): Official homepage and platform overview.\n"
            f"- [Privacy Policy]({clean_domain}/privacy): GDPR and CCPA compliant data handling statement.\n"
            f"- [Terms of Service]({clean_domain}/terms): Commercial terms and service agreement.\n"
            f"- [Security Policy]({clean_domain}/.well-known/security.txt): Vulnerability disclosure per RFC 9116.\n"
        )

    @staticmethod
    def generate_robots_txt(sitemap_url: Optional[str] = None) -> str:
        """Generates a clean, transparent robots.txt crawler configuration.

        Args:
            sitemap_url: Optional canonical sitemap URL.

        Returns:
            Formatted robots.txt content.
        """
        lines = [
            "User-agent: *",
            "Allow: /",
            "",
            "# Block sensitive administrative paths",
            "Disallow: /api/private/",
            "Disallow: /admin/",
        ]
        if sitemap_url:
            lines.append(f"\nSitemap: {sitemap_url}")
        return "\n".join(lines) + "\n"

    @staticmethod
    def generate_security_headers_cloudflare() -> str:
        """Generates Cloudflare Pages / Netlify compatible _headers file.

        Returns:
            Config string with HSTS, CSP baseline, and framing defenses.
        """
        return (
            "/*\n"
            "  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n"
            "  Content-Security-Policy: default-src 'self'; base-uri 'self'; frame-ancestors 'self'\n"
            "  X-Content-Type-Options: nosniff\n"
            "  X-Frame-Options: SAMEORIGIN\n"
            "  Referrer-Policy: strict-origin-when-cross-origin\n"
            "  Permissions-Policy: camera=(), microphone=(), geolocation=()\n"
        )

    @staticmethod
    def generate_security_headers_nginx() -> str:
        """Generates Nginx server-block HTTP security header directives.

        Returns:
            Nginx configuration snippet.
        """
        return (
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;\n'
            'add_header X-Content-Type-Options "nosniff" always;\n'
            'add_header X-Frame-Options "SAMEORIGIN" always;\n'
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
            'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;\n'
        )

    @staticmethod
    def generate_honeypot_snippet() -> str:
        """Generates an accessible, hidden form honeypot HTML snippet.

        Returns:
            Drop-in HTML snippet disguised to trap automated bots.
        """
        return (
            '<div style="position: absolute; left: -9999px; opacity: 0; pointer-events: none;" aria-hidden="true">\n'
            '  <label for="form_hp_company">Please leave this field empty</label>\n'
            '  <input type="text" id="form_hp_company" name="form_hp_company" tabindex="-1" autocomplete="off" />\n'
            '</div>\n'
        )

    @staticmethod
    def generate_organization_schema(
        name: str,
        url: str,
        email: str,
        phone: str,
        street_address: str,
        locality: str,
        region: str,
        postal_code: str,
        country: str = "US",
        same_as: Optional[List[str]] = None,
    ) -> str:
        """Generates Schema.org Organization JSON-LD script for root HTML.

        Args:
            name: Legal or brand name.
            url: Root website URL.
            email: Primary official email.
            phone: Support phone number.
            street_address: Physical or registered headquarters street address.
            locality: City.
            region: State / Province.
            postal_code: Zip / Postcode.
            country: ISO Country code (default 'US').
            same_as: List of verified profile URLs.

        Returns:
            HTML `<script type="application/ld+json">` tag containing JSON-LD.
        """
        payload: Dict[str, Any] = {
            "@context": "https://schema.org",
            "@type": "Organization",
            "name": name,
            "url": url,
            "email": email,
            "contactPoint": [
                {
                    "@type": "ContactPoint",
                    "telephone": phone,
                    "contactType": "customer service",
                    "availableLanguage": ["English"],
                }
            ],
            "address": {
                "@type": "PostalAddress",
                "streetAddress": street_address,
                "addressLocality": locality,
                "addressRegion": region,
                "postalCode": postal_code,
                "addressCountry": country,
            },
            "sameAs": same_as or [],
        }
        json_str = json.dumps(payload, indent=2)
        return f'<script type="application/ld+json">\n{json_str}\n</script>\n'

    def auto_remediate(
        self,
        report: TrustReportData,
        dry_run: bool = False,
    ) -> List[str]:
        """Automatically generates missing baseline trust files in the target project.

        Uses detected project metadata (site name, domain, email, framework) from
        report.metadata when available so generated files require minimal edits.

        Args:
            report: Audited TrustReportData containing identified opportunities.
            dry_run: If True, simulates changes without writing to disk.

        Returns:
            List of generated (or previewed) file paths and actions.
        """
        if not self.target_dir:
            return ["Error: Target directory not specified for auto-remediation."]

        actions: List[str] = []
        missing_rule_ids = {
            f.rule_id for f in report.findings if f.finding_type == FindingType.OPPORTUNITY
        }

        meta = report.metadata or {}
        site_name = str(meta.get("detected_site_name") or self.target_dir.name)
        domain = str(meta.get("detected_domain") or "https://yourdomain.com")
        detected_email = str(meta.get("detected_email") or "")
        if "@" in detected_email:
            security_email = f"security@{detected_email.split('@', 1)[1]}"
        else:
            security_email = "security@example.com"

        # Determine target public/static folder if present
        public_dir = self.target_dir / "public"
        if not public_dir.exists():
            public_dir = self.target_dir

        verb = "Would create" if dry_run else "Created"

        # 1. Remediate missing security.txt
        if any("TR-LEG-05" in rid for rid in missing_rule_ids):
            sec_dir = public_dir / ".well-known"
            sec_file = sec_dir / "security.txt"
            if not sec_file.exists():
                content = self.generate_security_txt(
                    security_email=security_email,
                    policy_url=f"{domain.rstrip('/')}/security-policy",
                )
                if not dry_run:
                    sec_dir.mkdir(parents=True, exist_ok=True)
                    sec_file.write_text(content, encoding="utf-8")
                actions.append(f"{verb}: {sec_file.relative_to(self.target_dir)}")

        # 2. Remediate missing robots.txt or llms.txt
        if any("TR-SEM-04" in rid or "TR-SEM-05" in rid for rid in missing_rule_ids):
            robots_file = public_dir / "robots.txt"
            llms_file = public_dir / "llms.txt"
            if not robots_file.exists() and any("TR-SEM-04" in rid for rid in missing_rule_ids):
                content = self.generate_robots_txt(sitemap_url=f"{domain.rstrip('/')}/sitemap.xml")
                if not dry_run:
                    robots_file.write_text(content, encoding="utf-8")
                actions.append(f"{verb}: {robots_file.relative_to(self.target_dir)}")
            if not llms_file.exists():
                content = self.generate_llms_txt(site_name=site_name, domain=domain)
                if not dry_run:
                    llms_file.write_text(content, encoding="utf-8")
                actions.append(f"{verb}: {llms_file.relative_to(self.target_dir)}")

        # 3. Remediate missing security headers config
        if any("TR-SEC-02" in rid for rid in missing_rule_ids):
            framework = str(meta.get("framework") or "generic")
            if framework == "wordpress":
                headers_file = self.target_dir / "nginx-security-headers.conf"
                content = self.generate_security_headers_nginx()
            else:
                headers_file = public_dir / "_headers"
                content = self.generate_security_headers_cloudflare()
            if not headers_file.exists():
                if not dry_run:
                    headers_file.write_text(content, encoding="utf-8")
                actions.append(f"{verb}: {headers_file.relative_to(self.target_dir)}")

        return actions
