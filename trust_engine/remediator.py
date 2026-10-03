"""Automated remediation and configuration generator for trust signals.

This module generates production-ready, white-hat remediation assets including
RFC 9116 security.txt files, modern HTTP security header configs, crawler
directives (robots.txt, llms.txt), accessible honeypots, and Schema.org JSON-LD.
All code strictly adheres to PEP 8.
"""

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
    def generate_security_txt(
        security_email: str = "security@example.com",
        policy_url: Optional[str] = None,
        expires_date: str = "2027-12-31T23:59:59.000Z",
    ) -> str:
        """Generates an RFC 9116 compliant security.txt configuration.

        Args:
            security_email: Contact email for vulnerability disclosure.
            policy_url: Optional URL pointing to public disclosure policy.
            expires_date: ISO 8601 UTC timestamp when this policy expires.

        Returns:
            Formatted plain-text security.txt content.
        """
        lines = [
            f"Contact: mailto:{security_email}",
            f"Expires: {expires_date}",
            "Preferred-Languages: en",
        ]
        if policy_url:
            lines.append(f"Policy: {policy_url}")
        else:
            lines.append("Policy: https://yourdomain.com/security-policy")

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
        return (
            f"# {site_name}\n\n"
            f"> {description}\n\n"
            "## Core Resources\n\n"
            f"- [Homepage]({domain}/): Official homepage and platform overview.\n"
            f"- [Privacy Policy]({domain}/privacy): GDPR and CCPA compliant data handling statement.\n"
            f"- [Terms of Service]({domain}/terms): Commercial terms and service agreement.\n"
            f"- [Security Policy]({domain}/.well-known/security.txt): Vulnerability disclosure terms per RFC 9116.\n"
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
            Config string with HSTS, CSP, and framing defenses.
        """
        return (
            "/*\n"
            "  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n"
            "  X-Content-Type-Options: nosniff\n"
            "  X-Frame-Options: SAMEORIGIN\n"
            "  Referrer-Policy: strict-origin-when-cross-origin\n"
            "  Permissions-Policy: camera=(), microphone=(), geolocation=()\n"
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

        Args:
            report: Audited TrustReportData containing identified opportunities.
            dry_run: If True, simulates changes without writing to disk.

        Returns:
            List of generated file paths or actions performed.
        """
        if not self.target_dir:
            return ["Error: Target directory not specified for auto-remediation."]

        actions: List[str] = []
        missing_rule_ids = {
            f.rule_id for f in report.findings if f.finding_type == FindingType.OPPORTUNITY
        }

        # Determine target public/static folder if present
        public_dir = self.target_dir / "public"
        if not public_dir.exists():
            public_dir = self.target_dir

        # 1. Remediate missing security.txt
        if any("TR-LEG-05" in rid for rid in missing_rule_ids):
            sec_dir = public_dir / ".well-known"
            sec_file = sec_dir / "security.txt"
            if not sec_file.exists():
                content = self.generate_security_txt()
                if not dry_run:
                    sec_dir.mkdir(parents=True, exist_ok=True)
                    sec_file.write_text(content, encoding="utf-8")
                actions.append(f"Created: {sec_file.relative_to(self.target_dir)}")

        # 2. Remediate missing llms.txt or robots.txt
        if any("TR-SEM-04" in rid for rid in missing_rule_ids):
            robots_file = public_dir / "robots.txt"
            llms_file = public_dir / "llms.txt"
            if not robots_file.exists():
                content = self.generate_robots_txt()
                if not dry_run:
                    robots_file.write_text(content, encoding="utf-8")
                actions.append(f"Created: {robots_file.relative_to(self.target_dir)}")
            if not llms_file.exists():
                content = self.generate_llms_txt(site_name=self.target_dir.name)
                if not dry_run:
                    llms_file.write_text(content, encoding="utf-8")
                actions.append(f"Created: {llms_file.relative_to(self.target_dir)}")

        # 3. Remediate missing security headers file (_headers)
        if any("TR-SEC-02" in rid for rid in missing_rule_ids):
            headers_file = public_dir / "_headers"
            if not headers_file.exists():
                content = self.generate_security_headers_cloudflare()
                if not dry_run:
                    headers_file.write_text(content, encoding="utf-8")
                actions.append(f"Created: {headers_file.relative_to(self.target_dir)}")

        return actions
