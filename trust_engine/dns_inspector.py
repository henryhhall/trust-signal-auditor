"""DNS email authentication (SPF/DMARC/CAA) and RDAP domain-age inspector.

Uses standard HTTPS DNS-over-HTTPS (DoH) endpoints (Cloudflare with Google
fallback) and public RDAP lookup so no native C libraries or extra packages
are required. Failures degrade gracefully for offline/firewalled environments.
All code strictly adheres to PEP 8.
"""

import datetime
import re
from typing import Any, Dict, List, Optional, Tuple

import requests

from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustCategory,
    TrustFinding,
)
from trust_engine.scoring import create_positive_finding

DOH_ENDPOINTS: Tuple[str, ...] = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)


class DnsTrustInspector:
    """Evaluates domain-level trust signals via DNS TXT/CAA and RDAP metadata."""

    def __init__(self, timeout: int = 5) -> None:
        """Initializes the DNS and RDAP inspector.

        Args:
            timeout: Per-request HTTP timeout in seconds.
        """
        self.timeout = timeout

    @staticmethod
    def extract_registrable_domain(hostname: str) -> str:
        """Normalizes a hostname to a likely root domain by stripping www/subdomains.

        Handles common two-part public suffixes (e.g. co.uk, com.au).

        Args:
            hostname: Raw hostname such as 'www.example.com'.

        Returns:
            Normalized domain string such as 'example.com'.
        """
        clean = hostname.lower().strip().rstrip(".")
        if ":" in clean:
            clean = clean.split(":", 1)[0]
        parts = [p for p in clean.split(".") if p]
        if len(parts) <= 2:
            return clean

        two_part_tlds = {
            "co.uk",
            "org.uk",
            "gov.uk",
            "ac.uk",
            "com.au",
            "net.au",
            "org.au",
            "co.nz",
            "co.jp",
            "com.br",
            "co.in",
        }
        if ".".join(parts[-2:]) in two_part_tlds and len(parts) >= 3:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])

    def _query_doh(self, name: str, record_type: str) -> List[str]:
        """Queries DNS-over-HTTPS for records of the given type.

        Args:
            name: DNS name to query (e.g., '_dmarc.example.com').
            record_type: DNS record type ('TXT' or 'CAA').

        Returns:
            List of string record data values, or empty list on failure.
        """
        headers = {"Accept": "application/dns-json"}
        params = {"name": name, "type": record_type}

        for endpoint in DOH_ENDPOINTS:
            try:
                resp = requests.get(
                    endpoint,
                    params=params,
                    headers=headers,
                    timeout=self.timeout,
                )
                if resp.status_code != 200:
                    continue
                payload = resp.json()
                answers = payload.get("Answer") or []
                values: List[str] = []
                for ans in answers:
                    data = str(ans.get("data", "")).strip()
                    # Strip wrapping quotes returned by DNS TXT responses
                    cleaned = data.strip('"').replace('" "', "")
                    if cleaned:
                        values.append(cleaned)
                return values
            except (requests.RequestException, ValueError, KeyError):
                continue
        return []

    def _lookup_domain_age_days(self, domain: str) -> Optional[int]:
        """Queries public RDAP for domain registration date and returns age in days.

        Args:
            domain: Registrable domain name.

        Returns:
            Integer age in days if determinable, otherwise None.
        """
        try:
            resp = requests.get(
                f"https://rdap.org/domain/{domain}",
                headers={"Accept": "application/rdap+json"},
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                return None
            payload = resp.json()
            for event in payload.get("events", []):
                if str(event.get("eventAction", "")).lower() == "registration":
                    raw_date = str(event.get("eventDate", "")).strip()
                    if not raw_date:
                        continue
                    normalized = raw_date.replace("Z", "+00:00")
                    reg_dt = datetime.datetime.fromisoformat(normalized)
                    if reg_dt.tzinfo is None:
                        reg_dt = reg_dt.replace(tzinfo=datetime.timezone.utc)
                    now = datetime.datetime.now(datetime.timezone.utc)
                    return max(0, (now - reg_dt).days)
        except (requests.RequestException, ValueError, KeyError):
            return None
        return None

    def inspect(
        self,
        hostname: str,
        check_rdap: bool = True,
    ) -> Tuple[Dict[str, Any], List[TrustFinding], bool]:
        """Performs SPF, DMARC, CAA, and optional RDAP age checks for a hostname.

        Args:
            hostname: Target website hostname.
            check_rdap: Whether to perform RDAP registration age lookup.

        Returns:
            Tuple of (metadata_dict, findings_list, spf_dmarc_verified_bool).
        """
        domain = self.extract_registrable_domain(hostname)
        findings: List[TrustFinding] = []

        txt_records = self._query_doh(domain, "TXT")
        dmarc_records = self._query_doh(f"_dmarc.{domain}", "TXT")
        caa_records = self._query_doh(domain, "CAA")

        spf_record = next((r for r in txt_records if "v=spf1" in r.lower()), None)
        dmarc_record = next((r for r in dmarc_records if "v=dmarc1" in r.lower()), None)

        dmarc_policy: Optional[str] = None
        if dmarc_record:
            policy_match = re.search(r"\bp=(none|quarantine|reject)\b", dmarc_record, re.IGNORECASE)
            if policy_match:
                dmarc_policy = policy_match.group(1).lower()

        domain_age_days: Optional[int] = None
        if check_rdap:
            domain_age_days = self._lookup_domain_age_days(domain)

        dns_meta: Dict[str, Any] = {
            "domain": domain,
            "has_spf": spf_record is not None,
            "has_dmarc": dmarc_record is not None,
            "dmarc_policy": dmarc_policy,
            "has_caa": len(caa_records) > 0,
            "domain_age_days": domain_age_days,
        }

        verified_email_auth = False
        if spf_record and dmarc_record:
            verified_email_auth = True
            policy_label = dmarc_policy or "configured"
            findings.append(
                create_positive_finding(
                    "TR-ID-06",
                    f"dns://{domain}",
                    snippet=f"SPF present | DMARC policy: p={policy_label} | CAA: {'yes' if caa_records else 'no'}",
                )
            )
            if dmarc_policy == "none":
                findings.append(
                    TrustFinding(
                        rule_id="TR-ID-06-WEAK",
                        title="DMARC Policy Set to Monitor-Only (p=none)",
                        category=TrustCategory.IDENTITY,
                        finding_type=FindingType.DEFICIT,
                        severity=FindingSeverity.LOW,
                        description=(
                            f"Domain {domain} publishes a DMARC record with p=none, "
                            "which monitors spoofing attempts without blocking fraudulent emails."
                        ),
                        recommendation=(
                            "Transition _dmarc TXT policy from p=none to p=quarantine "
                            "or p=reject after verifying legitimate mail senders."
                        ),
                        impact_points=-3.0,
                        file_path=f"dns://_dmarc.{domain}",
                    )
                )
        elif spf_record or dmarc_record:
            missing = "DMARC" if spf_record else "SPF"
            findings.append(
                TrustFinding(
                    rule_id="TR-ID-06-DEF",
                    title=f"Incomplete DNS Email Authentication (Missing {missing})",
                    category=TrustCategory.IDENTITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.MEDIUM,
                    description=(
                        f"Domain {domain} lacks a {missing} TXT record, leaving "
                        "customers exposed to brand impersonation emails."
                    ),
                    recommendation=(
                        f"Publish a valid {missing} record alongside your existing email "
                        "authentication policy to enforce sender legitimacy."
                    ),
                    impact_points=-5.0,
                    file_path=f"dns://{domain}",
                )
            )

        # Flag very newly registered domains (< 90 days) as an elevated trust risk
        if domain_age_days is not None and domain_age_days < 90:
            findings.append(
                TrustFinding(
                    rule_id="TR-ID-AGE-DEF",
                    title="Newly Registered Domain (< 90 Days Old)",
                    category=TrustCategory.IDENTITY,
                    finding_type=FindingType.DEFICIT,
                    severity=FindingSeverity.MEDIUM,
                    description=(
                        f"RDAP records indicate {domain} was registered only "
                        f"{domain_age_days} day(s) ago. New commercial domains require "
                        "extra verifiable identity and third-party proof."
                    ),
                    recommendation=(
                        "Compensate for domain youth with transparent legal entity "
                        "disclosures, physical address, and verifiable third-party profiles."
                    ),
                    impact_points=-5.0,
                    file_path=f"rdap://{domain}",
                )
            )

        return dns_meta, findings, verified_email_auth
