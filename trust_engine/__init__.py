"""Trust Engine package for scanning websites and codebases for trust signals.

This package provides static and dynamic analysis tools to evaluate website
trust, compliance, security headers, DNS authentication, and white-hat
credibility signals while detecting deceptive dark patterns and fabricated proof.
"""

from trust_engine.code_scanner import CodebaseScanner
from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.dns_inspector import DnsTrustInspector
from trust_engine.heuristics import ANTI_PATTERNS, ARCHETYPE_WEIGHTS, TRUST_RULES
from trust_engine.models import (
    AuditDiff,
    FindingSeverity,
    FindingType,
    RuleScope,
    TrustArchetype,
    TrustCategory,
    TrustFinding,
    TrustReportData,
    TrustScore,
)
from trust_engine.remediator import TrustRemediator
from trust_engine.report_generator import TrustReportGenerator
from trust_engine.scoring import compare_with_baseline, compute_trust_score
from trust_engine.url_scanner import UrlScanner

__all__ = [
    "ANTI_PATTERNS",
    "ARCHETYPE_WEIGHTS",
    "AuditDiff",
    "CodebaseScanner",
    "DarkPatternDetector",
    "DnsTrustInspector",
    "FindingSeverity",
    "FindingType",
    "RuleScope",
    "TRUST_RULES",
    "TrustArchetype",
    "TrustCategory",
    "TrustFinding",
    "TrustRemediator",
    "TrustReportData",
    "TrustReportGenerator",
    "TrustScore",
    "UrlScanner",
    "compare_with_baseline",
    "compute_trust_score",
]
