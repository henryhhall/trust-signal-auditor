"""Trust Engine package for scanning websites and codebases for trust signals.

This package provides static and dynamic analysis tools to evaluate website
trust, compliance, security headers, and white-hat credibility signals while
detecting deceptive dark patterns and fabricated proof.
"""

from trust_engine.models import (
    FindingSeverity,
    FindingType,
    TrustArchetype,
    TrustCategory,
    TrustFinding,
    TrustReportData,
    TrustScore,
)
from trust_engine.heuristics import ARCHETYPE_WEIGHTS, TRUST_RULES
from trust_engine.code_scanner import CodebaseScanner
from trust_engine.dark_pattern_detector import DarkPatternDetector
from trust_engine.url_scanner import UrlScanner
from trust_engine.report_generator import TrustReportGenerator
from trust_engine.remediator import TrustRemediator

__all__ = [
    "FindingSeverity",
    "FindingType",
    "TrustArchetype",
    "TrustCategory",
    "TrustFinding",
    "TrustReportData",
    "TrustScore",
    "ARCHETYPE_WEIGHTS",
    "TRUST_RULES",
    "CodebaseScanner",
    "DarkPatternDetector",
    "UrlScanner",
    "TrustReportGenerator",
    "TrustRemediator",
]
