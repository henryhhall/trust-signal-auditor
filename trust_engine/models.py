"""Data models and type definitions for the Trust Engine.

This module defines enumerations, dataclasses, and scoring structures used
throughout the trust signal auditing pipeline. All models adhere to PEP 8.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class TrustCategory(str, Enum):
    """Categories classifying trust and credibility vectors on websites."""

    IDENTITY = "Identity & Legitimacy"
    LEGAL = "Legal & Compliance"
    SECURITY = "Security & Technical"
    SOCIAL_PROOF = "Verifiable Social Proof"
    COMMERCIAL = "Commercial Transparency"
    SUPPORT = "Support & Contactability"
    SEMANTIC = "Machine & Structured Data"


class TrustArchetype(str, Enum):
    """Business model archetypes used to tailor trust scoring weights."""

    GENERAL = "general"
    SAAS = "saas"
    ECOMMERCE = "ecommerce"
    AGENCY = "agency"
    CONTENT = "content"
    OPEN_SOURCE = "opensource"
    LOCAL_SERVICE = "local_service"
    FINANCE_INSURANCE = "finance_insurance"
    HEALTHCARE = "healthcare"


class RuleScope(str, Enum):
    """Execution scope indicating where a heuristic rule can be evaluated."""

    BOTH = "both"
    CODEBASE = "codebase"
    LIVE_URL = "live_url"


class FindingType(str, Enum):
    """Type of finding identified during audit."""

    STRENGTH = "Verified Signal"
    OPPORTUNITY = "Missing Signal"
    DEFICIT = "Trust Deficit"
    ANTI_PATTERN = "Deceptive Dark Pattern"


class FindingSeverity(str, Enum):
    """Impact severity of a trust finding on brand credibility."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


@dataclass
class TrustFinding:
    """Represents a specific observation or finding during the trust audit.

    Attributes:
        rule_id: Unique identifier for the evaluated heuristic rule.
        title: Human-readable summary of the finding.
        category: The trust category this finding belongs to.
        finding_type: The nature of the finding (signal, missing, anti-pattern).
        severity: Credibility impact level.
        description: In-depth explanation of why this matters for user trust.
        recommendation: Concrete, white-hat remediation guidance.
        impact_points: Score adjustment (positive for strengths, negative for deficits).
        file_path: Relative or absolute path to the file (for static code scans) or URL.
        line_number: Source code line number where the finding occurred.
        snippet: Relevant code snippet or URL evidence.
    """

    rule_id: str
    title: str
    category: TrustCategory
    finding_type: FindingType
    severity: FindingSeverity
    description: str
    recommendation: str
    impact_points: float = 0.0
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    snippet: Optional[str] = None


@dataclass
class TrustScore:
    """Calculated overall and category-specific trust credibility scores.

    Attributes:
        total_score: Aggregated score between 0.0 and 100.0.
        category_scores: Mapping of category names to percentage scores (0-100).
        total_signals_found: Count of positive trust signals present.
        total_opportunities: Count of recommended trust signals missing.
        total_deficits: Count of technical or compliance trust deficits detected.
        total_anti_patterns: Count of deceptive or dark patterns detected.
        deficit_penalty: Total penalty points deducted for trust deficits.
        anti_pattern_penalty: Total penalty points deducted for dark patterns.
        not_applicable_rules: Rule IDs excluded from denominator for current scan mode.
        grade: Letter grade representation ('A+', 'A', 'B', 'C', 'D', 'F').
        covenant_status: Summary verification of 100% white-hat status.
        archetype: Business model archetype applied for scoring weights.
    """

    total_score: float = 0.0
    category_scores: Dict[str, float] = field(default_factory=dict)
    total_signals_found: int = 0
    total_opportunities: int = 0
    total_deficits: int = 0
    total_anti_patterns: int = 0
    deficit_penalty: float = 0.0
    anti_pattern_penalty: float = 0.0
    not_applicable_rules: List[str] = field(default_factory=list)
    grade: str = "F"
    covenant_status: str = "Compliant"
    archetype: str = "general"

    @classmethod
    def calculate_grade(cls, score: float, anti_patterns: int) -> str:
        """Determines the letter grade based on score and anti-pattern presence.

        Args:
            score: The raw score from 0.0 to 100.0.
            anti_patterns: The count of detected deceptive dark patterns.

        Returns:
            Letter grade string ('A+', 'A', 'B', 'C', 'D', or 'F').
        """
        # If any deceptive dark patterns exist, maximum possible grade is C
        if anti_patterns > 0 and score >= 75.0:
            return "C (Penalized for Deceptive Patterns)"

        if score >= 95.0:
            return "A+"
        if score >= 88.0:
            return "A"
        if score >= 80.0:
            return "B"
        if score >= 68.0:
            return "C"
        if score >= 50.0:
            return "D"
        return "F"


@dataclass
class AuditDiff:
    """Represents score and finding deltas against a previous baseline report.

    Attributes:
        baseline_score: Composite score recorded in the baseline report.
        current_score: Composite score from the current audit.
        score_delta: Difference (current_score - baseline_score).
        category_deltas: Per-category percentage deltas.
        new_anti_patterns: Rule IDs of newly introduced dark patterns.
        resolved_anti_patterns: Rule IDs of dark patterns removed since baseline.
        new_deficits: Rule IDs of newly introduced trust deficits.
        resolved_deficits: Rule IDs of deficits fixed since baseline.
        gained_signals: Positive rule IDs newly verified since baseline.
        lost_signals: Positive rule IDs that regressed since baseline.
    """

    baseline_score: float
    current_score: float
    score_delta: float
    category_deltas: Dict[str, float] = field(default_factory=dict)
    new_anti_patterns: List[str] = field(default_factory=list)
    resolved_anti_patterns: List[str] = field(default_factory=list)
    new_deficits: List[str] = field(default_factory=list)
    resolved_deficits: List[str] = field(default_factory=list)
    gained_signals: List[str] = field(default_factory=list)
    lost_signals: List[str] = field(default_factory=list)

    @property
    def is_regression(self) -> bool:
        """Returns True if the score dropped or new dark patterns were added."""
        return self.score_delta < 0.0 or len(self.new_anti_patterns) > 0


@dataclass
class TrustReportData:
    """Container holding full audit metadata, scoring, and collection of findings.

    Attributes:
        target_name: Identifier of the audited codebase path or live URL.
        target_type: Classification string ('codebase' or 'url').
        timestamp: ISO format string indicating when the audit was conducted.
        score: Computed TrustScore object.
        findings: Ordered list of TrustFinding objects.
        archetype: Business archetype used during analysis.
        metadata: Optional dictionary with extra diagnostic details (TLS, DNS, crawl).
        diff: Optional AuditDiff when compared against a baseline JSON report.
    """

    target_name: str
    target_type: str
    timestamp: str
    score: TrustScore
    findings: List[TrustFinding] = field(default_factory=list)
    archetype: str = "general"
    metadata: Dict[str, Any] = field(default_factory=dict)
    diff: Optional[AuditDiff] = None
