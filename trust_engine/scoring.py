"""Shared scoring, finding synthesis, deduplication, and baseline diffing engine.

Centralizes TrustScore calculation, scope-aware denominator handling,
deduplication, and baseline regression analysis so CodebaseScanner and
UrlScanner share a single, mathematically consistent scoring pipeline.
All code strictly adheres to PEP 8.
"""

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from trust_engine.heuristics import ARCHETYPE_WEIGHTS, CATEGORY_WEIGHTS, TRUST_RULES
from trust_engine.models import (
    AuditDiff,
    FindingType,
    RuleScope,
    TrustArchetype,
    TrustCategory,
    TrustFinding,
    TrustReportData,
    TrustScore,
)


def is_rule_applicable(rule_info: Dict[str, Any], target_type: str) -> bool:
    """Determines whether a rule applies to the given scan target type.

    Args:
        rule_info: Dictionary entry from TRUST_RULES.
        target_type: Either 'codebase' or 'url'.

    Returns:
        True if the rule should be evaluated and counted in category_max.
    """
    scope = rule_info.get("scope", RuleScope.BOTH)
    if scope == RuleScope.BOTH:
        return True
    if target_type == "codebase":
        return scope == RuleScope.CODEBASE
    return scope == RuleScope.LIVE_URL


def create_positive_finding(
    rule_id: str,
    source: str,
    snippet: Optional[str] = None,
) -> TrustFinding:
    """Creates a verified STRENGTH finding from a master TRUST_RULES ID.

    Args:
        rule_id: Key in TRUST_RULES.
        source: File path or URL where evidence was found.
        snippet: Optional concise excerpt proving the signal.

    Returns:
        Populated TrustFinding instance.
    """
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
        file_path=source,
        snippet=snippet,
    )


def deduplicate_findings(findings: Iterable[TrustFinding]) -> List[TrustFinding]:
    """Removes duplicate findings produced across multi-threaded or multi-page scans.

    Strength findings are deduplicated by rule_id (retaining the first verified
    instance with a snippet if available). Anti-patterns and deficits are
    deduplicated by (rule_id, file_path, line_number).

    Args:
        findings: Iterable of raw TrustFinding objects.

    Returns:
        Deduplicated list preserving original discovery order.
    """
    deduped: List[TrustFinding] = []
    seen_strengths: Dict[str, int] = {}
    seen_issues: Set[Tuple[str, Optional[str], Optional[int]]] = set()

    for finding in findings:
        if finding.finding_type == FindingType.STRENGTH:
            existing_idx = seen_strengths.get(finding.rule_id)
            if existing_idx is None:
                seen_strengths[finding.rule_id] = len(deduped)
                deduped.append(finding)
            elif not deduped[existing_idx].snippet and finding.snippet:
                # Prefer the instance carrying concrete snippet evidence
                deduped[existing_idx] = finding
        else:
            key = (finding.rule_id, finding.file_path, finding.line_number)
            if key not in seen_issues:
                seen_issues.add(key)
                deduped.append(finding)

    return deduped


def synthesize_missing_signals(
    signals_found: Set[str],
    findings: List[TrustFinding],
    target_type: str = "codebase",
) -> List[str]:
    """Appends OPPORTUNITY findings for applicable rules not yet verified.

    Args:
        signals_found: Set of verified rule IDs.
        findings: Findings list to append opportunities to (mutated in place).
        target_type: Either 'codebase' or 'url'.

    Returns:
        List of rule IDs marked not applicable for this target_type.
    """
    not_applicable: List[str] = []
    for rule_id, rule_info in TRUST_RULES.items():
        if not is_rule_applicable(rule_info, target_type):
            if rule_id not in signals_found:
                not_applicable.append(rule_id)
            continue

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
    return not_applicable


def resolve_archetype_weights(archetype: str) -> Dict[TrustCategory, float]:
    """Resolves category weighting dictionary for a given archetype name.

    Args:
        archetype: Archetype string identifier (case-insensitive).

    Returns:
        Mapping of TrustCategory to weight float summing to 1.0.
    """
    normalized = archetype.lower().strip()
    for arch in TrustArchetype:
        if arch.value == normalized:
            return ARCHETYPE_WEIGHTS.get(arch, CATEGORY_WEIGHTS)
    return CATEGORY_WEIGHTS


def compute_trust_score(
    findings: List[TrustFinding],
    signals_found: Set[str],
    archetype: str = "general",
    target_type: str = "codebase",
    not_applicable_rules: Optional[List[str]] = None,
) -> TrustScore:
    """Computes weighted category percentages, penalties, and composite TrustScore.

    Applies both deceptive anti-pattern penalties and technical/compliance
    deficit penalties while excluding non-applicable rules from category
    denominators so local codebase scans are scored fairly.

    Args:
        findings: Deduplicated list of all findings for the audit.
        signals_found: Set of verified positive rule IDs.
        archetype: Business archetype string identifier.
        target_type: Either 'codebase' or 'url'.
        not_applicable_rules: Optional list of excluded rule IDs.

    Returns:
        Computed TrustScore dataclass.
    """
    category_earned: Dict[TrustCategory, float] = {c: 0.0 for c in TrustCategory}
    category_max: Dict[TrustCategory, float] = {c: 0.0 for c in TrustCategory}

    na_list: List[str] = list(not_applicable_rules) if not_applicable_rules else []
    na_set: Set[str] = set(na_list)

    for rule_id, rule in TRUST_RULES.items():
        applicable = is_rule_applicable(rule, target_type)
        if not applicable and rule_id not in signals_found:
            if rule_id not in na_set:
                na_list.append(rule_id)
                na_set.add(rule_id)
            continue

        cat = rule["category"]
        category_max[cat] += rule["points"]
        if rule_id in signals_found:
            category_earned[cat] += rule["points"]

    weights = resolve_archetype_weights(archetype)

    # Calculate category percentages and composite weighted sum
    category_scores: Dict[str, float] = {}
    weighted_sum = 0.0
    active_weight_total = 0.0

    for cat, weight in weights.items():
        max_pts = category_max[cat]
        earned = category_earned[cat]
        if max_pts > 0:
            pct = (earned / max_pts) * 100.0
            category_scores[cat.value] = round(pct, 1)
            weighted_sum += pct * weight
            active_weight_total += weight
        else:
            category_scores[cat.value] = 0.0

    # Normalize if an entire category had zero applicable rules
    if 0.0 < active_weight_total < 0.999:
        weighted_sum = weighted_sum / active_weight_total

    # Tally both anti-pattern penalties and trust deficit penalties
    anti_pattern_count = 0
    anti_pattern_penalty = 0.0
    deficit_count = 0
    deficit_penalty = 0.0

    for finding in findings:
        if finding.finding_type == FindingType.ANTI_PATTERN:
            anti_pattern_count += 1
            anti_pattern_penalty += abs(finding.impact_points)
        elif finding.finding_type == FindingType.DEFICIT:
            deficit_count += 1
            deficit_penalty += abs(finding.impact_points)

    total_penalties = anti_pattern_penalty + deficit_penalty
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
        total_deficits=deficit_count,
        total_anti_patterns=anti_pattern_count,
        deficit_penalty=round(deficit_penalty, 1),
        anti_pattern_penalty=round(anti_pattern_penalty, 1),
        not_applicable_rules=sorted(na_list),
        grade=grade,
        covenant_status=covenant,
        archetype=archetype.lower(),
    )


def compare_with_baseline(
    current: TrustReportData,
    baseline_payload: Dict[str, Any],
) -> AuditDiff:
    """Compares a newly generated TrustReportData against a serialized baseline JSON.

    Args:
        current: The current TrustReportData object.
        baseline_payload: Parsed dictionary loaded from a prior JSON export.

    Returns:
        AuditDiff capturing score delta, category shifts, and finding changes.
    """
    base_score_obj = baseline_payload.get("score", {})
    baseline_total = float(base_score_obj.get("total_score", 0.0))
    baseline_cats: Dict[str, float] = base_score_obj.get("category_scores", {})

    category_deltas: Dict[str, float] = {}
    for cat_name, curr_pct in current.score.category_scores.items():
        prev_pct = float(baseline_cats.get(cat_name, 0.0))
        category_deltas[cat_name] = round(curr_pct - prev_pct, 1)

    base_findings = baseline_payload.get("findings", [])
    base_anti = {
        f["rule_id"]
        for f in base_findings
        if f.get("finding_type") == FindingType.ANTI_PATTERN.value
    }
    base_deficits = {
        f["rule_id"]
        for f in base_findings
        if f.get("finding_type") == FindingType.DEFICIT.value
    }
    base_signals = {
        f["rule_id"]
        for f in base_findings
        if f.get("finding_type") == FindingType.STRENGTH.value
    }

    curr_anti = {
        f.rule_id
        for f in current.findings
        if f.finding_type == FindingType.ANTI_PATTERN
    }
    curr_deficits = {
        f.rule_id
        for f in current.findings
        if f.finding_type == FindingType.DEFICIT
    }
    curr_signals = {
        f.rule_id
        for f in current.findings
        if f.finding_type == FindingType.STRENGTH
    }

    return AuditDiff(
        baseline_score=round(baseline_total, 1),
        current_score=round(current.score.total_score, 1),
        score_delta=round(current.score.total_score - baseline_total, 1),
        category_deltas=category_deltas,
        new_anti_patterns=sorted(curr_anti - base_anti),
        resolved_anti_patterns=sorted(base_anti - curr_anti),
        new_deficits=sorted(curr_deficits - base_deficits),
        resolved_deficits=sorted(base_deficits - curr_deficits),
        gained_signals=sorted(curr_signals - base_signals),
        lost_signals=sorted(base_signals - curr_signals),
    )
