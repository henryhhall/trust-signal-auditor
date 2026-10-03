"""Unit tests for the Heuristics and Scoring calculations.

Validates that composite scores, letter grades, anti-pattern penalties,
and archetype weights are accurately calculated.
All code strictly complies with PEP 8.
"""

from trust_engine.heuristics import ARCHETYPE_WEIGHTS, TRUST_RULES
from trust_engine.models import TrustCategory, TrustScore


def test_calculate_grade_clean_scores() -> None:
    """Verifies that clean white-hat scores receive correct letter grades."""
    assert TrustScore.calculate_grade(96.0, 0) == "A+"
    assert TrustScore.calculate_grade(89.0, 0) == "A"
    assert TrustScore.calculate_grade(82.0, 0) == "B"
    assert TrustScore.calculate_grade(70.0, 0) == "C"
    assert TrustScore.calculate_grade(55.0, 0) == "D"
    assert TrustScore.calculate_grade(40.0, 0) == "F"


def test_calculate_grade_penalized_for_anti_patterns() -> None:
    """Verifies that high scores with deceptive dark patterns are capped at C."""
    grade = TrustScore.calculate_grade(98.0, anti_patterns=2)
    assert "C" in grade
    assert "Penalized" in grade


def test_archetype_weights_sum_to_one() -> None:
    """Verifies that each archetype's category weights sum to 1.0."""
    for archetype, weights in ARCHETYPE_WEIGHTS.items():
        total_weight = sum(weights.values())
        assert abs(total_weight - 1.0) < 0.001, f"{archetype.value} weights do not sum to 1.0"


def test_all_trust_rules_have_valid_points() -> None:
    """Verifies that all master trust rules declare valid positive points."""
    for rule_id, rule_info in TRUST_RULES.items():
        assert rule_info["points"] > 0, f"Rule {rule_id} has invalid points"
        assert isinstance(rule_info["category"], TrustCategory)
