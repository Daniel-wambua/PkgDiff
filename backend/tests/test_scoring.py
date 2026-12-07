from pkgdiff.models import Finding
from pkgdiff.scoring import score_findings


def finding(identifier, severity, points):
    return Finding(
        id=identifier,
        rule="test",
        severity=severity,
        title=identifier,
        description=identifier,
        evidence=identifier,
        confidence=0.8,
        points=points,
    )


def test_score_breakdown_is_capped_and_tied_to_findings():
    findings = [finding(str(index), "high", 20) for index in range(7)]
    score, verdict, _, breakdown = score_findings(findings)
    assert score == 100
    assert verdict == "Likely Malicious"
    assert sum(item.points for item in breakdown) == score
    assert {item.finding_id for item in breakdown} <= {item.id for item in findings}


def test_no_findings_is_clean_with_low_confidence():
    score, verdict, confidence, breakdown = score_findings([])
    assert (score, verdict, confidence, breakdown) == (0, "Clean", 0.55, [])
