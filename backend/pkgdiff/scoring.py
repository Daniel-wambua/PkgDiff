from __future__ import annotations

from pkgdiff.models import Finding, ScoreItem


def score_findings(findings: list[Finding]) -> tuple[int, str, float, list[ScoreItem]]:
    raw_points = sum(item.points for item in findings)
    remaining = min(100, raw_points)
    breakdown: list[ScoreItem] = []
    for finding in sorted(findings, key=lambda item: (-item.points, item.id)):
        contribution = min(finding.points, remaining)
        if contribution:
            breakdown.append(
                ScoreItem(
                    finding_id=finding.id,
                    points=contribution,
                    reason=f"{finding.severity.title()} severity: {finding.title}",
                )
            )
            remaining -= contribution
    score = min(100, raw_points)
    if score < 20:
        verdict = "Clean"
    elif score < 45:
        verdict = "Review"
    elif score < 70:
        verdict = "Suspicious"
    else:
        verdict = "Likely Malicious"
    if not findings:
        confidence = 0.55
    else:
        weight = sum(item.points for item in findings)
        confidence = round(
            sum(item.confidence * item.points for item in findings) / weight, 2
        ) if weight else 0.55
    return score, verdict, confidence, breakdown
