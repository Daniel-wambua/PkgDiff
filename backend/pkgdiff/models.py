from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]


class Finding(BaseModel):
    id: str
    rule: str
    severity: Severity
    title: str
    description: str
    file: str | None = None
    line: int | None = None
    evidence: str
    confidence: float = Field(ge=0, le=1)
    points: int = Field(ge=0)


class FileChange(BaseModel):
    path: str
    status: Literal["added", "modified", "removed", "mode-changed"]
    old_mode: int | None = None
    new_mode: int | None = None
    binary: bool = False
    diff: str = ""


class DependencyChange(BaseModel):
    name: str
    old_spec: str | None = None
    new_spec: str | None = None
    likely_typosquat_of: str | None = None
    age_days: int | None = None
    downloads_last_month: int | None = None
    registry_checked: bool = False


class ScoreItem(BaseModel):
    finding_id: str
    points: int
    reason: str


class ComparisonReport(BaseModel):
    id: str
    ecosystem: Literal["npm", "PyPI"]
    package: str
    old_version: str
    new_version: str
    score: int = Field(ge=0, le=100)
    verdict: Literal["Clean", "Review", "Suspicious", "Likely Malicious"]
    confidence: float = Field(ge=0, le=1)
    findings: list[Finding]
    score_breakdown: list[ScoreItem]
    file_changes: list[FileChange]
    dependency_changes: list[DependencyChange]
    analyzed_at: str
    notes: list[str] = Field(default_factory=list)
