from __future__ import annotations

import os

os.environ.setdefault("PKGDIFF_DATABASE", "/tmp/pkgdiff-api-test-bootstrap/reports.sqlite3")

from fastapi.testclient import TestClient

import app.main as api
from app.store import ReportStore
from pkgdiff.models import ComparisonReport


def report(report_id="0123456789abcdefgh"):
    return ComparisonReport(
        id=report_id,
        ecosystem="npm",
        package="demo",
        old_version="1.0.0",
        new_version="1.1.0",
        score=0,
        verdict="Clean",
        confidence=0.55,
        findings=[],
        score_breakdown=[],
        file_changes=[],
        dependency_changes=[],
        analyzed_at="2026-01-01T00:00:00+00:00",
    )


def test_health_and_invalid_package_validation(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "store", ReportStore(tmp_path / "reports.sqlite3"))
    client = TestClient(api.app)
    assert client.get("/api/health").json() == {"status": "ok"}
    response = client.post(
        "/api/compare",
        json={"ecosystem": "npm", "package": "../escape", "version_a": "latest", "version_b": "previous"},
    )
    assert response.status_code == 422
    assert "Invalid package name" in response.json()["detail"]


def test_shareable_report_is_persisted_and_retrievable(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "store", ReportStore(tmp_path / "reports.sqlite3"))

    async def compare(**kwargs):
        return report(kwargs["report_id"])

    monkeypatch.setattr(api, "compare_packages", compare)
    client = TestClient(api.app)
    response = client.post(
        "/api/compare",
        json={"ecosystem": "npm", "package": "demo", "version_a": "1.0.0", "version_b": "1.1.0"},
    )
    assert response.status_code == 200
    comparison = response.json()
    assert len(comparison["id"]) >= 20
    loaded = client.get(f"/api/reports/{comparison['id']}")
    assert loaded.status_code == 200
    assert loaded.json() == comparison


def test_rate_limit_returns_429(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "store", ReportStore(tmp_path / "reports.sqlite3"))
    monkeypatch.setattr(
        api,
        "settings",
        type("Limits", (), {"rate_limit_requests": 1, "rate_limit_window_seconds": 60})(),
    )
    api._requests.clear()
    client = TestClient(api.app)
    payload = {"ecosystem": "npm", "package": "../escape", "version_a": "latest", "version_b": "previous"}
    assert client.post("/api/compare", json=payload).status_code == 422
    assert client.post("/api/compare", json=payload).status_code == 429
