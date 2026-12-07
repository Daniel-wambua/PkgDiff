from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from pkgdiff.models import ComparisonReport


class ReportStore:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, payload TEXT NOT NULL)"
            )

    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.execute("PRAGMA journal_mode=WAL")
        return connection

    def save(self, report: ComparisonReport) -> None:
        payload = report.model_dump_json()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO reports(id, created_at, payload) VALUES(?, ?, ?)",
                (report.id, report.analyzed_at, payload),
            )

    def get(self, report_id: str) -> ComparisonReport | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM reports WHERE id = ?", (report_id,)
            ).fetchone()
        return ComparisonReport.model_validate_json(row[0]) if row else None
