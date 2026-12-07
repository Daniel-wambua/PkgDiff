from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    cache_dir: Path = Path(os.getenv("PKGDIFF_CACHE_DIR", ".pkgdiff-cache"))
    database_path: Path = Path(os.getenv("PKGDIFF_DATABASE", ".pkgdiff/reports.sqlite3"))
    max_download_bytes: int = int(os.getenv("PKGDIFF_MAX_DOWNLOAD_BYTES", 60 * 1024 * 1024))
    max_unpacked_bytes: int = int(os.getenv("PKGDIFF_MAX_UNPACKED_BYTES", 250 * 1024 * 1024))
    max_archive_files: int = int(os.getenv("PKGDIFF_MAX_ARCHIVE_FILES", 20_000))
    max_file_bytes: int = int(os.getenv("PKGDIFF_MAX_FILE_BYTES", 20 * 1024 * 1024))
    entropy_threshold: float = float(os.getenv("PKGDIFF_ENTROPY_THRESHOLD", "4.5"))
    rate_limit_requests: int = int(os.getenv("PKGDIFF_RATE_LIMIT_REQUESTS", "12"))
    rate_limit_window_seconds: int = int(os.getenv("PKGDIFF_RATE_LIMIT_WINDOW_SECONDS", "60"))


settings = Settings()
