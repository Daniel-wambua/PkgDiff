from __future__ import annotations

import asyncio
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from pkgdiff.analyzers import analyze
from pkgdiff.config import settings
from pkgdiff.diffing import compare_trees
from pkgdiff.models import ComparisonReport
from pkgdiff.registry import RegistryClient
from pkgdiff.safe_extract import extract_archive
from pkgdiff.scoring import score_findings


registry = RegistryClient(settings.cache_dir, settings.max_download_bytes)
analysis_semaphore = asyncio.Semaphore(3)


def _strip_source_root(files, ecosystem: str, package: str):
    if not files:
        return files
    path_parts = [Path(path).parts for path in files]
    if ecosystem == "npm" and all(parts[0] == "package" for parts in path_parts):
        prefix = "package/"
    elif ecosystem == "PyPI" and all(len(parts) > 1 for parts in path_parts):
        roots = {parts[0] for parts in path_parts}
        normalized = re.sub(r"[-_.]+", "-", package).lower()
        prefix = f"{next(iter(roots))}/" if len(roots) == 1 and next(iter(roots)).lower().startswith(f"{normalized}-") else ""
    else:
        prefix = ""
    if not prefix:
        return files
    return {path[len(prefix):]: item for path, item in files.items()}


async def compare_packages(
    *,
    ecosystem: str,
    package: str,
    version_a: str,
    version_b: str,
    report_id: str,
) -> ComparisonReport:
    async with analysis_semaphore:
        old_artifact, new_artifact = await registry.resolve_many(
            ecosystem, package, [version_a, version_b]
        )
        if old_artifact.version == new_artifact.version:
            raise ValueError("Choose two different versions to compare")
        old_payload, new_payload = await asyncio.gather(
            registry.download(old_artifact), registry.download(new_artifact)
        )
        limits = {
            "max_unpacked_bytes": settings.max_unpacked_bytes,
            "max_archive_files": settings.max_archive_files,
            "max_file_bytes": settings.max_file_bytes,
        }
        with tempfile.TemporaryDirectory(prefix="pkgdiff-") as temp_dir:
            root = Path(temp_dir)
            old_files = extract_archive(old_payload, root / "old", **limits)
            new_files = extract_archive(new_payload, root / "new", **limits)
            old_files = _strip_source_root(old_files, ecosystem, package)
            new_files = _strip_source_root(new_files, ecosystem, package)
            file_changes = compare_trees(old_files, new_files)
            findings, dependencies, notes = analyze(
                old_files,
                new_files,
                ecosystem=ecosystem,
                old_info=old_artifact.info,
                new_info=new_artifact.info,
                entropy_threshold=settings.entropy_threshold,
                changed_paths={change.path for change in file_changes},
            )
            dependency_signals = await registry.dependency_signals(
                ecosystem,
                [dependency.name for dependency in dependencies if dependency.new_spec],
            )
            if dependency_signals:
                findings, dependencies, notes = analyze(
                    old_files,
                    new_files,
                    ecosystem=ecosystem,
                    old_info=old_artifact.info,
                    new_info=new_artifact.info,
                    entropy_threshold=settings.entropy_threshold,
                    dependency_signals=dependency_signals,
                    changed_paths={change.path for change in file_changes},
                )

        score, verdict, confidence, breakdown = score_findings(findings)
        return ComparisonReport(
            id=report_id,
            ecosystem=ecosystem,  # type: ignore[arg-type]
            package=package,
            old_version=old_artifact.version,
            new_version=new_artifact.version,
            score=score,
            verdict=verdict,  # type: ignore[arg-type]
            confidence=confidence,
            findings=findings,
            score_breakdown=breakdown,
            file_changes=file_changes,
            dependency_changes=dependencies,
            analyzed_at=datetime.now(timezone.utc).isoformat(),
            notes=notes,
        )
