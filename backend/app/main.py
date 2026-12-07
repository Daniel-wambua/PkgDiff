from __future__ import annotations

import asyncio
import re
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.store import ReportStore
from pkgdiff.config import settings
from pkgdiff.models import ComparisonReport
from pkgdiff.registry import RegistryError, validate_package_name
from pkgdiff.safe_extract import UnsafeArchiveError
from pkgdiff.service import compare_packages

app = FastAPI(title="PkgDiff API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)
store = ReportStore(settings.database_path)
_requests: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = asyncio.Lock()


class CompareRequest(BaseModel):
    ecosystem: Literal["npm", "PyPI"]
    package: str = Field(min_length=1, max_length=214)
    version_a: str = Field(min_length=1, max_length=128)
    version_b: str = Field(min_length=1, max_length=128)


@app.middleware("http")
async def comparison_rate_limit(request: Request, call_next):
    if request.url.path == "/api/compare" and request.method == "POST":
        address = request.client.host if request.client else "unknown"
        now = time.monotonic()
        async with _rate_lock:
            recent = _requests[address]
            while recent and recent[0] <= now - settings.rate_limit_window_seconds:
                recent.popleft()
            if len(recent) >= settings.rate_limit_requests:
                return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
            recent.append(now)
    return await call_next(request)


@app.get("/api/health")
async def health():
    return {"status": "ok"}


@app.post("/api/compare", response_model=ComparisonReport)
async def compare(request: CompareRequest):
    try:
        validate_package_name(request.ecosystem, request.package)
        report_id = secrets.token_urlsafe(18)
        report = await compare_packages(
            ecosystem=request.ecosystem,
            package=request.package,
            version_a=request.version_a,
            version_b=request.version_b,
            report_id=report_id,
        )
        store.save(report)
        return report
    except RegistryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except UnsafeArchiveError as exc:
        raise HTTPException(status_code=422, detail=f"Unsafe package archive: {exc}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=503, detail="Package analysis could not access its temporary storage") from exc


@app.get("/api/reports/{report_id}", response_model=ComparisonReport)
async def get_report(report_id: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", report_id):
        raise HTTPException(status_code=404, detail="Report not found")
    report = store.get(report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return report
