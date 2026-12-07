from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urljoin, urlparse

import httpx
from packaging.version import InvalidVersion, Version


class RegistryError(ValueError):
    """A registry request or package artifact could not be resolved safely."""


@dataclass(frozen=True)
class Artifact:
    ecosystem: str
    package: str
    version: str
    url: str
    info: dict


def validate_package_name(ecosystem: str, package: str) -> None:
    if ecosystem == "npm":
        valid = re.fullmatch(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*", package)
    elif ecosystem == "PyPI":
        valid = re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,212}[A-Za-z0-9])?", package)
    else:
        raise RegistryError("Ecosystem must be npm or PyPI")
    if not valid:
        raise RegistryError("Invalid package name")


def _version_key(version: str) -> Version:
    try:
        return Version(version)
    except InvalidVersion as exc:
        raise RegistryError(f"Registry returned an invalid version: {version}") from exc


def _is_allowed_https_url(url: str, allowed_hosts: set[str]) -> bool:
    try:
        parsed = urlparse(url)
        return parsed.scheme == "https" and parsed.hostname in allowed_hosts
    except ValueError:
        return False


def _redirect_target(current: str, location: str, allowed_hosts: set[str]) -> str:
    try:
        target = urljoin(current, location)
    except ValueError as exc:
        raise RegistryError("Registry returned an invalid redirect URL") from exc
    if not _is_allowed_https_url(target, allowed_hosts):
        raise RegistryError("Registry redirected to an unexpected host")
    return target


class RegistryClient:
    def __init__(
        self,
        cache_dir: Path,
        max_download_bytes: int,
        *,
        timeout_seconds: float = 7.0,
    ):
        self.cache_dir = cache_dir
        self.max_download_bytes = max_download_bytes
        self.timeout = httpx.Timeout(timeout_seconds, connect=3.0)
        self._cache_locks: dict[str, asyncio.Lock] = {}

    async def _json(self, url: str) -> dict:
        allowed_hosts = {"registry.npmjs.org", "pypi.org", "api.npmjs.org", "pypistats.org"}
        if not _is_allowed_https_url(url, allowed_hosts):
            raise RegistryError("Unexpected registry metadata URL")
        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
                current = url
                for _ in range(4):
                    async with client.stream(
                        "GET",
                        current,
                        headers={"Accept": "application/json", "User-Agent": "PkgDiff/0.1"},
                    ) as response:
                        if response.status_code in {301, 302, 303, 307, 308}:
                            location = response.headers.get("location")
                            if not location:
                                raise RegistryError("Registry returned an invalid redirect")
                            current = _redirect_target(current, location, allowed_hosts)
                            continue
                        response.raise_for_status()
                        length = response.headers.get("content-length")
                        if length:
                            try:
                                if int(length) > 20 * 1024 * 1024:
                                    raise RegistryError("Registry metadata exceeds size limit")
                            except ValueError as exc:
                                raise RegistryError("Registry returned an invalid content length") from exc
                        body = bytearray()
                        async for chunk in response.aiter_bytes():
                            body.extend(chunk)
                            if len(body) > 20 * 1024 * 1024:
                                raise RegistryError("Registry metadata exceeds size limit")
                        return json.loads(body)
                raise RegistryError("Registry returned too many redirects")
        except RegistryError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            raise RegistryError("Registry metadata request failed") from exc

    async def resolve(self, ecosystem: str, package: str, version: str) -> Artifact:
        return (await self.resolve_many(ecosystem, package, [version]))[0]

    async def resolve_many(
        self, ecosystem: str, package: str, selectors: list[str]
    ) -> list[Artifact]:
        validate_package_name(ecosystem, package)
        for selector in selectors:
            if (
                not selector
                or len(selector) > 128
                or not re.fullmatch(r"[A-Za-z0-9.+_-]+", selector)
            ):
                raise RegistryError("Invalid version selector")
        if not selectors:
            return []

        if ecosystem == "npm":
            metadata = await self._json(f"https://registry.npmjs.org/{quote(package, safe='')}")
            versions = metadata.get("versions", {})
            selected = [
                self._select_version(selector, versions.keys(), metadata.get("dist-tags", {}).get("latest"))
                for selector in selectors
            ]
            allowed_hosts = {"registry.npmjs.org"}
            artifacts: list[Artifact] = []
            for version in selected:
                entry = versions[version]
                tarball = entry.get("dist", {}).get("tarball")
                info = {
                    **entry,
                    "name": package,
                    "maintainers": metadata.get("maintainers", []),
                    "time": metadata.get("time", {}),
                }
                if not tarball or not _is_allowed_https_url(tarball, allowed_hosts):
                    raise RegistryError("Registry returned an unexpected artifact URL")
                artifacts.append(Artifact(ecosystem, package, version, tarball, info))
            return artifacts

        normalized = re.sub(r"[-_.]+", "-", package).lower()
        metadata = await self._json(f"https://pypi.org/pypi/{quote(normalized, safe='')}/json")
        release_versions = metadata.get("releases", {})
        selected = [
            self._select_version(selector, release_versions.keys(), metadata.get("info", {}).get("version"))
            for selector in selectors
        ]
        unique_versions = list(dict.fromkeys(selected))
        version_jsons = await asyncio.gather(
            *(
                self._json(
                    f"https://pypi.org/pypi/{quote(normalized, safe='')}/{quote(version, safe='')}/json"
                )
                for version in unique_versions
            )
        )
        version_metadata = dict(zip(unique_versions, version_jsons, strict=True))
        artifacts: list[Artifact] = []
        allowed_hosts = {"files.pythonhosted.org"}
        for version in selected:
            version_json = version_metadata[version]
            release = version_json.get("urls", [])
            candidates = [item for item in release if item.get("packagetype") == "sdist"]
            if not candidates:
                universal = [
                    item for item in release
                    if item.get("packagetype") == "bdist_wheel"
                    and re.search(r"-py3-none-any\.whl$", item.get("filename", ""))
                ]
                candidates = universal or [item for item in release if item.get("packagetype") == "bdist_wheel"]
            if not candidates:
                raise RegistryError("No supported wheel or source archive exists for this release")
            tarball = candidates[0].get("url")
            if not tarball or not _is_allowed_https_url(tarball, allowed_hosts):
                raise RegistryError("Registry returned an unexpected artifact URL")
            info = dict(version_json.get("info", {}))
            info["version"] = version
            info["upload_time_iso_8601"] = candidates[0].get("upload_time_iso_8601")
            artifacts.append(Artifact(ecosystem, package, version, tarball, info))
        return artifacts

    @staticmethod
    def _select_version(selector: str, versions, latest: str | None) -> str:
        values = list(versions)
        if selector == "latest":
            if latest and latest in values:
                return latest
            selector = max(values, key=_version_key, default="")
        elif selector == "previous":
            ordered = sorted(set(values), key=_version_key)
            if latest in ordered:
                latest_version = _version_key(latest)
                ordered = [value for value in ordered if _version_key(value) < latest_version]
            if not ordered:
                raise RegistryError("No previous version is available")
            return ordered[-1]
        if selector not in values:
            raise RegistryError(f"Version {selector} was not found")
        return selector

    async def download(self, artifact: Artifact) -> bytes:
        url_key = hashlib.sha256(artifact.url.encode()).hexdigest()
        index_path = self.cache_dir / "urls" / url_key[:2] / url_key
        lock = self._cache_locks.setdefault(url_key, asyncio.Lock())
        async with lock:
            if index_path.is_file():
                digest = (await asyncio.to_thread(index_path.read_text)).strip()
                if re.fullmatch(r"[a-f0-9]{64}", digest):
                    cache_path = self.cache_dir / "blobs" / digest[:2] / digest
                    if cache_path.is_file() and cache_path.stat().st_size <= self.max_download_bytes:
                        cached = await asyncio.to_thread(cache_path.read_bytes)
                        if hashlib.sha256(cached).hexdigest() == digest:
                            return cached
                index_path.unlink(missing_ok=True)

            total = 0
            chunks: list[bytes] = []
            allowed_hosts = (
                {"registry.npmjs.org"}
                if artifact.ecosystem == "npm"
                else {"files.pythonhosted.org"}
            )
            try:
                async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
                    current = artifact.url
                    for _ in range(4):
                        async with client.stream(
                            "GET", current, headers={"User-Agent": "PkgDiff/0.1"}
                        ) as response:
                            if response.status_code in {301, 302, 303, 307, 308}:
                                location = response.headers.get("location")
                                if not location:
                                    raise RegistryError("Artifact returned an invalid redirect")
                                current = _redirect_target(current, location, allowed_hosts)
                                continue
                            response.raise_for_status()
                            length = response.headers.get("content-length")
                            if length:
                                try:
                                    length = int(length)
                                except ValueError as exc:
                                    raise RegistryError("Registry returned an invalid content length") from exc
                                if length > self.max_download_bytes:
                                    raise RegistryError("Package download exceeds size limit")
                            async for chunk in response.aiter_bytes():
                                total += len(chunk)
                                if total > self.max_download_bytes:
                                    raise RegistryError("Package download exceeds size limit")
                                chunks.append(chunk)
                            break
                    else:
                        raise RegistryError("Artifact returned too many redirects")
            except httpx.HTTPError as exc:
                raise RegistryError("Package download failed") from exc
            payload = b"".join(chunks)
            digest = hashlib.sha256(payload).hexdigest()
            blob_path = self.cache_dir / "blobs" / digest[:2] / digest
            await asyncio.to_thread(blob_path.parent.mkdir, parents=True, exist_ok=True)
            await asyncio.to_thread(blob_path.write_bytes, payload)
            await asyncio.to_thread(index_path.parent.mkdir, parents=True, exist_ok=True)
            await asyncio.to_thread(index_path.write_text, digest)
            return payload

    async def dependency_signals(
        self, ecosystem: str, package_names: list[str]
    ) -> dict[str, dict[str, int | None]]:
        """Check release age and recent download counts for a bounded set of new dependencies."""
        selected = list(dict.fromkeys(package_names))[:8]

        async def inspect(package: str):
            try:
                validate_package_name(ecosystem, package)
                if ecosystem == "npm":
                    normalized = quote(package, safe="")
                    metadata_url = f"https://registry.npmjs.org/{normalized}"
                    downloads_url = f"https://api.npmjs.org/downloads/point/last-month/{normalized}"
                    metadata, download_info = await asyncio.gather(
                        self._json(metadata_url), self._json(downloads_url), return_exceptions=True
                    )
                    created = metadata.get("time", {}).get("created") if isinstance(metadata, dict) else None
                    downloads = download_info.get("downloads") if isinstance(download_info, dict) else None
                else:
                    normalized = re.sub(r"[-_.]+", "-", package).lower()
                    metadata_url = f"https://pypi.org/pypi/{quote(normalized, safe='')}/json"
                    downloads_url = f"https://pypistats.org/api/packages/{quote(normalized, safe='')}/recent"
                    metadata, download_info = await asyncio.gather(
                        self._json(metadata_url), self._json(downloads_url), return_exceptions=True
                    )
                    releases = metadata.get("releases", {}) if isinstance(metadata, dict) else {}
                    timestamps = sorted(
                        upload.get("upload_time_iso_8601")
                        for uploads in releases.values()
                        for upload in uploads
                        if upload.get("upload_time_iso_8601")
                    )
                    created = timestamps[0] if timestamps else None
                    downloads = (
                        download_info.get("data", {}).get("last_month")
                        if isinstance(download_info, dict)
                        else None
                    )
                age_days = None
                if created:
                    try:
                        published = datetime.fromisoformat(created.replace("Z", "+00:00"))
                        age_days = max(0, (datetime.now(timezone.utc) - published).days)
                    except (ValueError, TypeError):
                        pass
                try:
                    downloads = int(downloads) if downloads is not None else None
                except (TypeError, ValueError):
                    downloads = None
                if age_days is not None or downloads is not None:
                    return package, {"age_days": age_days, "downloads_last_month": downloads}
            except (RegistryError, httpx.HTTPError, ValueError, TypeError):
                return None
            return None

        results = await asyncio.gather(*(inspect(package) for package in selected))
        return {package: signals for result in results if result for package, signals in [result]}
