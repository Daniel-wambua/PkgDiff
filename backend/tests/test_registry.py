import pytest

from pkgdiff.registry import RegistryError, RegistryClient, _redirect_target, validate_package_name


def test_package_names_are_validated_per_ecosystem():
    validate_package_name("npm", "@scope/pkg-name")
    validate_package_name("PyPI", "package_name")
    with pytest.raises(RegistryError):
        validate_package_name("npm", "../package")
    with pytest.raises(RegistryError):
        validate_package_name("PyPI", "package/name")


def test_latest_and_previous_version_selection():
    versions = ["1.0.0", "1.1.0", "2.0.0"]
    assert RegistryClient._select_version("latest", versions, "2.0.0") == "2.0.0"
    assert RegistryClient._select_version("previous", versions, "2.0.0") == "1.1.0"
    with pytest.raises(RegistryError, match="not found"):
        RegistryClient._select_version("3.0.0", versions, "2.0.0")


def test_previous_version_ignores_versions_newer_than_latest_tag():
    versions = ["1.0.0", "1.1.0", "2.0.0", "2.2.0.dev1"]

    assert RegistryClient._select_version("previous", versions, "2.0.0") == "1.1.0"


@pytest.mark.parametrize(
    "location",
    [
        "http://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data",
        "https://attacker.invalid/file",
        "https://[::1",
    ],
)
def test_redirect_target_rejects_non_registry_hosts(location):
    with pytest.raises(RegistryError):
        _redirect_target(
            "https://registry.npmjs.org/pkg",
            location,
            {"registry.npmjs.org", "files.pythonhosted.org"},
        )


def test_redirect_target_allows_https_within_registry_hosts():
    assert _redirect_target(
        "https://registry.npmjs.org/pkg",
        "/pkg/-/pkg-1.0.0.tgz",
        {"registry.npmjs.org"},
    ) == "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz"


@pytest.mark.asyncio
async def test_json_metadata_response_is_decoded(monkeypatch, tmp_path):
    class Response:
        status_code = 200
        headers = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        def raise_for_status(self):
            return None

        async def aiter_bytes(self):
            yield b'{"name":"demo"}'

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        def stream(self, *_args, **_kwargs):
            return Response()

    monkeypatch.setattr("pkgdiff.registry.httpx.AsyncClient", lambda **_kwargs: Client())
    registry = RegistryClient(tmp_path, 1024)
    assert await registry._json("https://registry.npmjs.org/demo") == {"name": "demo"}


@pytest.mark.asyncio
async def test_resolve_many_fetches_npm_metadata_once(monkeypatch, tmp_path):
    calls = []

    async def get_json(url):
        calls.append(url)
        return {
            "versions": {
                "1.0.0": {"dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"}},
                "2.0.0": {"dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-2.0.0.tgz"}},
            },
            "dist-tags": {"latest": "2.0.0"},
        }

    monkeypatch.setattr(RegistryClient, "_json", lambda self, url: get_json(url))
    registry = RegistryClient(tmp_path, 1024)

    artifacts = await registry.resolve_many("npm", "demo", ["latest", "previous"])

    assert [artifact.version for artifact in artifacts] == ["2.0.0", "1.0.0"]
    assert len(calls) == 1
