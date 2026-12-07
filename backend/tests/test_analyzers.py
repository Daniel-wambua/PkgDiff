from __future__ import annotations

from pathlib import Path

import pytest

from pkgdiff.analyzers import analyze
from pkgdiff.safe_extract import ExtractedFile


EMPTY_INFO = {"name": "demo", "version": "1.0.0"}


def run(old, new, ecosystem="npm", old_info=None, new_info=None, threshold=4.5):
    return analyze(
        old,
        new,
        ecosystem=ecosystem,
        old_info=old_info or EMPTY_INFO,
        new_info=new_info or EMPTY_INFO,
        entropy_threshold=threshold,
    )[0]


@pytest.mark.parametrize(
    ("source", "expected_rule"),
    [
        ("fetch('https://example.com')", "network"),
        ("eval(payload)", "obfuscation"),
        ("open('~/.ssh/id_rsa')", "sensitive-access"),
        ("subprocess.run(['id'])", "process-execution"),
    ],
)
def test_added_behavior_rules_have_positive_and_negative_cases(source, expected_rule):
    path = "src/index.js"
    original = {path: ExtractedFile(b"const start = true;\n", 0o644)}
    positive = {path: ExtractedFile(f"const start = true;\n{source}\n".encode(), 0o644)}
    negative = {path: ExtractedFile(b"const start = true;\nconsole.log('hello');\n", 0o644)}
    assert any(item.rule == expected_rule for item in run(original, positive))
    assert not any(item.rule == expected_rule for item in run(original, negative))


def test_install_hook_rule_positive_and_negative():
    old = {"package.json": ExtractedFile(b'{"scripts":{}}', 0o644)}
    positive = {"package.json": ExtractedFile(b'{"scripts":{"postinstall":"node setup.js"}}', 0o644)}
    negative = {"package.json": ExtractedFile(b'{"scripts":{"test":"node test.js"}}', 0o644)}
    assert any(item.rule == "install-time" for item in run(old, positive))
    assert not any(item.rule == "install-time" for item in run(old, negative))


def test_python_console_script_rule_positive_and_negative():
    old = {"pyproject.toml": ExtractedFile(b"[project]\nname='demo'\n", 0o644)}
    positive = {
        "pyproject.toml": ExtractedFile(
            b"[project]\nname='demo'\n[project.scripts]\ndemo='demo:main'\n", 0o644
        )
    }
    negative = {"pyproject.toml": ExtractedFile(b"[project]\nname='demo'\nversion='1.0'\n", 0o644)}
    assert any(item.rule == "install-time" for item in run(old, positive, ecosystem="PyPI"))
    assert not any(item.rule == "install-time" for item in run(old, negative, ecosystem="PyPI"))


def test_raw_ip_and_shortener_are_high_severity_destinations():
    old = {"app.js": ExtractedFile(b"const ok = true;\n", 0o644)}
    new = {
        "app.js": ExtractedFile(
            b"const ok = true;\nconst endpoint = 'http://8.8.8.8';\nconst redirect = 'https://bit.ly/abc';\n",
            0o644,
        )
    }
    findings = run(old, new)
    destinations = [item for item in findings if item.title == "Hardcoded network destination"]
    assert any(item.severity == "high" and "raw IP address" in item.evidence for item in destinations)
    assert any(item.severity == "high" and "URL shortener" in item.evidence for item in destinations)
    assert not any(item.title == "Hardcoded network destination" for item in run(old, old))


def test_malformed_ipv6_url_in_package_source_does_not_abort_analysis():
    old = {"client.py": ExtractedFile(b"endpoint = None\n", 0o644)}
    new = {"client.py": ExtractedFile(b'endpoint = "https://[::1"\n', 0o644)}

    findings = run(old, new, ecosystem="PyPI")

    assert any(item.title == "Hardcoded network destination" for item in findings)


def test_python_ast_finding_detects_new_network_import():
    old = {"client.py": ExtractedFile(b"import json\n", 0o644)}
    new = {"client.py": ExtractedFile(b"import json\nimport urllib.request\n", 0o644)}

    findings = run(old, new, ecosystem="PyPI")

    assert any(item.rule == "network" and item.line == 2 for item in findings)


def test_sensitive_environment_enumeration():
    assert any(
        item.rule == "sensitive-access"
        for item in run({}, {"app.js": ExtractedFile(b"Object.keys(process.env);\n", 0o644)})
    )
    assert not any(
        item.rule == "sensitive-access"
        for item in run({}, {"app.js": ExtractedFile(b"const greeting = 'hello';\n", 0o644)})
    )


def test_binary_and_executable_file_changes():
    old = {"run.sh": ExtractedFile(b"echo ok\n", 0o644)}
    new = {
        "run.sh": ExtractedFile(b"echo ok\n", 0o755),
        "addon.node": ExtractedFile(b"\x00binary", 0o644),
    }
    rules = {item.rule for item in run(old, new)}
    assert "binary-change" in rules
    assert "binary-change" not in {item.rule for item in run(old, old)}


def test_hidden_file_addition_is_reported():
    assert any(
        item.title == "New hidden file"
        for item in run({}, {".config": ExtractedFile(b"setting=true\n", 0o644)})
    )
    assert not any(
        item.title == "New hidden file"
        for item in run({}, {"config": ExtractedFile(b"setting=true\n", 0o644)})
    )


def test_new_minified_source_in_previously_readable_package():
    old = {
        "readme.js": ExtractedFile(("\n".join(f"const line{index} = {index};" for index in range(12))).encode(), 0o644)
    }
    minified = {"bundle.js": ExtractedFile(("x" * 2600).encode(), 0o644)}
    assert any(item.title == "New minified source file" for item in run(old, minified))
    assert not any(item.title == "New minified source file" for item in run(old, old))


def test_metadata_and_typosquat_rules():
    old = {"package.json": ExtractedFile(b'{"dependencies":{"react":"^18"}}', 0o644)}
    new = {"package.json": ExtractedFile(b'{"dependencies":{"react":"^18","lodas":"^4"}}', 0o644)}
    findings = run(old, new)
    assert any(item.rule == "typosquat" for item in findings)
    unchanged = run(old, old)
    assert not any(item.rule in {"typosquat", "metadata"} for item in unchanged)


def test_repository_license_and_maintainer_metadata_changes():
    old_info = {
        "repository": "https://example.com/old",
        "license": "MIT",
        "maintainers": [{"name": "original"}],
    }
    new_info = {
        "repository": None,
        "license": None,
        "maintainers": [{"name": "original"}, {"name": "new-maintainer"}],
    }
    findings, _, _ = analyze(
        {}, {},
        ecosystem="npm",
        old_info=old_info,
        new_info=new_info,
    )
    titles = {item.title for item in findings}
    assert {"Repository URL changed", "License changed", "New maintainer metadata"} <= titles

    unchanged, _, _ = analyze(
        {}, {},
        ecosystem="npm",
        old_info=old_info,
        new_info=old_info,
    )
    assert not any(
        item.title in {"Repository URL changed", "License changed", "New maintainer metadata"}
        for item in unchanged
    )


def test_new_non_typosquat_dependency_is_a_metadata_finding():
    old = {"package.json": ExtractedFile(b'{"dependencies":{}}', 0o644)}
    new = {"package.json": ExtractedFile(b'{"dependencies":{"brand-new-lib":"^1"}}', 0o644)}
    assert any(item.rule == "metadata" for item in run(old, new))
    assert not any(item.rule == "metadata" for item in run(old, old))


def test_new_dependency_registry_signals_are_attached_to_the_finding():
    old = {"package.json": ExtractedFile(b'{"dependencies":{}}', 0o644)}
    new = {"package.json": ExtractedFile(b'{"dependencies":{"brand-new-lib":"^1"}}', 0o644)}
    findings, dependencies, _ = analyze(
        old,
        new,
        ecosystem="npm",
        old_info=EMPTY_INFO,
        new_info=EMPTY_INFO,
        dependency_signals={"brand-new-lib": {"age_days": 4, "downloads_last_month": 12}},
    )
    dependency = dependencies[0]
    assert dependency.registry_checked
    assert dependency.age_days == 4
    assert dependency.downloads_last_month == 12
    assert any(item.rule == "metadata" and item.severity == "medium" for item in findings)

    plain_findings, plain_dependencies, _ = analyze(
        old,
        new,
        ecosystem="npm",
        old_info=EMPTY_INFO,
        new_info=EMPTY_INFO,
    )
    assert not plain_dependencies[0].registry_checked
    assert any(item.rule == "metadata" and item.severity == "low" for item in plain_findings)


def test_python_setup_cmdclass_added():
    old = {"setup.py": ExtractedFile(b"from setuptools import setup\nsetup(name='demo')\n", 0o644)}
    new = {"setup.py": ExtractedFile(b"from setuptools import setup\nsetup(cmdclass={'build': Build})\n", 0o644)}
    assert any(item.rule == "install-time" for item in run(old, new, ecosystem="PyPI"))
    assert not any(item.rule == "install-time" for item in run(old, old, ecosystem="PyPI"))


def test_configurable_entropy_detection():
    line = "const secret = 'aB3dE6gH9jK2mN5pQ8sT1vW4xY7zA0cD3fG6hJ9kL2nP5rS8tV1wX4yZ7';"
    old = {"app.js": ExtractedFile(b"const ready = true;\n", 0o644)}
    new = {"app.js": ExtractedFile(f"const ready = true;\n{line}\n".encode(), 0o644)}
    assert any(item.rule == "obfuscation" for item in run(old, new, threshold=1.0))
    assert not any(item.rule == "obfuscation" for item in run(old, new, threshold=8.0))


def test_python_metadata_dependency_change():
    old = {}
    new = {}
    findings = run(
        old,
        new,
        ecosystem="PyPI",
        old_info={"name": "demo", "requires_dist": []},
        new_info={"name": "demo", "requires_dist": ["request>=2"]},
    )
    assert any(item.rule == "typosquat" for item in findings)
    assert not any(
        item.rule == "typosquat"
        for item in run(old, new, ecosystem="PyPI", old_info={"requires_dist": []}, new_info={"requires_dist": []})
    )


def test_dormancy_rule_positive_and_negative():
    old_info = {"version": "1.0.0", "time": {"1.0.0": "2020-01-01T00:00:00Z"}}
    new_info = {"version": "2.0.0", "time": {"1.0.0": "2020-01-01T00:00:00Z", "2.0.0": "2023-01-01T00:00:00Z"}}
    assert any(item.title == "Version published after long dormancy" for item in run({}, {}, old_info=old_info, new_info=new_info))
    assert not any(
        item.title == "Version published after long dormancy"
        for item in run({}, {}, old_info=EMPTY_INFO, new_info=EMPTY_INFO)
    )


def test_local_fake_package_diff_fixture():
    root = Path(__file__).parent / "fixtures"

    def load(directory):
        return {
            path.relative_to(directory).as_posix(): ExtractedFile(path.read_bytes(), 0o644)
            for path in directory.rglob("*")
            if path.is_file()
        }

    old = load(root / "npm-1.0.0")
    new = load(root / "npm-1.1.0")
    findings, dependencies, _ = analyze(
        old,
        new,
        ecosystem="npm",
        old_info={"name": "sample-widget", "version": "1.0.0"},
        new_info={"name": "sample-widget", "version": "1.1.0"},
    )
    rules = {finding.rule for finding in findings}
    assert {"install-time", "network", "obfuscation", "process-execution", "sensitive-access", "metadata", "typosquat"} <= rules
    assert any(dependency.name == "lodas" and dependency.likely_typosquat_of == "lodash" for dependency in dependencies)
