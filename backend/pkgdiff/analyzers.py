from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import math
import re
import tomllib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from pkgdiff.diffing import added_lines
from pkgdiff.models import DependencyChange, Finding
from pkgdiff.safe_extract import ExtractedFile
from packaging.requirements import InvalidRequirement, Requirement

_TOP_PACKAGES = json.loads((Path(__file__).parent / "top_packages.json").read_text())

SEVERITY_POINTS = {"critical": 30, "high": 20, "medium": 10, "low": 4, "info": 0}
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
URL_RE = re.compile(r"https?://[^\s\"'<>)}\]]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"(?<![@\w.])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:/[^\s\"'<>]*)?", re.I)
SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rb.gy"}
NETWORK_RE = re.compile(
    r"\b(?:https?\s*\.\s*(?:get|post|request)|requests\s*\.\s*(?:get|post|request|put|delete)|"
    r"urllib(?:\s*\.\s*request)?|socket\s*\.\s*(?:connect|create_connection)|"
    r"\bfetch\s*\(|XMLHttpRequest|(?:from|import)\s+(?:http|https|requests|urllib|socket)\b)",
    re.I,
)
OBFUSCATION_RE = re.compile(
    r"\b(?:eval|exec|compile|marshal\s*\.\s*loads)\s*\(|\bFunction\s*\(|"
    r"String\s*\.\s*fromCharCode\s*\(",
    re.I,
)
SENSITIVE_RE = re.compile(
    r"(?:~[/\\]\.ssh|\.aws[/\\]credentials|\.npmrc|"
    r"(?:Library[/\\]Application Support[/\\](?:Google[/\\]Chrome|Microsoft[/\\]Edge|Firefox)|"
    r"\.config[/\\](?:google-chrome|chromium)|\.mozilla[/\\]firefox|"
    r"AppData[/\\](?:Local[/\\](?:Google[/\\]Chrome|Microsoft[/\\]Edge)|Roaming[/\\]Mozilla[/\\]Firefox))|"
    r"(?:\.local[/\\]share[/\\]keyrings|Library[/\\]Keychains|clipboard|keychain))",
    re.I,
)
PROCESS_RE = re.compile(
    r"\b(?:child_process(?:\s*\.\s*(?:exec|execSync|spawn|spawnSync))?|"
    r"(?:from\s+['\"]child_process|require\s*\(\s*['\"]child_process|import\s+['\"]child_process)|"
    r"(?:from|import)\s+subprocess\b|"
    r"subprocess\s*\.\s*(?:run|Popen|call|check_call|check_output)|"
    r"os\s*\.\s*system|shell\s*=\s*True)\b",
    re.I,
)
ENV_ENUM_RE = re.compile(r"(?:Object\s*\.\s*keys\s*\(\s*process\s*\.\s*env|os\s*\.\s*environ\b)")
HIDDEN_EXTENSIONS = {".so", ".node", ".dll", ".dylib", ".exe", ".bin", ".wasm"}
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{96,}={0,2}(?![A-Za-z0-9+/])")
HEX_RE = re.compile(r"(?<![0-9a-f])[0-9a-f]{96,}(?![0-9a-f])", re.I)


def _finding(
    rule: str,
    severity: str,
    title: str,
    evidence: str,
    *,
    file: str | None = None,
    line: int | None = None,
    confidence: float = 0.8,
) -> Finding:
    stable = hashlib.sha256(f"{rule}:{file}:{line}:{evidence}".encode()).hexdigest()[:12]
    return Finding(
        id=stable,
        rule=rule,
        severity=severity,  # type: ignore[arg-type]
        title=title,
        description=title,
        evidence=evidence[:500],
        file=file,
        line=line,
        confidence=confidence,
        points=SEVERITY_POINTS[severity],
    )


def _text(file: ExtractedFile | None) -> str:
    if file is None or b"\x00" in file.content[:8192]:
        return ""
    return file.content.decode("utf-8", errors="replace")


def _manifest(files: dict[str, ExtractedFile], basename: str) -> tuple[str | None, dict[str, Any]]:
    candidates = sorted(
        ((path, file) for path, file in files.items() if PurePosixPath(path).name == basename),
        key=lambda item: len(PurePosixPath(item[0]).parts),
    )
    for path, file in candidates:
        try:
            return path, json.loads(file.content)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
    return None, {}


def _levenshtein(left: str, right: str) -> int:
    row = list(range(len(right) + 1))
    for i, char_left in enumerate(left, 1):
        next_row = [i]
        for j, char_right in enumerate(right, 1):
            next_row.append(min(next_row[-1] + 1, row[j] + 1, row[j - 1] + (char_left != char_right)))
        row = next_row
    return row[-1]


def _entropy(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _raw_ip(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _line_of(files: dict[str, ExtractedFile], path: str | None, token: str) -> int | None:
    if not path or path not in files:
        return None
    for number, line in enumerate(_text(files[path]).splitlines(), 1):
        if token.lower() in line.lower():
            return number
    return None


def _python_call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _python_call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _python_ast_findings(path: str, old_text: str, new_text: str) -> list[Finding]:
    try:
        old_tree = ast.parse(old_text) if old_text else ast.Module(body=[], type_ignores=[])
        new_tree = ast.parse(new_text)
    except (SyntaxError, ValueError):
        return []

    def is_candidate(node: ast.AST) -> bool:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            modules = (
                [item.name for item in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
            )
            return any(
                name.split(".")[0] in {"http", "https", "requests", "urllib", "socket"}
                for name in modules
            )
        if isinstance(node, ast.Call):
            return _python_call_name(node.func) in {
                "eval", "exec", "compile", "marshal.loads",
                "os.system", "subprocess.run", "subprocess.Popen", "subprocess.call",
                "subprocess.check_call", "subprocess.check_output",
                "fetch", "XMLHttpRequest", "requests.get", "requests.post",
                "urllib.request.urlopen", "socket.connect",
            }
        return False

    old_signatures = {
        ast.dump(node, include_attributes=False)
        for node in ast.walk(old_tree)
        if is_candidate(node)
    }
    findings: list[Finding] = []
    for node in ast.walk(new_tree):
        if not is_candidate(node) or ast.dump(node, include_attributes=False) in old_signatures:
            continue
        evidence = ast.get_source_segment(new_text, node) or ast.dump(node, include_attributes=False)
        rule = None
        severity = "medium"
        title = "New Python static-analysis signal"
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            rule, title = "network", "New network-related Python import"
        elif isinstance(node, ast.Call):
            name = _python_call_name(node.func)
            if name in {"eval", "exec", "compile", "marshal.loads"}:
                rule, severity, title = "obfuscation", "high", "Dynamic code execution primitive"
            elif name in {
                "os.system", "subprocess.run", "subprocess.Popen", "subprocess.call",
                "subprocess.check_call", "subprocess.check_output",
            }:
                rule, severity, title = "process-execution", "high", "New process execution behavior"
            elif name in {
                "fetch", "XMLHttpRequest", "requests.get", "requests.post",
                "urllib.request.urlopen", "socket.connect",
            }:
                rule, title = "network", "New network behavior"
        if rule:
            findings.append(
                _finding(rule, severity, title, evidence, file=path, line=getattr(node, "lineno", None), confidence=0.9)
            )
    return findings


def _js_ast_findings(path: str, old_text: str, new_text: str) -> list[Finding]:
    import esprima

    try:
        old_tree = esprima.parseModule(old_text, {"tolerant": True}) if old_text else None
        new_tree = esprima.parseModule(new_text, {"loc": True, "tolerant": True})
    except esprima.Error:
        return []

    def nodes(tree):
        stack = [tree]
        while stack:
            value = stack.pop()
            if isinstance(value, dict):
                yield value
                stack.extend(value.values())
            elif isinstance(value, list):
                stack.extend(value)

    def signature(node):
        def strip_locations(value):
            if isinstance(value, dict):
                return {
                    key: strip_locations(child)
                    for key, child in value.items()
                    if key not in {"loc", "range"}
                }
            if isinstance(value, list):
                return [strip_locations(child) for child in value]
            return value

        return json.dumps(strip_locations(node), sort_keys=True)

    old_signatures = {signature(node) for node in nodes(old_tree.toDict())} if old_tree else set()
    findings: list[Finding] = []
    for node in nodes(new_tree.toDict()):
        if node.get("type") != "CallExpression" or signature(node) in old_signatures:
            continue
        callee = node.get("callee", {})
        name = callee.get("name", "")
        if callee.get("type") == "MemberExpression":
            prop = callee.get("property", {})
            name = f"{callee.get('object', {}).get('name', '')}.{prop.get('name', '')}"
        rule = None
        severity = "medium"
        title = "New JavaScript static-analysis signal"
        if name in {"eval", "Function", "String.fromCharCode"}:
            rule, severity, title = "obfuscation", "high", "Dynamic code execution or obfuscation primitive"
        elif name == "fetch" or name.endswith((".get", ".post", ".request")):
            rule, title = "network", "New network behavior"
        elif name.startswith("child_process.") and name.split(".")[-1] in {"exec", "execSync", "spawn", "spawnSync"}:
            rule, severity, title = "process-execution", "high", "New process execution behavior"
        if rule:
            line = node.get("loc", {}).get("start", {}).get("line")
            findings.append(_finding(rule, severity, title, name, file=path, line=line, confidence=0.85))
    return findings


def _metadata_finding(
    findings: list[Finding], severity: str, title: str, evidence: str, file: str
) -> None:
    findings.append(_finding("metadata", severity, title, evidence, file=file, confidence=0.9))


def _analyze_metadata(
    old_info: dict[str, Any],
    new_info: dict[str, Any],
    ecosystem: str,
    old_files: dict[str, ExtractedFile],
    new_files: dict[str, ExtractedFile],
    dependency_signals: dict[str, dict[str, int | None]] | None = None,
) -> tuple[list[Finding], list[DependencyChange]]:
    findings: list[Finding] = []
    old_manifest_path, old_manifest = _manifest(old_files, "package.json")
    new_manifest_path, new_manifest = _manifest(new_files, "package.json")
    old_py_path, old_py = _manifest(old_files, "METADATA")
    new_py_path, new_py = _manifest(new_files, "METADATA")

    if ecosystem == "npm":
        old_repository = old_info.get("repository", old_manifest.get("repository"))
        new_repository = new_info.get("repository", new_manifest.get("repository"))
        old_license = old_info.get("license", old_manifest.get("license"))
        new_license = new_info.get("license", new_manifest.get("license"))
        old_maintainers = sorted(m.get("name", "") for m in old_info.get("maintainers", []) if isinstance(m, dict))
        new_maintainers = sorted(m.get("name", "") for m in new_info.get("maintainers", []) if isinstance(m, dict))
        old_deps = old_manifest.get("dependencies", {})
        new_deps = new_manifest.get("dependencies", {})
        manifest_path = new_manifest_path or old_manifest_path or "package.json"
    else:
        old_package = old_info.get("name", "")
        new_package = new_info.get("name", "")
        old_repository = old_info.get("project_urls", old_info.get("project_url", {}))
        new_repository = new_info.get("project_urls", new_info.get("project_url", {}))
        old_license = old_info.get("license")
        new_license = new_info.get("license")
        old_maintainers = sorted(filter(None, [old_info.get("author_email"), old_info.get("maintainer_email")]))
        new_maintainers = sorted(filter(None, [new_info.get("author_email"), new_info.get("maintainer_email")]))
        def requirements(values):
            output = {}
            for value in values or []:
                requirement = str(value)
                try:
                    name = Requirement(requirement).name
                except InvalidRequirement:
                    name = requirement.split()[0]
                output[name] = requirement
            return output

        old_deps = requirements(old_info.get("requires_dist"))
        new_deps = requirements(new_info.get("requires_dist"))
        manifest_path = new_py_path or old_py_path or "METADATA"

    if old_repository != new_repository and (old_repository or new_repository):
        _metadata_finding(findings, "medium", "Repository URL changed", f"{old_repository!r} → {new_repository!r}", manifest_path)
        findings[-1].line = _line_of(new_files, manifest_path, "repository")
    if old_license != new_license and (old_license or new_license):
        _metadata_finding(findings, "low", "License changed", f"{old_license!r} → {new_license!r}", manifest_path)
        findings[-1].line = _line_of(new_files, manifest_path, "license")
    added_maintainers = sorted(set(new_maintainers) - set(old_maintainers))
    if added_maintainers:
        _metadata_finding(findings, "low", "New maintainer metadata", ", ".join(added_maintainers), manifest_path)
        findings[-1].line = _line_of(new_files, manifest_path, added_maintainers[0])

    dependency_changes: list[DependencyChange] = []
    for name in sorted(set(new_deps) - set(old_deps)):
        typosquat = next(
            (
                popular for popular in _TOP_PACKAGES.get(ecosystem, [])
                if name.lower() != popular.lower()
                and _levenshtein(name.lower(), popular.lower()) <= max(1, len(popular) // 5)
                and abs(len(name) - len(popular)) <= 2
            ),
            None,
        )
        dependency_changes.append(
            DependencyChange(
                name=name,
                new_spec=str(new_deps[name]),
                likely_typosquat_of=typosquat,
                age_days=(dependency_signals or {}).get(name, {}).get("age_days"),
                downloads_last_month=(dependency_signals or {}).get(name, {}).get("downloads_last_month"),
                registry_checked=name in (dependency_signals or {}),
            )
        )
        signals = (dependency_signals or {}).get(name, {})
        signal_evidence = []
        if signals.get("age_days") is not None:
            signal_evidence.append(f"published {signals['age_days']} days ago")
        if signals.get("downloads_last_month") is not None:
            signal_evidence.append(f"{signals['downloads_last_month']} downloads last month")
        evidence = f"{name} added (spec {new_deps[name]!s})"
        if signal_evidence:
            evidence += "; " + ", ".join(signal_evidence)
        else:
            evidence += "; registry age/download signals unavailable"
        suspicious_signals = (
            signals.get("age_days") is not None and signals["age_days"] <= 30
        ) or (
            signals.get("downloads_last_month") is not None and signals["downloads_last_month"] < 100
        )
        findings.append(
            _finding(
                "typosquat" if typosquat else "metadata",
                "high" if typosquat else "medium" if suspicious_signals else "low",
                "Dependency resembles a popular package" if typosquat else "New dependency added",
                evidence,
                file=manifest_path,
                line=_line_of(new_files, manifest_path, name),
                confidence=0.75 if typosquat else 0.65,
            )
        )
    for name in sorted(set(old_deps) & set(new_deps)):
        if old_deps[name] != new_deps[name]:
            dependency_changes.append(
                DependencyChange(name=name, old_spec=str(old_deps[name]), new_spec=str(new_deps[name]))
            )
    return findings, dependency_changes


def _new_manifest_scripts(
    old_files: dict[str, ExtractedFile], new_files: dict[str, ExtractedFile]
) -> list[Finding]:
    findings: list[Finding] = []
    old_path, old_manifest = _manifest(old_files, "package.json")
    new_path, new_manifest = _manifest(new_files, "package.json")
    scripts = new_manifest.get("scripts", {})
    old_scripts = old_manifest.get("scripts", {})
    for hook in ("preinstall", "install", "postinstall"):
        command = scripts.get(hook)
        if command and command != old_scripts.get(hook):
            findings.append(
                _finding(
                    "install-time",
                    "high",
                    f"Install hook {hook} added or changed",
                    f"{hook}: {command}",
                    file=new_path or old_path or "package.json",
                    line=_line_of(new_files, new_path, hook),
                    confidence=0.95,
                )
            )

    for path, file in new_files.items():
        basename = PurePosixPath(path).name
        if basename == "setup.py":
            new_text = _text(file)
            old_text = _text(old_files.get(path))
            new_cmdclass = re.search(r"\bcmdclass\s*=\s*([^\n]+)", new_text)
            old_cmdclass = re.search(r"\bcmdclass\s*=\s*([^\n]+)", old_text)
            if new_cmdclass and (not old_cmdclass or new_cmdclass.group(1) != old_cmdclass.group(1)):
                findings.append(
                    _finding("install-time", "high", "setup.py command override added", "cmdclass assignment introduced", file=path, line=_line_of(new_files, path, "cmdclass"), confidence=0.9)
                )
            new_entries = re.search(
                r"console_scripts\s*['\"]?\s*:\s*(\[[^\]]*\]|['\"][^'\"]*['\"])",
                new_text,
                re.S,
            )
            old_entries = re.search(
                r"console_scripts\s*['\"]?\s*:\s*(\[[^\]]*\]|['\"][^'\"]*['\"])",
                old_text,
                re.S,
            )
            if new_entries and (not old_entries or new_entries.group(1) != old_entries.group(1)):
                findings.append(
                    _finding("install-time", "medium", "Python console entry point added", "setup.py now declares entry_points or console_scripts", file=path, line=_line_of(new_files, path, "console_scripts"), confidence=0.85)
                )
        elif basename == "pyproject.toml":
            text = _text(file)
            old_text = _text(old_files.get(path))
            try:
                new_scripts = tomllib.loads(text).get("project", {}).get("scripts", {})
                old_scripts = tomllib.loads(old_text).get("project", {}).get("scripts", {}) if old_text else {}
            except tomllib.TOMLDecodeError:
                new_scripts, old_scripts = {}, {}
            changed_scripts = {key: value for key, value in new_scripts.items() if old_scripts.get(key) != value}
            if changed_scripts:
                findings.append(
                    _finding("install-time", "medium", "Python console entry point added or changed", str(changed_scripts), file=path, line=_line_of(new_files, path, "[project.scripts]"), confidence=0.85)
                )

    if new_manifest.get("bin") and new_manifest.get("bin") != old_manifest.get("bin"):
        # A new command-line entry is relevant, but is not by itself proof of execution during install.
        findings.append(
            _finding("install-time", "low", "New npm executable entry point", str(new_manifest["bin"]), file=new_path, confidence=0.7)
        )
    return findings


def _line_findings(
    old_files: dict[str, ExtractedFile],
    new_files: dict[str, ExtractedFile],
    entropy_threshold: float,
    changed_paths: set[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    package_previously_readable = any(
        b"\x00" not in item.content[:8192] and item.content.count(b"\n") > 10
        for item in old_files.values()
    )
    for path in sorted(changed_paths if changed_paths is not None else new_files):
        if path not in new_files:
            continue
        old_file = old_files.get(path)
        new_file = new_files[path]
        content = _text(new_file)
        if not content:
            continue
        lines = added_lines(old_file.content if old_file else None, new_file.content)
        added_content = "\n".join(line for _, line in lines)
        if path.endswith(".py") and any(
            pattern.search(added_content)
            for pattern in (NETWORK_RE, OBFUSCATION_RE, PROCESS_RE)
        ):
            findings.extend(_python_ast_findings(path, _text(old_file), content))
        elif path.endswith((".js", ".mjs", ".cjs")):
            findings.extend(_js_ast_findings(path, _text(old_file), content))
        for line_number, line in lines:
            if NETWORK_RE.search(line):
                findings.append(_finding("network", "medium", "New network behavior", line.strip(), file=path, line=line_number))
            urls = URL_RE.findall(line)
            ips = IP_RE.findall(line)
            domains = [
                match.group(0)
                for match in DOMAIN_RE.finditer(line)
                if not line[match.end():].lstrip().startswith("(")
            ]
            for address in dict.fromkeys(urls + ips + domains):
                try:
                    parsed = urlsplit(address if "://" in address else f"https://{address}")
                    host = (parsed.hostname or "").lower()
                except ValueError:
                    host = ""
                raw_ip = address in ips or _raw_ip(host)
                severity = "high" if raw_ip or host in SHORTENERS else "low"
                findings.append(
                    _finding(
                        "network",
                        severity,
                        "Hardcoded network destination",
                        f"Added destination: {address}" + (" (raw IP address)" if raw_ip else " (URL shortener)" if host in SHORTENERS else ""),
                        file=path,
                        line=line_number,
                        confidence=0.85,
                    )
                )
            if OBFUSCATION_RE.search(line):
                findings.append(_finding("obfuscation", "high", "Dynamic code execution primitive", line.strip(), file=path, line=line_number))
            if BASE64_RE.search(line) or HEX_RE.search(line) or (len(line) >= 48 and _entropy(line) >= entropy_threshold):
                findings.append(_finding("obfuscation", "medium", "Potential encoded or high-entropy string", f"Entropy { _entropy(line):.2f}: {line[:160]}", file=path, line=line_number))
            if SENSITIVE_RE.search(line) or ENV_ENUM_RE.search(line):
                findings.append(_finding("sensitive-access", "high", "Sensitive file or environment access", line.strip(), file=path, line=line_number))
            if re.search(r"\b(?:navigator\s*\.\s*clipboard|clipboardy|keytar|keychain)\b", line, re.I):
                findings.append(_finding("sensitive-access", "medium", "Clipboard or keychain access", line.strip(), file=path, line=line_number))
            if PROCESS_RE.search(line):
                findings.append(_finding("process-execution", "high", "New process execution behavior", line.strip(), file=path, line=line_number))

        if len(content) > 2500 and "\n" not in content.strip():
            old_text = _text(old_file)
            if len(old_text.splitlines()) > 10 or (old_file is None and package_previously_readable):
                findings.append(_finding("obfuscation", "medium", "New minified source file", f"{len(content)} characters on one line; previous version had {len(old_text.splitlines())} lines", file=path))

    for path in sorted(changed_paths if changed_paths is not None else new_files):
        file = new_files.get(path)
        if file is None:
            continue
        if path not in old_files and PurePosixPath(path).suffix.lower() in HIDDEN_EXTENSIONS:
            findings.append(_finding("binary-change", "medium", "New binary artifact", f"Added {PurePosixPath(path).suffix} file", file=path, confidence=0.95))
        elif path not in old_files and PurePosixPath(path).name.startswith("."):
            findings.append(_finding("binary-change", "low", "New hidden file", "Added hidden file", file=path))
        elif path in old_files and bool(file.mode & 0o111) != bool(old_files[path].mode & 0o111):
            findings.append(_finding("binary-change", "medium", "Executable permission changed", f"Mode changed from {oct(old_files[path].mode)} to {oct(file.mode)}", file=path))
    return findings


def _dormancy_finding(
    old_info: dict[str, Any], new_info: dict[str, Any], ecosystem: str
) -> Finding | None:
    if ecosystem == "npm":
        times = new_info.get("time", {})
        old_time = times.get(old_info.get("version"))
        new_time = times.get(new_info.get("version"))
    else:
        old_time = old_info.get("upload_time_iso_8601")
        new_time = new_info.get("upload_time_iso_8601")
    try:
        if not old_time or not new_time:
            return None
        before = datetime.fromisoformat(old_time.replace("Z", "+00:00"))
        after = datetime.fromisoformat(new_time.replace("Z", "+00:00"))
        if (after - before).days >= 730:
            return _finding("metadata", "medium", "Version published after long dormancy", f"Gap of {(after - before).days} days between releases", confidence=0.7)
    except (ValueError, TypeError):
        return None
    return None


def analyze(
    old_files: dict[str, ExtractedFile],
    new_files: dict[str, ExtractedFile],
    *,
    ecosystem: str,
    old_info: dict[str, Any],
    new_info: dict[str, Any],
    entropy_threshold: float = 4.5,
    dependency_signals: dict[str, dict[str, int | None]] | None = None,
    changed_paths: set[str] | None = None,
) -> tuple[list[Finding], list[DependencyChange], list[str]]:
    findings = _new_manifest_scripts(old_files, new_files)
    findings.extend(_line_findings(old_files, new_files, entropy_threshold, changed_paths))
    metadata_findings, dependencies = _analyze_metadata(
        old_info, new_info, ecosystem, old_files, new_files, dependency_signals
    )
    findings.extend(metadata_findings)
    dormancy = _dormancy_finding(old_info, new_info, ecosystem)
    if dormancy:
        findings.append(dormancy)

    notes: list[str] = []
    if any(change.likely_typosquat_of for change in dependencies):
        notes.append("Typosquat checks use a bundled popularity list; false positives are possible.")
    if any(not dependency.registry_checked for dependency in dependencies if dependency.new_spec):
        notes.append("Some dependency age/download signals were unavailable from registries; verify new dependencies manually.")
    if any(dependency.registry_checked for dependency in dependencies):
        notes.append("Dependency age and download counts are weak signals, not proof of malicious activity.")
    if not findings:
        notes.append("No configured red flags were found. Static analysis cannot establish that a package is safe.")
    deduplicated = {finding.id: finding for finding in findings}
    return sorted(deduplicated.values(), key=lambda item: (-item.points, item.rule, item.file or "", item.line or 0)), dependencies, notes
