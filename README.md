<div align="center">
  <img src="frontend/public/pkgdiff-logo.svg" alt="PkgDiff" width="300">
  <p><strong>See what changed between package releases-and what deserves a closer look.</strong></p>
  <p>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white" alt="Python 3.12 or newer"></a>
    <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/Node.js-20%2B-339933?logo=nodedotjs&logoColor=white" alt="Node.js 20 or newer"></a>
    <a href="https://fastapi.tiangolo.com/"><img src="https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white" alt="FastAPI"></a>
    <a href="https://react.dev/"><img src="https://img.shields.io/badge/UI-React-61DAFB?logo=react&logoColor=black" alt="React"></a>
  </p>
</div>

PkgDiff compares two npm or PyPI releases and reports static supply-chain risk signals. It downloads package artifacts, safely extracts regular files, compares source and metadata, and links weighted findings to their evidence. **Downloaded package code is never installed, imported, or executed.** Scores are heuristics, not proof of malicious intent or safety.

## What it does

- Compares release files and package metadata.
- Flags changes such as install hooks, new network behavior, dynamic execution, sensitive-path access, and dependency changes.
- Shows file-level diffs and findings linked to evidence.
- Saves reports locally so they can be reopened or shared by link.
- Handles packages as untrusted data; it does not run package code.

## Quick start

Requirements: Python 3.12+, Node.js 20+, and npm.

### Start the API

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"
uvicorn app.main:app --reload
```

If creating the virtual environment fails because `venv` is unavailable, install your distribution's `python3-venv` package first.

### Start the frontend

In another terminal:

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173>. Vite proxies `/api` requests to the FastAPI server on port 8000.

### Path-based development proxies

When your environment serves forwarded ports under a URL prefix, configure Vite to use the frontend and API proxy paths. For example:

```bash
cd frontend
VITE_BASE_PATH=/proxy/5173/ VITE_API_BASE_URL=/proxy/8000 npm run dev
```

Open the forwarded `/proxy/5173/` URL. Restart Vite after changing these values.

### Docker

```bash
docker compose up --build
```

Open <http://localhost:8080>. The API is private to the Compose network. Reports and the content-hash artifact cache are held in the `pkgdiff-data` volume.

## Using PkgDiff

Choose `npm` or `PyPI`, enter a package name, and enter two versions. The defaults `latest` and `previous` resolve to the registry's latest release and its preceding published version.

Each report includes a heuristic risk score, linked findings, a side-by-side file diff, dependency changes, registry signals, and JSON/Markdown exports. Very large text files are still analyzed and listed, but their inline diffs are omitted to keep comparisons responsive.

Each report receives a random opaque ID and can be reopened at `/?report=<id>`. Anyone with that link can view the stored report; do not share links to analyses that should remain private.

## How it works

```mermaid
flowchart LR
    U[React + Vite UI] -->|POST /api/compare| API[FastAPI]
    U -->|GET /api/reports/id| DB[(SQLite report store)]
    API --> REG[Allowlisted npm / PyPI APIs]
    REG -->|bounded artifact download| CACHE[(SHA-256 blob cache)]
    CACHE --> TMP[Temporary extraction directory]
    TMP --> SAFE[Traversal / link / size checks]
    SAFE --> DIFF[difflib + Python / JavaScript AST]
    DIFF --> DETECT[Static detection rules]
    DETECT --> SCORE[Weighted score + finding links]
    SCORE --> DB
    SCORE --> U
```

### Detection coverage

The analyzer compares changed lines and package metadata. Python source is parsed with `ast`; JavaScript is parsed with Esprima when supported, with bounded text-pattern checks as a fallback. Analysis is intentionally conservative and can miss dynamic behavior or report benign patterns.

Signals cover:

1. Install hooks, Python `cmdclass` overrides, and console entry points.
2. New network imports/calls, hardcoded URLs/domains/IPs, and known URL shorteners.
3. Dynamic execution, encoded/high-entropy strings, and newly minified code.
4. Sensitive paths, environment enumeration, browser-profile, clipboard, and keychain access.
5. New process and shell execution.
6. Maintainer/repository/license changes, new dependencies, dependency age/download signals, and long release dormancy.
7. New binaries/hidden files and executable-permission changes.
8. Newly added dependencies resembling names in a small bundled popularity list.

New dependency age and recent download counts are fetched from npm/PyPI-related public registry APIs when available. They are weak signals, can be unavailable, and are not used as proof. The bundled typosquat list is intentionally small and should be extended for a deployment's package ecosystem.

### Risk score

Finding weights are visible in each finding and in the breakdown: critical 30, high 20, medium 10, low 4, informational 0. Contributions are linked to finding IDs and capped at 100. Verdict bands are Clean (0-19), Review (20-44), Suspicious (45-69), and Likely Malicious (70-100). A confidence estimate is shown separately; none of these labels guarantees package intent.

## API

- `GET /api/health` — readiness check.
- `POST /api/compare` — JSON body: `{"ecosystem":"npm","package":"left-pad","version_a":"latest","version_b":"previous"}`.
- `GET /api/reports/{opaque_id}` — retrieve a previously stored report.

The API applies a process-local per-client rate limit to comparisons. The browser supports filtering findings by severity, text search (`/`), navigating findings (`j` / `k`), copying a share link, and exporting JSON or Markdown.

## Tests

Run the backend suite:

```bash
cd backend
source .venv/bin/activate
pytest
```

The tests cover detection categories, safe archive handling, scoring, API validation, persistence, and rate limiting. The sample `backend/tests/fixtures/npm-1.0.0` and `npm-1.1.0` trees contain inert fake package changes for local analysis tests; no fixture code is run.

## Security and limitations

PkgDiff treats registry metadata and package archives as untrusted input.

- **No execution:** package lifecycle scripts are inspected as data. PkgDiff never invokes npm, pip, setup hooks, package imports, or shell commands from an artifact.
- **Registry boundary:** package names and version selectors are validated. Metadata URLs are constructed internally; artifact URLs and redirects must use the expected npm/PyPI file hosts. Registry metadata and artifact downloads have timeouts and byte caps.
- **Archive boundary:** extraction only writes regular files into a per-comparison temporary directory. Absolute/traversal paths, links, special files, duplicate paths, oversized files, too many entries, and aggregate unpacked-size overflow are rejected. The temporary directory is cleaned on success or error.
- **Resource controls:** defaults cap downloads at 60 MiB, individual files at 20 MiB, unpacked data at 250 MiB, and archive members at 20,000. Comparison concurrency is bounded. Configure limits with `PKGDIFF_MAX_DOWNLOAD_BYTES`, `PKGDIFF_MAX_FILE_BYTES`, `PKGDIFF_MAX_UNPACKED_BYTES`, and `PKGDIFF_MAX_ARCHIVE_FILES`.
- **API controls:** package names use ecosystem-specific allowlists and comparisons are rate limited. The built-in limiter is in-memory and process-local; use an authenticated gateway and a shared rate-limit service before exposing a multi-worker or public deployment.
- **Persistence:** downloaded artifacts are cached as SHA-256-addressed blobs; report JSON, evidence, and text diffs are stored in SQLite so opaque share links remain available. These stores have no automatic expiry. Remove `.pkgdiff-cache` and `.pkgdiff` for a local run, or remove the `pkgdiff-data` Docker volume to erase persistent data. A report link is a bearer link: anyone holding it can read that report.
- **Analysis limits:** static rules cannot establish intent and may produce false positives or miss behavior hidden by generated code, native binaries, dynamic loading, or unsupported syntax. Registry age/download metrics can be stale or unavailable. Review source and publisher history independently before making a security decision.

The Compose setup runs the API as a non-root user, uses a `noexec` temporary filesystem, drops Linux capabilities, keeps the API off the host port, and exposes the frontend through Nginx. For internet-facing use, add TLS, authentication, durable rate limiting, storage retention, and monitoring at the deployment boundary.

## Project layout

```text
backend/
├── app/                 # FastAPI routes and SQLite report persistence
├── pkgdiff/             # Registry clients, extraction, diffing, analysis, scoring
└── tests/               # Rule, API, archive-safety tests and inert fixtures
frontend/
├── public/              # Static assets, including the PkgDiff logo
└── src/                 # Responsive comparison UI, diff viewer, exports
Dockerfile
docker-compose.yml
```
