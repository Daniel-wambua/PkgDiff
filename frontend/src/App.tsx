import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import type { CSSProperties } from 'react';
import hljs from 'highlight.js/lib/core';
import javascript from 'highlight.js/lib/languages/javascript';
import typescript from 'highlight.js/lib/languages/typescript';
import python from 'highlight.js/lib/languages/python';
import json from 'highlight.js/lib/languages/json';
import xml from 'highlight.js/lib/languages/xml';
import css from 'highlight.js/lib/languages/css';
import {
  ArrowRight, ArrowUpRight, Check, ChevronDown, ChevronRight,
  CircleHelp, Clipboard, Download, FileCode2, FilePlus2, FileX2,
  Github, LoaderCircle, LockKeyhole, Search, ShieldAlert, ShieldCheck, Sparkles,
  Terminal, X,
} from 'lucide-react';
import type { ComparisonReport, Ecosystem, FileChange, Finding, Severity } from './types';

hljs.registerLanguage('javascript', javascript);
hljs.registerLanguage('typescript', typescript);
hljs.registerLanguage('python', python);
hljs.registerLanguage('json', json);
hljs.registerLanguage('xml', xml);
hljs.registerLanguage('css', css);

const stages = ['Fetching', 'Extracting', 'Analyzing', 'Scoring'];
const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '';

function useCountUp(target: number, paused: boolean) {
  const [value, setValue] = useState(0);
  useEffect(() => {
    if (paused) {
      setValue(target);
      return;
    }
    let frame = 0;
    const start = performance.now();
    const animate = (now: number) => {
      const progress = Math.min((now - start) / 850, 1);
      setValue(Math.round(target * (1 - (1 - progress) ** 3)));
      if (progress < 1) frame = requestAnimationFrame(animate);
    };
    frame = requestAnimationFrame(animate);
    return () => cancelAnimationFrame(frame);
  }, [target, paused]);
  return value;
}

function ScoreGauge({ report, reduced }: { report: ComparisonReport; reduced: boolean }) {
  const score = useCountUp(report.score, reduced);
  const color = report.score >= 70 ? 'var(--red)' : report.score >= 45 ? 'var(--orange)' : report.score >= 20 ? 'var(--yellow)' : 'var(--green)';
  return (
    <div className="gauge-wrap" aria-label={`Risk score ${report.score} out of 100`}>
      <div className="gauge" style={{ '--score': `${score * 3.6}deg`, '--gauge-color': color } as CSSProperties}>
        <div className="gauge-inner">
          <strong>{score}</strong>
          <span>RISK SCORE</span>
        </div>
      </div>
      <div className="gauge-caption">
        <span className={`verdict verdict-${report.verdict.toLowerCase().replaceAll(' ', '-')}`}>{report.verdict}</span>
        <span className="muted small">{Math.round(report.confidence * 100)}% confidence</span>
      </div>
    </div>
  );
}

function formatPackageLabel(report: ComparisonReport) {
  return `${report.ecosystem} › ${report.package} › ${report.old_version} → ${report.new_version}`;
}

function markdownReport(report: ComparisonReport) {
  const findings = report.findings.length
    ? report.findings.map((item) => `- **${item.severity.toUpperCase()} · ${item.title}** (${item.file ?? 'package metadata'}${item.line ? `:${item.line}` : ''})\n  - ${item.evidence}\n  - Score contribution: ${report.score_breakdown.find((score) => score.finding_id === item.id)?.points ?? 0}`).join('\n')
    : '- No configured red flags were found.';
  const files = report.file_changes.map((file) => `- \`${file.status}\` — \`${file.path}\``).join('\n') || '- No file changes';
  return `# PkgDiff report\n\n- Package: \`${formatPackageLabel(report)}\`\n- Verdict: **${report.verdict}** (${report.score}/100)\n- Confidence: ${Math.round(report.confidence * 100)}%\n- Analyzed: ${report.analyzed_at}\n\n## Findings\n\n${findings}\n\n## Changed files\n\n${files}\n\n## Notes\n\n${report.notes.map((note) => `- ${note}`).join('\n') || '- None'}\n`;
}

function getErrorMessage(body: unknown) {
  if (typeof body === 'object' && body !== null && 'detail' in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === 'string') return detail;
  }
  return 'The comparison could not be completed. Please try again.';
}

function App() {
  const reducedMotion = useReducedMotion() ?? false;
  const [ecosystem, setEcosystem] = useState<Ecosystem>('npm');
  const [packageName, setPackageName] = useState('');
  const [versionA, setVersionA] = useState('latest');
  const [versionB, setVersionB] = useState('previous');
  const [report, setReport] = useState<ComparisonReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [stage, setStage] = useState(0);
  const [error, setError] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [search, setSearch] = useState('');
  const [selectedFile, setSelectedFile] = useState('');
  const [activeFinding, setActiveFinding] = useState(0);
  const [toast, setToast] = useState('');
  const packageInput = useRef<HTMLInputElement>(null);
  const searchInput = useRef<HTMLInputElement>(null);

  const startCompare = useCallback(async () => {
    if (!packageName.trim()) {
      packageInput.current?.focus();
      setError('Enter a package name to compare.');
      return;
    }
    setLoading(true);
    setError('');
    setReport(null);
    setStage(0);
    let currentStage = 0;
    const timer = window.setInterval(() => {
      currentStage = Math.min(currentStage + 1, stages.length - 1);
      setStage(currentStage);
    }, 1400);
    try {
      const response = await fetch(`${API_BASE}/api/compare`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ecosystem,
          package: packageName.trim(),
          version_a: versionA.trim(),
          version_b: versionB.trim(),
        }),
      });
      const body: unknown = await response.json();
      if (!response.ok) throw new Error(getErrorMessage(body));
      const result = body as ComparisonReport;
      setReport(result);
      setSelectedFile(result.file_changes[0]?.path ?? '');
      setSeverityFilter('all');
      setSearch('');
      window.history.pushState({}, '', `?report=${encodeURIComponent(result.id)}`);
      setStage(stages.length - 1);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Network request failed. Check that the PkgDiff API is running.');
    } finally {
      window.clearInterval(timer);
      setLoading(false);
    }
  }, [ecosystem, packageName, versionA, versionB]);

  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get('report');
    if (!id) return;
    const loadSharedReport = async () => {
      setLoading(true);
      setError('');
      try {
        const response = await fetch(`${API_BASE}/api/reports/${encodeURIComponent(id)}`);
        const body: unknown = await response.json();
        if (!response.ok) throw new Error(getErrorMessage(body));
        const shared = body as ComparisonReport;
        setReport(shared);
        setEcosystem(shared.ecosystem);
        setPackageName(shared.package);
        setVersionA(shared.old_version);
        setVersionB(shared.new_version);
        setSelectedFile(shared.file_changes[0]?.path ?? '');
      } catch (reason) {
        setError(reason instanceof Error ? reason.message : 'Shared report could not be loaded.');
      } finally {
        setLoading(false);
      }
    };
    void loadSharedReport();
  }, []);

  const findings = report?.findings ?? [];
  const visibleFindings = useMemo(() => findings.filter((finding) => {
    const matchesSeverity = severityFilter === 'all' || finding.severity === severityFilter;
    const query = search.toLowerCase();
    const matchesSearch = !query || [finding.title, finding.rule, finding.evidence, finding.file ?? ''].some((value) => value.toLowerCase().includes(query));
    return matchesSeverity && matchesSearch;
  }), [findings, severityFilter, search]);
  const groupedFindings = useMemo(() => {
    const groups = new Map<string, Finding[]>();
    for (const finding of visibleFindings) {
      groups.set(finding.rule, [...(groups.get(finding.rule) ?? []), finding]);
    }
    return groups;
  }, [visibleFindings]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const editing = target?.matches('input, textarea, select, [contenteditable="true"]');
      if (event.key === '/' && !editing) {
        event.preventDefault();
        searchInput.current?.focus();
      } else if (!editing && (event.key === 'j' || event.key === 'k') && visibleFindings.length) {
        event.preventDefault();
        setActiveFinding((current) => {
          const next = event.key === 'j'
            ? (current + 1) % visibleFindings.length
            : (current - 1 + visibleFindings.length) % visibleFindings.length;
          document.getElementById(`finding-${visibleFindings[next].id}`)?.scrollIntoView({ behavior: reducedMotion ? 'instant' : 'smooth', block: 'center' });
          return next;
        });
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [visibleFindings, reducedMotion]);

  useEffect(() => {
    if (!toast) return;
    const timeout = window.setTimeout(() => setToast(''), 2600);
    return () => window.clearTimeout(timeout);
  }, [toast]);

  const exportReport = (kind: 'json' | 'markdown') => {
    if (!report) return;
    const content = kind === 'json' ? JSON.stringify(report, null, 2) : markdownReport(report);
    const blob = new Blob([content], { type: kind === 'json' ? 'application/json' : 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `pkgdiff-${report.package}-${report.old_version}-to-${report.new_version}.${kind === 'json' ? 'json' : 'md'}`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const shareReport = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setToast('Share link copied');
    } catch {
      setToast('Clipboard access unavailable — copy the URL from your address bar');
    }
  };

  const reset = () => {
    setReport(null);
    setError('');
    window.history.pushState({}, '', window.location.pathname);
  };

  return (
    <div className="app-shell">
      <div className="ambient ambient-one" aria-hidden="true" />
      <div className="ambient ambient-two" aria-hidden="true" />
      <header className="topbar">
        <a className="brand" href="/" aria-label="PkgDiff home" onClick={(event) => { event.preventDefault(); reset(); }}>
          <img src={`${import.meta.env.BASE_URL}pkgdiff-logo.svg`} alt="PkgDiff" />
        </a>
        <div className="topbar-right">
          <span className="static-badge"><span className="status-dot" /> STATIC ANALYSIS ONLY</span>
          <a className="icon-link" href="https://github.com/" target="_blank" rel="noreferrer" aria-label="GitHub">
            <Github size={17} />
          </a>
        </div>
      </header>

      <main>
        <section className={`hero ${report ? 'hero-compact' : ''}`}>
          <motion.div
            className="hero-copy"
            initial={reducedMotion ? false : { opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5 }}
          >
            <div className="eyebrow"><span className="eyebrow-line" /> PACKAGE INTELLIGENCE <span className="eyebrow-line" /></div>
            <h1>{report ? 'Release comparison' : <>Know what<br className="mobile-break" /> changed.<br className="desktop-break" /> Know what matters.</>}</h1>
            {!report && <p className="hero-description">Inspect release diffs for supply-chain red flags.<br className="desktop-break" /> No package code is ever executed.</p>}
          </motion.div>

          <form
            className="command-card"
            onSubmit={(event) => { event.preventDefault(); void startCompare(); }}
          >
            <div className="command-topline">
              <span className="command-icon"><Terminal size={15} /></span>
              <span className="command-label">NEW COMPARISON</span>
              <span className="command-shortcut"><kbd>↵</kbd> to analyze</span>
            </div>
            <div className="command-row">
              <label className="ecosystem-select">
                <span className="sr-only">Ecosystem</span>
                <select value={ecosystem} onChange={(event) => setEcosystem(event.target.value as Ecosystem)}>
                  <option value="npm">npm</option>
                  <option value="PyPI">PyPI</option>
                </select>
                <ChevronDown size={14} aria-hidden="true" />
              </label>
              <span className="command-chevron">›</span>
              <label className="package-input-wrap">
                <span className="sr-only">Package name</span>
                <input
                  ref={packageInput}
                  value={packageName}
                  onChange={(event) => setPackageName(event.target.value)}
                  placeholder="package-name"
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>
              <span className="command-chevron versions-chevron">›</span>
              <div className="version-fields">
                <label>
                  <span className="sr-only">From version</span>
                  <input value={versionA} onChange={(event) => setVersionA(event.target.value)} aria-label="From version" />
                </label>
                <ArrowRight size={14} className="version-arrow" aria-hidden="true" />
                <label>
                  <span className="sr-only">To version</span>
                  <input value={versionB} onChange={(event) => setVersionB(event.target.value)} aria-label="To version" />
                </label>
              </div>
              <button className="run-button" type="submit" disabled={loading} aria-label="Analyze package versions">
                {loading ? <LoaderCircle className="spin" size={17} /> : <ArrowRight size={17} />}
              </button>
            </div>
            <div className="command-footer">
              <span><LockKeyhole size={12} /> Downloaded packages are never installed or run</span>
              <button type="button" className="latest-button" onClick={() => { setVersionA('latest'); setVersionB('previous'); }}>
                <Sparkles size={12} /> latest vs previous
              </button>
            </div>
          </form>

          <AnimatePresence>
            {error && (
              <motion.div className="error-banner" role="alert" initial={{ opacity: 0, y: -4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}>
                <ShieldAlert size={16} /> {error}
                <button type="button" aria-label="Dismiss error" onClick={() => setError('')}><X size={15} /></button>
              </motion.div>
            )}
          </AnimatePresence>
        </section>

        <AnimatePresence mode="wait">
          {loading && (
            <motion.section className="pipeline panel" key="loading" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 8 }} aria-live="polite">
              <div className="pipeline-head">
                <div><span className="live-dot" /> ANALYSIS IN PROGRESS</div>
                <span>{ecosystem} · {packageName || 'package'}</span>
              </div>
              <div className="pipeline-stages">
                {stages.map((label, index) => (
                  <div className={`pipeline-stage ${index <= stage ? 'stage-active' : ''} ${index < stage ? 'stage-done' : ''}`} key={label}>
                    <div className="stage-track"><span>{index < stage ? <Check size={13} /> : index === stage ? <LoaderCircle size={13} className="spin" /> : <span className="stage-number">0{index + 1}</span>}</span></div>
                    <span>{label}</span>
                  </div>
                ))}
              </div>
              <div className="skeleton-grid" aria-hidden="true">
                <div className="skeleton-gauge shimmer" />
                <div className="skeleton-lines"><i className="shimmer" /><i className="shimmer" /><i className="shimmer" /></div>
              </div>
            </motion.section>
          )}
          {report && !loading && (
            <motion.section className="results" key={report.id} initial={reducedMotion ? false : { opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.45 }}>
              <div className="report-heading">
                <div>
                  <div className="report-kicker"><span className="live-dot" /> COMPARISON REPORT <span className="report-id">#{report.id.slice(0, 7)}</span></div>
                  <h2>{report.package} <span>{report.old_version} <ArrowRight size={19} /> {report.new_version}</span></h2>
                  <p>{report.ecosystem} release analysis <span className="bullet">·</span> {new Date(report.analyzed_at).toLocaleString()}</p>
                </div>
                <div className="report-actions">
                  <button className="secondary-button" onClick={shareReport}><Clipboard size={14} /> Share</button>
                  <button className="secondary-button" onClick={() => exportReport('json')}><Download size={14} /> JSON</button>
                  <button className="secondary-button" onClick={() => exportReport('markdown')}><Download size={14} /> Markdown</button>
                </div>
              </div>

              <div className="overview-grid">
                <section className="panel score-panel">
                  <div className="section-topline"><span>RISK OVERVIEW</span><CircleHelp size={14} aria-label="Scores are heuristic signals, not proof" /></div>
                  <ScoreGauge report={report} reduced={reducedMotion} />
                  <div className="score-footer"><ShieldCheck size={14} /> Static signals only <span>·</span> no execution</div>
                </section>
                <section className="panel signal-panel">
                  <div className="section-topline"><span>SCORING BREAKDOWN</span><span className="muted">{report.score_breakdown.reduce((sum, item) => sum + item.points, 0)} / 100 pts</span></div>
                  {report.score_breakdown.length ? (
                    <div className="breakdown-list">
                      {report.score_breakdown.map((item) => {
                        const finding = report.findings.find((candidate) => candidate.id === item.finding_id);
                        return (
                          <button
                            className="breakdown-row"
                            key={item.finding_id}
                            onClick={() => document.getElementById(`finding-${item.finding_id}`)?.scrollIntoView({ behavior: reducedMotion ? 'instant' : 'smooth', block: 'center' })}
                          >
                            <span className={`severity-dot severity-${finding?.severity ?? 'info'}`} />
                            <span className="breakdown-reason">{item.reason}</span><strong>+{item.points}</strong>
                          </button>
                        );
                      })}
                    </div>
                  ) : <div className="empty-breakdown"><ShieldCheck size={20} /><span>No scoring signals detected</span><small>Zero risk points is not a guarantee of safety.</small></div>}
                  <div className="score-explainer">The score is the sum of linked finding weights, capped at 100. Findings are heuristic; review context before acting.</div>
                </section>
              </div>

              <section className="panel findings-panel">
                <div className="section-heading">
                  <div><div className="section-topline"><span>DETECTION RESULTS</span><span className="count-pill">{report.findings.length}</span></div><h3>Findings</h3></div>
                  <div className="finding-tools">
                    <label className="finding-search"><Search size={14} /><input ref={searchInput} value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Filter findings  /" /><kbd>/</kbd></label>
                  </div>
                </div>
                <div className="severity-filters" aria-label="Filter findings by severity">
                  <button className={severityFilter === 'all' ? 'filter-chip active' : 'filter-chip'} onClick={() => setSeverityFilter('all')}>All <span>{findings.length}</span></button>
                  {severityOrder.filter((severity) => findings.some((finding) => finding.severity === severity)).map((severity) => (
                    <button className={severityFilter === severity ? `filter-chip active severity-${severity}` : `filter-chip severity-${severity}`} key={severity} onClick={() => setSeverityFilter(severity)}>
                      <span className={`severity-dot severity-${severity}`} /> {severity} <span>{findings.filter((finding) => finding.severity === severity).length}</span>
                    </button>
                  ))}
                </div>
                {visibleFindings.length ? (
                  <div className="finding-list">
                    {[...groupedFindings].map(([rule, group]) => (
                      <section className="finding-group" key={rule}>
                        <div className="finding-group-heading"><span>{rule.replaceAll('-', ' ')}</span><span>{group.length}</span></div>
                        {group.map((finding) => (
                          <FindingRow key={finding.id} finding={finding} active={visibleFindings[activeFinding]?.id === finding.id} onSelectFile={() => finding.file && setSelectedFile(finding.file)} />
                        ))}
                      </section>
                    ))}
                  </div>
                ) : <div className="empty-state"><Search size={18} /><span>{findings.length ? 'No findings match these filters.' : 'No configured red flags were detected.'}</span></div>}
                <div className="keyboard-hint"><kbd>j</kbd><kbd>k</kbd> navigate findings <span>·</span> <kbd>/</kbd> focus search</div>
              </section>

              <section className="diff-section">
                <div className="diff-heading">
                  <div><div className="section-topline"><span>CODE REVIEW</span><span className="count-pill">{report.file_changes.length} files</span></div><h3>Release diff</h3></div>
                  <span className="diff-legend"><i className="legend-added" /> added <i className="legend-removed" /> removed</span>
                </div>
                <div className="diff-layout panel">
                  <aside className="file-sidebar" aria-label="Changed files">
                    <div className="file-sidebar-header"><span>CHANGED FILES</span><span>{report.file_changes.length}</span></div>
                    {report.file_changes.length ? report.file_changes.map((file) => (
                      <FileTreeRow key={file.path} file={file} active={file.path === selectedFile} findingCount={findings.filter((finding) => finding.file === file.path).length} onClick={() => setSelectedFile(file.path)} />
                    )) : <div className="sidebar-empty">No file changes found</div>}
                  </aside>
                  <div className="diff-content">
                    {selectedFile ? (
                      <DiffViewer file={report.file_changes.find((item) => item.path === selectedFile)} findings={findings.filter((item) => item.file === selectedFile)} />
                    ) : <div className="diff-empty"><FileCode2 size={26} /><span>Select a changed file to inspect its diff.</span></div>}
                  </div>
                </div>
              </section>

              <section className="panel dependencies-panel">
                <div className="section-heading">
                  <div><div className="section-topline"><span>DEPENDENCY INTELLIGENCE</span><span className="count-pill">{report.dependency_changes.length}</span></div><h3>Dependency changes</h3></div>
                </div>
                {report.dependency_changes.length ? (
                  <div className="dependency-table">
                    <div className="dependency-head"><span>PACKAGE</span><span>PREVIOUS</span><span>NEW</span><span>REGISTRY SIGNALS</span></div>
                    {report.dependency_changes.map((dependency) => (
                      <div className="dependency-row" key={`${dependency.name}-${dependency.new_spec ?? ''}`}>
                        <span className="dependency-name">{dependency.likely_typosquat_of ? <ShieldAlert size={14} className="danger-icon" /> : <FilePlus2 size={14} className="added-icon" />}{dependency.name}
                          {dependency.likely_typosquat_of && <small>resembles {dependency.likely_typosquat_of}</small>}
                        </span>
                        <code>{dependency.old_spec ?? '—'}</code>
                        <code>{dependency.new_spec ?? '—'}</code>
                        <span className="registry-signals">
                          {dependency.age_days !== null ? `${dependency.age_days}d old` : 'age n/a'} <span>·</span> {dependency.downloads_last_month !== null ? `${dependency.downloads_last_month.toLocaleString()} / mo` : 'downloads n/a'}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : <div className="empty-state"><ShieldCheck size={17} /><span>No dependency additions or version changes detected.</span></div>}
                {report.notes.map((note) => <p className="report-note" key={note}><CircleHelp size={13} /> {note}</p>)}
              </section>
              <p className="disclaimer"><ShieldAlert size={14} /> PkgDiff provides heuristic, static-analysis signals and cannot determine intent or guarantee package safety.</p>
            </motion.section>
          )}
        </AnimatePresence>

        {!report && !loading && (
          <section className="feature-strip" aria-label="PkgDiff capabilities">
            <div className="feature"><span className="feature-icon violet-icon"><ShieldAlert size={16} /></span><div><strong>Supply-chain signals</strong><span>Install hooks, network, obfuscation & more</span></div></div>
            <div className="feature"><span className="feature-icon green-icon"><FileCode2 size={16} /></span><div><strong>Readable diffs</strong><span>Every finding points to file-level evidence</span></div></div>
            <div className="feature"><span className="feature-icon blue-icon"><LockKeyhole size={16} /></span><div><strong>Safe by design</strong><span>Static inspection. Never runs package code.</span></div></div>
          </section>
        )}
      </main>
      <footer className="footer"><span>PKGDIFF <span className="brand-period">·</span> OPEN SOURCE PACKAGE REVIEW</span><span>STATIC ANALYSIS, NOT A SECURITY GUARANTEE</span></footer>
      <AnimatePresence>{toast && <motion.div className="toast" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}>{toast}</motion.div>}</AnimatePresence>
    </div>
  );
}

function FindingRow({ finding, active, onSelectFile }: { finding: Finding; active: boolean; onSelectFile: () => void }) {
  return (
    <details className={`finding-row ${active ? 'finding-active' : ''}`} id={`finding-${finding.id}`}>
      <summary>
        <span className={`severity-label severity-${finding.severity}`}><span className={`severity-dot severity-${finding.severity}`} />{finding.severity}</span>
        <span className="finding-title">{finding.title}</span>
        <span className="finding-rule">{finding.rule}</span>
        <span className="finding-points">+{finding.points}</span>
        <ChevronDown size={15} className="finding-chevron" />
      </summary>
      <div className="finding-body">
        <p>{finding.description}</p>
        <pre className="evidence"><code>{finding.evidence}</code></pre>
        <div className="finding-meta">
          {finding.file ? <button className="finding-location" onClick={onSelectFile}><FileCode2 size={13} />{finding.file}{finding.line ? `:${finding.line}` : ''}<ArrowUpRight size={12} /></button> : <span className="finding-location"><ShieldAlert size={13} />package metadata</span>}
          <span>Confidence {Math.round(finding.confidence * 100)}%</span>
        </div>
      </div>
    </details>
  );
}

function FileTreeRow({ file, active, findingCount, onClick }: { file: FileChange; active: boolean; findingCount: number; onClick: () => void }) {
  const Icon = file.status === 'added' ? FilePlus2 : file.status === 'removed' ? FileX2 : FileCode2;
  const basename = file.path.split('/').pop() ?? file.path;
  const directory = file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/') + 1) : '';
  return (
    <button className={`file-row ${active ? 'file-active' : ''} file-${file.status}`} onClick={onClick} title={file.path}>
      <Icon size={14} className="file-status-icon" />
      <span className="file-label">{directory && <small>{directory}</small>}{basename}</span>
      {findingCount > 0 && <span className="file-finding-count">{findingCount}</span>}
      <ChevronRight size={13} className="file-chevron" />
    </button>
  );
}

function DiffViewer({ file, findings }: { file?: FileChange; findings: Finding[] }) {
  if (!file) return <div className="diff-empty"><FileCode2 size={26} /><span>Choose a file to view its diff.</span></div>;
  if (file.binary) {
    return <div className="binary-diff"><FileCode2 size={24} /><strong>Binary file changed</strong><span>{file.path} · {file.status}</span></div>;
  }
  if (!file.diff && file.status === 'mode-changed') {
    return <div className="binary-diff"><FileCode2 size={24} /><strong>File permissions changed</strong><span>{file.path} · {file.old_mode?.toString(8) ?? '—'} → {file.new_mode?.toString(8) ?? '—'}</span></div>;
  }
  if (!file.diff) {
    return <div className="binary-diff"><FileCode2 size={24} /><strong>Inline diff unavailable</strong><span>{file.path} · This file is empty or too large to display inline.</span></div>;
  }
  const language = file.path.endsWith('.py') ? 'python' : file.path.endsWith('.json') ? 'json' : file.path.endsWith('.html') || file.path.endsWith('.xml') ? 'xml' : file.path.endsWith('.css') ? 'css' : file.path.endsWith('.ts') || file.path.endsWith('.tsx') ? 'typescript' : 'javascript';
  type DiffSide = { number: number; text: string; kind: 'added' | 'removed' | 'context' };
  type DiffRow = { hunk?: string; old?: DiffSide; next?: DiffSide };
  const rows: DiffRow[] = [];
  let oldLine = 0;
  let newLine = 0;
  let removed: DiffSide[] = [];
  let added: DiffSide[] = [];
  const flushChanges = () => {
    const count = Math.max(removed.length, added.length);
    for (let index = 0; index < count; index += 1) {
      rows.push({ old: removed[index], next: added[index] });
    }
    removed = [];
    added = [];
  };
  for (const line of file.diff.split('\n')) {
    const hunk = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) {
      flushChanges();
      oldLine = Number(hunk[1]);
      newLine = Number(hunk[2]);
      rows.push({ hunk: line });
    } else if (line.startsWith('---') || line.startsWith('+++')) {
      continue;
    } else if (line.startsWith('-')) {
      removed.push({ number: oldLine++, text: line.slice(1), kind: 'removed' });
    } else if (line.startsWith('+')) {
      added.push({ number: newLine++, text: line.slice(1), kind: 'added' });
    } else if (line.startsWith(' ')) {
      flushChanges();
      rows.push({
        old: { number: oldLine++, text: line.slice(1), kind: 'context' },
        next: { number: newLine++, text: line.slice(1), kind: 'context' },
      });
    }
  }
  flushChanges();
  return (
    <div className="diff-viewer">
      <div className="diff-filebar"><FileCode2 size={14} /><span>{file.path}</span><span className={`status-tag status-${file.status}`}>{file.status}</span><span className="diff-finding-tag">{findings.length} signals</span></div>
      <div className="split-diff-code" role="region" aria-label={`Side-by-side diff for ${file.path}`} tabIndex={0}>
        {rows.map((row, index) => row.hunk ? (
          <div className="diff-hunk-span" key={`hunk-${index}`}>{row.hunk}</div>
        ) : (
          <div className="split-diff-row" key={`line-${index}`}>
            <DiffSideView side={row.old} language={language} findings={[]} />
            <DiffSideView side={row.next} language={language} findings={findings} />
          </div>
        ))}
      </div>
    </div>
  );
}

function DiffSideView({ side, language, findings }: { side?: { number: number; text: string; kind: 'added' | 'removed' | 'context' }; language: string; findings: Finding[] }) {
  if (!side) return <div className="diff-side diff-side-empty" aria-hidden="true" />;
  const highlighted = hljs.highlight(side.text, { language, ignoreIllegals: true });
  const finding = side.kind !== 'removed' ? findings.find((item) => item.line === side.number) : undefined;
  return (
    <div className={`diff-side diff-side-${side.kind}`}>
      <span className="diff-line-number">{side.number}</span>
      <code dangerouslySetInnerHTML={{ __html: highlighted.value }} />
      {finding && <span className={`inline-finding severity-${finding.severity}`} title={finding.title}><ShieldAlert size={11} />{finding.rule}</span>}
    </div>
  );
}

export default App;
