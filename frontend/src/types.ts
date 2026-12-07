export type Ecosystem = 'npm' | 'PyPI';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface Finding {
  id: string;
  rule: string;
  severity: Severity;
  title: string;
  description: string;
  file: string | null;
  line: number | null;
  evidence: string;
  confidence: number;
  points: number;
}

export interface FileChange {
  path: string;
  status: 'added' | 'modified' | 'removed' | 'mode-changed';
  old_mode: number | null;
  new_mode: number | null;
  binary: boolean;
  diff: string;
}

export interface DependencyChange {
  name: string;
  old_spec: string | null;
  new_spec: string | null;
  likely_typosquat_of: string | null;
  age_days: number | null;
  downloads_last_month: number | null;
  registry_checked: boolean;
}

export interface ScoreItem {
  finding_id: string;
  points: number;
  reason: string;
}

export interface ComparisonReport {
  id: string;
  ecosystem: Ecosystem;
  package: string;
  old_version: string;
  new_version: string;
  score: number;
  verdict: 'Clean' | 'Review' | 'Suspicious' | 'Likely Malicious';
  confidence: number;
  findings: Finding[];
  score_breakdown: ScoreItem[];
  file_changes: FileChange[];
  dependency_changes: DependencyChange[];
  analyzed_at: string;
  notes: string[];
}
