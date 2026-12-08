/** How bad a finding is. `high` findings are exploitable as written. */
export type Severity = "high" | "medium" | "low";

/** Replace `source.slice(start, end)` with `text`. Offsets index the file's text. */
export interface Edit {
  start: number;
  end: number;
  text: string;
}

export interface Fix {
  /** Safe fixes keep the workflow's behaviour; `--fix` applies only these. */
  safe: boolean;
  description: string;
  edits: Edit[];
}

export interface Finding {
  rule: string;
  severity: Severity;
  file: string;
  /** 1-based. */
  line: number;
  /** 1-based. */
  column: number;
  endLine: number;
  endColumn: number;
  message: string;
  /** What to do when there is no automatic fix, or why the fix is unsafe. */
  help?: string;
  fix?: Fix;
}

export interface Source {
  /** Path as it should appear in findings. `action.yml` / `action.yaml` are audited as actions. */
  path: string;
  text: string;
}

export interface AuditOptions {
  /** Also report lower-confidence findings (inputs, step outputs, first-party unpinned actions). */
  strict?: boolean;
}
