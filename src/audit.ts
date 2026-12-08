import { NoOperationTraceWriter, parseWorkflow } from "@actions/workflow-parser";
import { parseAction } from "@actions/workflow-parser/actions/index";
import type { LineCounter } from "yaml";
import { applyEdits } from "./edit.ts";
import { isActionPath, load } from "./model.ts";
import { type Report, rules, schemaRule } from "./rules.ts";
import type { AuditOptions, Finding, Fix, Source } from "./types.ts";

const SEVERITY = { high: 0, medium: 1, low: 2 } as const;

/**
 * Audits workflow and action files. Pure: no file system, no network, so it
 * runs the same in Node, Workers and the browser.
 */
export function audit(sources: Source | readonly Source[], options: AuditOptions = {}): Finding[] {
  const list: readonly Source[] = "path" in sources ? [sources] : sources;
  const findings: Finding[] = [];
  for (const source of list) findings.push(...auditOne(source, options));
  return findings.toSorted(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.column - b.column ||
      SEVERITY[a.severity] - SEVERITY[b.severity],
  );
}

function auditOne({ path, text }: Source, options: AuditOptions): Finding[] {
  const out: Finding[] = [];
  const { model, errors, lines } = load(path, text);
  const ignores = ignoreMap(text);
  const push = (rule: string, severity: Finding["severity"], r: Report) => {
    const start = pos(lines, r.start);
    const end = pos(lines, r.end);
    if (ignores.get(start.line)?.has(rule)) return;
    out.push({
      rule,
      severity: r.severity ?? severity,
      file: path,
      line: start.line,
      column: start.col,
      endLine: end.line,
      endColumn: end.col,
      message: r.message,
      ...(r.help !== undefined && { help: r.help }),
      ...(r.fix && { fix: r.fix }),
    });
  };

  for (const e of errors)
    push(schemaRule.id, "high", { start: e.start, end: e.end, message: `YAML: ${e.message}` });
  if (!model) return out;

  for (const e of schemaErrors(path, text)) {
    // GitHub ships syntax (cache-mode, background steps, …) before its published parser
    // learns it, so unknown keys are only reported in strict mode.
    if (options.strict !== true && e.message.startsWith("Unexpected value")) continue;
    const start = toOffset(lines, text, e.line, e.col);
    push(schemaRule.id, "high", { start, end: start, message: e.message });
  }
  for (const rule of rules)
    rule.check(model, (r) => push(rule.id, rule.severity, r), options.strict ?? false);
  return out;
}

/** Schema errors from GitHub's own parser, minus the ones our rules already explain. */
function schemaErrors(
  path: string,
  content: string,
): { line: number; col: number; message: string }[] {
  const file = { name: path, content };
  const trace = new NoOperationTraceWriter();
  let result;
  try {
    result = isActionPath(path) ? parseAction(file, trace) : parseWorkflow(file, trace);
  } catch {
    return [];
  }
  return result.context.errors.getErrors().map((e) => ({
    line: e.range?.start.line ?? 1,
    col: e.range?.start.column ?? 1,
    message: e.rawMessage,
  }));
}

function pos(lines: LineCounter, offset: number): { line: number; col: number } {
  return lines.linePos(offset);
}

function toOffset(lines: LineCounter, text: string, line: number, col: number): number {
  const start = lines.lineStarts[line - 1] ?? text.length;
  return Math.min(start + col - 1, text.length);
}

/**
 * `# wactions: ignore[rule-a,rule-b]` (or zizmor's `# zizmor: ignore[...]`)
 * silences those rules on its own line, or on the next line when the comment
 * stands alone.
 */
function ignoreMap(text: string): Map<number, Set<string>> {
  const map = new Map<number, Set<string>>();
  const lines = text.split("\n");
  lines.forEach((line, i) => {
    const m = /#\s*(?:wactions|zizmor):\s*ignore\[([^\]]*)\]/.exec(line);
    if (!m) return;
    const target = line.trimStart().startsWith("#") ? i + 2 : i + 1;
    const set = map.get(target) ?? new Set<string>();
    for (const id of (m[1] ?? "").split(",")) set.add(id.trim());
    map.set(target, set);
  });
  return map;
}

export interface FixResult {
  text: string;
  /** Number of fixes applied across all passes. */
  applied: number;
}

/**
 * Applies fixes to one file and re-audits until nothing more applies, so fixes
 * that touch the same lines land one after another. `unsafe` also applies
 * fixes that may change behaviour.
 */
export function fix(source: Source, options: AuditOptions & { unsafe?: boolean } = {}): FixResult {
  let text = source.text;
  let applied = 0;
  for (let pass = 0; pass < 10; pass++) {
    const fixes = audit({ path: source.path, text }, options)
      .map((f) => f.fix)
      .filter((f): f is Fix => f !== undefined && (f.safe || options.unsafe === true));
    const result = applyEdits(
      text,
      fixes.map((f) => f.edits),
    );
    if (result.applied === 0) break;
    text = result.text;
    applied += result.applied;
  }
  return { text, applied };
}
