import type { LineIndex, YNode } from "./yaml.ts";
import { applyEdits } from "./edit.ts";
import { load } from "./model.ts";
import { schemaErrors } from "./schema.ts";
import { findRule, type Report, rules, schemaRule } from "./rules/index.ts";
import type { AuditOptions, Finding, Fix, Source } from "./types.ts";

const SEVERITY = { high: 0, medium: 1, low: 2 } as const;

/**
 * Audits workflow and action files. Pure: no file system, no network, so it
 * runs the same in Node, Workers and the browser.
 */
export function audit(sources: Source | readonly Source[], options: AuditOptions = {}): Finding[] {
  const list: readonly Source[] = "path" in sources ? [sources] : sources;
  for (const id of [...(options.only ?? []), ...(options.skip ?? [])]) {
    if (findRule(id) === undefined) throw new RangeError(`Unknown rule: ${id}`);
  }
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
  const on = (id: string) =>
    (options.only === undefined || options.only.includes(id)) &&
    options.skip?.includes(id) !== true;
  const out: Finding[] = [];
  const parsed = load(path, text);
  const bom = text.startsWith("\uFEFF");
  const { model, errors, lines } = parsed;
  const ignores = ignoreMap(text);
  const push = (rule: string, severity: Finding["severity"], r: Report) => {
    const start = pos(lines, r.start, bom);
    const end = pos(lines, r.end, bom);
    if (!on(rule) || ignores.get(start.line)?.has(rule)) return;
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
    push(schemaRule.id, "high", {
      start: e.start,
      end: e.end,
      message: `YAML: ${e.message}`,
      help: "Fix the YAML syntax; GitHub cannot load this file.",
    });
  if (parsed.notMapping) {
    const [start, end] = parsed.notMapping.range;
    push(schemaRule.id, "high", {
      start,
      end,
      message: "The file's top level is not a mapping, so GitHub cannot read it as a workflow",
      help: "Start the file with keys such as `on:` and `jobs:` (or `runs:` for an action).",
    });
  }
  if (!model) return out;

  // GitHub ships new syntax before its parser learns it, and reads some values more loosely than
  // its schema, so those wait for --strict; a wrong value (`on: pushh`) is always reported.
  const lenient = lenientOffsets(model.root);
  for (const e of on(schemaRule.id) ? schemaErrors(model) : []) {
    const start = toOffset(lines, text, e.line, e.col);
    if (options.strict !== true && e.message.startsWith("Unexpected value") && lenient.has(start))
      continue;
    push(schemaRule.id, "high", {
      start,
      end: start,
      message: e.message,
      help: "Fix the key or value GitHub's workflow schema rejects; `wactions explain schema`.",
    });
  }
  for (const rule of rules) {
    if (on(rule.id))
      rule.check(model, (r) => push(rule.id, rule.severities[0], r), options.strict ?? false);
  }
  return out;
}

function pos(lines: LineIndex, offset: number, bom: boolean): { line: number; col: number } {
  const p = lines.linePos(offset);
  // Editors do not count a UTF-8 byte-order mark as a column.
  return bom && p.line === 1 && p.col > 1 ? { line: 1, col: p.col - 1 } : p;
}

function toOffset(lines: LineIndex, text: string, line: number, col: number): number {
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

/** Filters GitHub reads as a one-item list when given a single string (`types: opened`). */
const LIST_KEYS = new Set([
  "types",
  "branches",
  "branches-ignore",
  "tags",
  "tags-ignore",
  "paths",
  "paths-ignore",
  "workflows",
]);

/**
 * Offsets where an "Unexpected value" is something GitHub accepts or will accept: a mapping key
 * (new syntax), an empty value (`inputs:` with nothing under it), or a single string where a
 * filter list is expected.
 */
function lenientOffsets(root: YNode | null): Set<number> {
  const out = new Set<number>();
  const walk = (n: YNode | null, depth: number) => {
    if (n === null || depth > 64) return;
    if (n.kind === "map") {
      for (const p of n.items) {
        if (p.key) out.add(p.key.range[0]);
        const v = p.value;
        const key = p.key?.kind === "scalar" ? String(p.key.value) : "";
        if (v === null || (v.kind === "scalar" && (v.value === null || LIST_KEYS.has(key))))
          out.add(v?.range[0] ?? p.key?.range[1] ?? -1);
        walk(v, depth + 1);
      }
    } else if (n.kind === "seq") {
      for (const i of n.items) walk(i, depth + 1);
    }
  };
  walk(root, 0);
  return out;
}
