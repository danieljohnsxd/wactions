/** Shared pieces of the rules: the Rule type, locations, env lookups and taint helpers. */
import { isMap, isScalar, type Range, type YScalar } from "../yaml.ts";
import { lineStart } from "../edit.ts";
import { findSpans, parse, type Parsed, type Span, type Taint, taint } from "../expressions.ts";
import { entry, type Job, mapAt, type Model, scalarAt, span, type Step, text } from "../model.ts";
import { type Fix, type Severity } from "../types.ts";
/**
 * A finding as a rule reports it. Every finding tells the reader what to do: a fix, or help text
 * (both is fine). The type enforces it, so a rule cannot ship a finding that is a dead end.
 */
export type Report = {
  start: number;
  end: number;
  message: string;
  severity?: Severity;
} & ({ fix: Fix; help?: string } | { fix?: undefined; help: string });

export interface Rule {
  /** Same ids as zizmor where the check overlaps, so `# zizmor: ignore[...]` carries over. */
  id: string;
  /** Every severity the rule can report, highest first; the first is the default. */
  severities: readonly [Severity, ...Severity[]];
  summary: string;
  /** Why it matters and how to fix it by hand. Printed by `wactions explain <id>`. */
  docs: string;
  check(model: Model, report: (r: Report) => void, strict: boolean): void;
}

export const lineOf = (src: string, offset: number) =>
  src.slice(lineStart(src, offset), src.indexOf("\n", offset) >>> 0);

/** A step's, job's or workflow's env entry (in that order of precedence), as text. */
export function envText(
  m: Model,
  job: Job,
  step: Step,
  name: string,
  ignoreCase = false,
): string | undefined {
  for (const map of [step.env, mapAt(job.node, "env"), mapAt(m.root, "env")]) {
    // Shell variables are case-sensitive; the `env` context (`\${{ env.x }}`) is not.
    const key = ignoreCase
      ? map?.items.find(
          (p) => isScalar(p.key) && String(p.key.value).toLowerCase() === name.toLowerCase(),
        )
      : undefined;
    const value = text(scalarAt(map, key && isScalar(key.key) ? String(key.key.value) : name));
    if (value !== undefined) return value;
  }
  return undefined;
}

/** Every `${{ }}` in the file with its parse, computed once per file for the rules that need all. */
const expressionCache = new WeakMap<Model, (Span & { parsed: Parsed | undefined })[]>();

export function fileExpressions(m: Model): (Span & { parsed: Parsed | undefined })[] {
  let list = expressionCache.get(m);
  if (list === undefined) {
    list = findSpans(m.text, 0, m.text.length).map((s) =>
      Object.assign(s, { parsed: parse(s.source) }),
    );
    expressionCache.set(m, list);
  }
  return list;
}

export const at = (node: { range: Range }) => {
  const [start, end] = span(node);
  return { start, end };
};

export const RANK: Record<Taint, number> = { safe: 0, maybe: 1, input: 2, attacker: 3 };

export const DESCRIBE: Record<Taint, string> = {
  attacker: "is attacker-controlled",
  input: "is free text chosen outside the workflow",
  maybe: "may carry attacker-controlled data",
  safe: "is safe",
};

const NON_TEXT_INPUT = new Set(["boolean", "number", "choice", "environment"]);

/** Taint, with inputs declared as booleans, numbers or choices treated as safe. */
export function taintIn(m: Model, path: string): Taint {
  const t = taint(path);
  if (t !== "input") return t;
  const name = /^(?:github\.event\.)?inputs\.([^.]+)$/.exec(path)?.[1];
  const type = name === undefined ? undefined : m.inputTypes.get(name);
  return type !== undefined && NON_TEXT_INPUT.has(type) ? "safe" : t;
}

/** Every job- and step-level `if:` in the file. */
export function conditions(m: Model): YScalar[] {
  const out: YScalar[] = [];
  for (const job of m.jobs) {
    const own = job.node === m.root ? undefined : scalarAt(job.node, "if");
    if (own) out.push(own);
    for (const step of job.steps) {
      const cond = scalarAt(step.node, "if");
      if (cond) out.push(cond);
    }
  }
  return out;
}

/** Triggers that run with the base repository's secrets and token on events outsiders can cause. */
export const PRIVILEGED = ["pull_request_target", "workflow_run", "issue_comment"];

/**
 * The job's permissions (or the workflow's, when the job sets none) grant a write or id-token
 * scope. With no permissions: block anywhere the repository default applies, which may be write:
 * `unset` says what to assume then.
 */
export function grantsWrite(m: Model, job: Job, unset = true): boolean {
  const own = entry(job.node, "permissions")?.value;
  const perms = own ?? entry(m.root, "permissions")?.value;
  if (perms === undefined) return unset;
  if (isScalar(perms)) return perms.value === "write-all";
  if (!isMap(perms)) return false;
  return perms.items.some((p) => isScalar(p.value) && p.value.value === "write");
}
