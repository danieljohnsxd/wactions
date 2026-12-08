import { Lexer, Parser } from "@actions/expressions";
import {
  Binary,
  ContextAccess,
  type Expr,
  FunctionCall,
  Grouping,
  IndexAccess,
  Literal,
  Logical,
  Star,
  Unary,
} from "@actions/expressions/ast";

/** Workflow-only functions the expressions package does not know (it ships the core ones). */
const FUNCTIONS = [
  { name: "hashFiles", minArgs: 1, maxArgs: 255 },
  { name: "success", minArgs: 0, maxArgs: 0 },
  { name: "always", minArgs: 0, maxArgs: 0 },
  { name: "cancelled", minArgs: 0, maxArgs: 0 },
  { name: "failure", minArgs: 0, maxArgs: 0 },
];

const CONTEXTS = [
  "github",
  "env",
  "inputs",
  "secrets",
  "vars",
  "steps",
  "needs",
  "matrix",
  "strategy",
  "job",
  "jobs",
  "runner",
];

/** One `${{ … }}` occurrence, with offsets into the text that was scanned. */
export interface Span {
  /** Offset of `$`. */
  start: number;
  /** Offset just past `}}`. */
  end: number;
  /** The expression between the braces, trimmed. */
  source: string;
}

/** Finds every `${{ … }}` in `text[from, to)`. */
export function findSpans(text: string, from: number, to: number): Span[] {
  const spans: Span[] = [];
  let at = text.indexOf("${{", from);
  while (at !== -1 && at < to) {
    // `}}` inside a '…' string literal does not close the expression ('' escapes a quote), as in
    // GitHub's own reader: ${{ format('{{x}}', y) }}.
    let close = -1;
    let quoted = false;
    for (let i = at + 3; i < to - 1; i++) {
      const c = text[i];
      if (c === "'") quoted = !quoted;
      else if (!quoted && c === "}" && text[i + 1] === "}") {
        close = i;
        break;
      }
    }
    if (close === -1) break;
    spans.push({ start: at, end: close + 2, source: text.slice(at + 3, close).trim() });
    at = text.indexOf("${{", close + 2);
  }
  return spans;
}

export interface Parsed {
  /** Every context path the expression reads, lowercased: `github.event.issue.title`, `steps.*.outputs.x`. */
  paths: string[];
  /** The expression is a single context access such as `github.head_ref`, with no operators or calls. */
  pure: boolean;
  /** Calls, lowercased, with their first argument's path when it is a bare access: `tojson(secrets)`. */
  calls: string[];
}

/**
 * Parse results by source text. The same expressions (`github.sha`, `matrix.os`) recur across
 * steps, rules and files, and results are read-only. Cleared when it grows large, so a long-lived
 * process (an editor, a server) keeps a bounded memory.
 */
const parsed = new Map<string, Parsed | undefined>();

/** Parses an expression body. Returns undefined when GitHub's parser rejects it. */
export function parse(source: string): Parsed | undefined {
  if (parsed.has(source)) return parsed.get(source);
  if (parsed.size >= 50_000) parsed.clear();
  const result = parseUncached(source);
  parsed.set(source, result);
  return result;
}

function parseUncached(source: string): Parsed | undefined {
  let expr: Expr;
  try {
    expr = new Parser(new Lexer(source).lex().tokens, CONTEXTS, FUNCTIONS).parse();
  } catch {
    return undefined;
  }
  const paths: string[] = [];
  const calls: string[] = [];
  collect(expr, paths, calls);
  return { paths, pure: accessPath(expr) !== undefined, calls };
}

function accessPath(e: Expr): string | undefined {
  if (e instanceof ContextAccess) return e.name.lexeme.toLowerCase();
  if (!(e instanceof IndexAccess)) return undefined;
  const base = accessPath(e.expr);
  if (base === undefined) return undefined;
  const index = e.index;
  if (index instanceof Literal && typeof index.token.value === "string") {
    return `${base}.${index.token.value.toLowerCase()}`;
  }
  if (index instanceof Literal && index.token.lexeme !== "" && index.token.value === undefined) {
    return `${base}.${index.token.lexeme.toLowerCase()}`;
  }
  return `${base}.*`;
}

function collect(e: Expr, paths: string[], calls: string[]): void {
  const path = accessPath(e);
  if (path !== undefined) {
    paths.push(path);
    // `a[b]` also reads `b`.
    if (e instanceof IndexAccess && !(e.index instanceof Literal) && !(e.index instanceof Star)) {
      collect(e.index, paths, calls);
    }
    return;
  }
  if (e instanceof IndexAccess) {
    collect(e.expr, paths, calls);
    collect(e.index, paths, calls);
  } else if (e instanceof FunctionCall) {
    const name = e.functionName.lexeme.toLowerCase();
    const first = e.args[0];
    const arg = first === undefined ? undefined : accessPath(first);
    calls.push(`${name}(${arg ?? ""})`);
    // These return booleans, so their arguments never reach the output.
    if (name === "contains" || name === "startswith" || name === "endswith") return;
    for (const a of e.args) collect(a, paths, calls);
  } else if (e instanceof Binary) {
    // Comparisons (==, !=, <, …) yield booleans: their operands never reach the output.
  } else if (e instanceof Logical) {
    for (const a of e.args) collect(a, paths, calls);
  } else if (e instanceof Unary) {
    // `!x` yields a boolean.
  } else if (e instanceof Grouping) {
    collect(e.group, paths, calls);
  }
}

/** Fields of a webhook payload that whoever opens the issue, PR, comment, branch or commit controls. */
const ATTACKER_FIELDS = new Set([
  "body",
  "title",
  "message",
  "name",
  "email",
  "ref",
  "label",
  "default_branch",
  "page_name",
  "head_branch",
  "display_title",
  "description",
  "homepage",
  "from",
  "path",
]);

/** Payload subtrees the repository owns, or that need write access to set. */
const REPO_OWNED = [
  "github.event.repository.",
  "github.event.organization.",
  "github.event.enterprise.",
  "github.event.installation.",
  "github.event.sender.",
];

/** Payload subtrees set by whoever dispatches or releases: free text from outside the workflow. */
const WRITER_SET = [
  "github.event.inputs.",
  "github.event.client_payload",
  "github.event.release.",
  "github.event.ref",
  "github.event.base_ref",
];

/** Text fields of writer-set payloads. */
const WRITER_TEXT = new Set(["tag_name", "target_commitish", "base_ref"]);

/** Names that are objects at the top of an event but counts inside one (pull_request.commits). */
const COUNTS = new Set(["commits", "comments", "review_comments"]);

/** Event objects whose serialised form includes attacker text. */
const OBJECTS = new Set([
  "issue",
  "pull_request",
  "comment",
  "review",
  "review_comment",
  "discussion",
  "head_commit",
  "commits",
  "pages",
  "workflow_run",
  "merge_group",
  "changes",
]);

export type Taint = "attacker" | "input" | "maybe" | "safe";

/**
 * How far an outsider can control a context path.
 * - `attacker`: set by whoever opens an issue, PR, comment, branch or commit.
 * - `input`: free text chosen outside the workflow (inputs, dispatch payloads, release text, ref names).
 * - `maybe`: step outputs, job outputs and env, which may carry attacker data.
 * - `safe`: secrets, vars, SHAs, ids, logins and runner facts.
 */
export function taint(path: string): Taint {
  if (path === "github.head_ref") return "attacker";
  if (path === "github.event" || path === "github") return "attacker";
  // Whole objects of free text: toJSON(inputs), toJSON(github.event.client_payload), …
  if (
    [
      "inputs",
      "github.event.inputs",
      "github.event.client_payload",
      "github.event.release",
    ].includes(path)
  ) {
    return "input";
  }
  // A nested object whose serialised form includes attacker text: github.event.workflow_run.head_commit.
  // Not pull_request.commits or issue.comments, which are counts.
  const leaf = path.slice(path.lastIndexOf(".") + 1);
  if (path.startsWith("github.event.") && OBJECTS.has(leaf) && !COUNTS.has(leaf)) {
    return "attacker";
  }
  if (path.startsWith("github.event.")) {
    if (REPO_OWNED.some((p) => path.startsWith(p))) return "safe";
    const last = path.slice(path.lastIndexOf(".") + 1);
    // Dispatch inputs and payloads are free text in full.
    if (path.startsWith("github.event.inputs.") || path.startsWith("github.event.client_payload")) {
      return "input";
    }
    // Releases, push refs, the PR's base branch and labels are set by people with write
    // access: only their text fields are free text, ids, SHAs, dates and flags are not.
    if (
      WRITER_SET.some((p) => path.startsWith(p)) ||
      path.includes(".base.") ||
      path.includes(".labels.")
    ) {
      return ATTACKER_FIELDS.has(last) || WRITER_TEXT.has(last) || path === "github.event.ref"
        ? "input"
        : "safe";
    }
    // A whole object such as github.event.pull_request prints its body and title too.
    if (OBJECTS.has(path.slice("github.event.".length))) return "attacker";
    // workflow_run.head_repository.owner.login is the fork owner's name.
    if (path.endsWith("head_repository.owner.login")) return "attacker";
    return ATTACKER_FIELDS.has(last) ? "attacker" : "safe";
  }
  if (path.startsWith("inputs.") || path === "github.ref_name" || path === "github.base_ref") {
    return "input";
  }
  if (path.startsWith("env.") || /^(steps|needs)\.[^.]+\.outputs\./.test(path)) return "maybe";
  return "safe";
}

/** Runner variables that already hold a context value, so a fix needs no new env entry. */
export const RUNNER_VARS: Record<string, string> = {
  "github.head_ref": "GITHUB_HEAD_REF",
  "github.base_ref": "GITHUB_BASE_REF",
  "github.ref_name": "GITHUB_REF_NAME",
};
