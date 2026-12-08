import type { Finding } from "./types.ts";

export type Format = "text" | "json" | "github";

/**
 * - `text`: one finding per line plus its fix or help, for agents and terminals.
 * - `json`: `{ version: 1, findings, summary }`, with fix edits as offsets.
 * - `github`: workflow commands that annotate the PR diff.
 */
export function format(findings: readonly Finding[], as: Format, files: number): string {
  const fixable = findings.filter((f) => f.fix?.safe === true).length;
  const unsafe = findings.filter((f) => f.fix?.safe === false).length;
  if (as === "json") {
    return JSON.stringify(
      { version: 1, findings, summary: { files, findings: findings.length, fixable, unsafe } },
      null,
      2,
    );
  }
  if (as === "github") {
    const level = { high: "error", medium: "warning", low: "notice" } as const;
    return findings
      .map(
        (f) =>
          `::${level[f.severity]} file=${property(f.file)},line=${f.line},col=${f.column},endLine=${f.endLine},endColumn=${f.endColumn},title=${property(f.rule)}::${escape(f.message)}`,
      )
      .join("\n");
  }
  if (findings.length === 0) return `No findings in ${files} file${files === 1 ? "" : "s"}.`;
  const lines: string[] = [];
  for (const f of findings) {
    lines.push(`${f.file}:${f.line}:${f.column} ${f.severity} ${f.rule}: ${f.message}`);
    if (f.fix) lines.push(`  fix${f.fix.safe ? "" : " (unsafe)"}: ${f.fix.description}`);
    if (f.help !== undefined && f.fix?.safe !== true) lines.push(`  help: ${f.help}`);
  }
  const tail = [
    `${findings.length} finding${findings.length === 1 ? "" : "s"} in ${files} file${files === 1 ? "" : "s"}`,
    fixable > 0 ? `${fixable} fixable with --fix` : "",
    unsafe > 0 ? `${unsafe} more with --fix=all` : "",
  ].filter(Boolean);
  lines.push("", `${tail.join(", ")}. Run \`wactions explain <rule>\` for why and how.`);
  return lines.join("\n");
}

/** Workflow-command property values also reserve `:` and `,`. */
function property(s: string): string {
  return escape(s).replaceAll(":", "%3A").replaceAll(",", "%2C");
}

function escape(s: string): string {
  return s.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
}
