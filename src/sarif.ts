import pkg from "../package.json" with { type: "json" };
import { rules, schemaRule } from "./rules/index.ts";
import type { Finding, Severity } from "./types.ts";

/** GitHub code scanning ranks security alerts by these scores: ≥7 high, ≥4 medium, else low. */
const SCORE: Record<Severity, string> = { high: "8.0", medium: "5.0", low: "2.0" };
const LEVEL: Record<Severity, string> = { high: "error", medium: "warning", low: "note" };

/** A finding's path as a SARIF URI: relative paths stay relative to the checkout root. */
function uri(path: string): string {
  const slashed = path.replaceAll("\\", "/");
  const encoded = slashed.split("/").map(encodeURIComponent).join("/");
  if (/^[A-Za-z]:\//.test(slashed)) return `file:///${encoded.replace("%3A", ":")}`;
  return slashed.startsWith("/") ? `file://${encoded}` : encoded;
}

/**
 * SARIF 2.1.0 for GitHub code scanning (`github/codeql-action/upload-sarif`) and other SARIF
 * viewers. Every rule is listed, so alerts close when a finding goes away. A rule's
 * `security-severity` is its default severity; each result carries its own `level`.
 */
export function sarif(findings: readonly Finding[]): string {
  const all = [...rules, schemaRule];
  const index = new Map(all.map((r, i) => [r.id, i]));
  const run = {
    tool: {
      driver: {
        name: "wactions",
        version: pkg.version,
        semanticVersion: pkg.version,
        informationUri: pkg.homepage,
        rules: all.map((r) => ({
          id: r.id,
          name: r.id,
          shortDescription: { text: r.summary },
          fullDescription: { text: r.summary },
          help: { text: r.docs, markdown: r.docs },
          helpUri: `${pkg.homepage.replace(/#.*$/, "")}#rules`,
          defaultConfiguration: { level: LEVEL[r.severities[0]] },
          properties: {
            tags: ["security"],
            precision: "high",
            "security-severity": SCORE[r.severities[0]],
          },
        })),
      },
    },
    columnKind: "utf16CodeUnits",
    results: findings.map((f) => {
      const artifactLocation = { uri: uri(f.file), uriBaseId: "%SRCROOT%" };
      return {
        ruleId: f.rule,
        ruleIndex: index.get(f.rule) ?? -1,
        level: LEVEL[f.severity],
        message: { text: f.help === undefined ? f.message : `${f.message}. ${f.help}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation,
              region: {
                startLine: f.line,
                startColumn: f.column,
                endLine: f.endLine,
                endColumn: f.endColumn,
              },
            },
          },
        ],
        properties: { "security-severity": SCORE[f.severity] },
        ...(f.fix && {
          fixes: [
            {
              description: { text: `${f.fix.safe ? "" : "(unsafe) "}${f.fix.description}` },
              artifactChanges: [
                {
                  artifactLocation,
                  replacements: f.fix.edits.map((e) => ({
                    deletedRegion: { charOffset: e.start, charLength: e.end - e.start },
                    insertedContent: { text: e.text },
                  })),
                },
              ],
            },
          ],
        }),
      };
    }),
  };
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [run],
  });
}
