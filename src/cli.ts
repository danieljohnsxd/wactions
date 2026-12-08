#!/usr/bin/env node
import * as nodeModule from "node:module";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";
import { audit, fix } from "./audit.ts";
import { format } from "./format.ts";
import pkg from "../package.json" with { type: "json" };
import { findRule, rules, schemaRule } from "./rules/index.ts";
import type { Source } from "./types.ts";

// Node 22.1+ caches compiled code between runs. Bun and Deno lack it, so feature-test rather
// than import it by name (a missing named export fails at link time).
if ("enableCompileCache" in nodeModule) nodeModule.enableCompileCache();

const HELP = `wactions: GitHub Actions security linter

Usage:
  wactions [paths...]          Audit workflows (default: .github/workflows and actions in .)
  wactions explain <rule>      Why a rule matters and how to fix it by hand
  wactions rules               List rules

Options:
  --fix[=all]       Apply safe fixes; =all also applies unsafe ones
  --strict          Also report lower-confidence findings
  --only <rules>    Run only these rules (comma-separated or repeated)
  --skip <rules>    Skip these rules
  --format <f>      text (default), json, github, sarif
  --json            Same as --format json
  -h, --help        Show help
  -v, --version     Show version

Exit codes: 0 no findings, 1 findings, 2 usage error.
Ignore a finding with a comment: # wactions: ignore[rule-id]`;

/** `--only a,b --only c` → ["a", "b", "c"]. */
const ruleIds = (v: string[] | undefined) =>
  v
    ?.flatMap((x) => x.split(","))
    .map((x) => x.trim())
    .filter(Boolean);

function main(argv: string[]): number {
  let args;
  try {
    args = parseArgs({
      // A bare `--fix` means safe fixes; spelled out so parseArgs does not take the next path as its value.
      args: argv.map((a) => (a === "--fix" ? "--fix=safe" : a)),
      allowPositionals: true,
      options: {
        fix: { type: "string" },
        strict: { type: "boolean" },
        only: { type: "string", multiple: true },
        skip: { type: "string", multiple: true },
        format: { type: "string" },
        json: { type: "boolean" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
      },
    });
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n\n${HELP}\n`);
    return 2;
  }
  const { values, positionals } = args;
  if (values.help === true) return print(HELP, 0);
  if (values.version === true) return print(pkg.version, 0);

  if (positionals[0] === "rules") {
    const all = [...rules, schemaRule];
    if (values.json === true || values.format === "json") {
      const list = all.map(({ id, severities, summary }) => ({ id, severities, summary }));
      return print(JSON.stringify(list, null, 2), 0);
    }
    const width = Math.max(...all.map((r) => r.id.length)) + 2;
    return print(
      all
        .map((r) => `${r.id.padEnd(width)}${r.severities.join("/").padEnd(19)}${r.summary}`)
        .join("\n"),
      0,
    );
  }
  if (positionals[0] === "explain") {
    if (positionals[1] === undefined)
      return fail("Usage: wactions explain <rule>. Run `wactions rules` for the list.");
    const rule = findRule(positionals[1]);
    if (!rule) return fail(`Unknown rule ${positionals[1]}. Run \`wactions rules\`.`);
    return print(`${rule.id} (${rule.severities.join("/")}): ${rule.summary}\n\n${rule.docs}`, 0);
  }

  const as = values.json === true ? "json" : (values.format ?? "text");
  if (as !== "text" && as !== "json" && as !== "github" && as !== "sarif")
    return fail(`Unknown format ${as}.`);
  if (values.fix !== undefined && values.fix !== "safe" && values.fix !== "all") {
    return fail(`--fix takes no value or =all, not ${values.fix}.`);
  }
  const strict = values.strict === true;
  const only = ruleIds(values.only);
  const skip = ruleIds(values.skip);
  const unknown = [...(only ?? []), ...(skip ?? [])].filter((id) => findRule(id) === undefined);
  if (unknown.length > 0)
    return fail(`Unknown rule ${unknown.join(", ")}. Run \`wactions rules\`.`);
  const selection = { strict, ...(only && { only }), ...(skip && { skip }) };

  const paths = discover(positionals.length > 0 ? positionals : ["."]);
  if (paths === undefined) return 2;
  if (paths.length === 0) return fail("No workflow or action files found.");
  let sources: Source[] = paths.map((p) => ({ path: p, text: readFileSync(p, "utf8") }));

  if (values.fix !== undefined) {
    let applied = 0;
    sources = sources.map((s) => {
      const result = fix(s, { ...selection, unsafe: values.fix === "all" });
      if (result.applied > 0) writeFileSync(s.path, result.text);
      applied += result.applied;
      return { path: s.path, text: result.text };
    });
    process.stderr.write(`Applied ${applied} fix${applied === 1 ? "" : "es"}.\n`);
  }

  const findings = audit(sources, selection);
  const out = format(findings, as, sources.length);
  if (out !== "") process.stdout.write(`${out}\n`);
  return findings.length > 0 ? 1 : 0;
}

/** Files as given, or for a directory its .github/workflows/*.yml and action.yml files. */
/** A path relative to the working directory, or absolute for files outside it. */
function shown(p: string): string {
  const rel = relative(".", p);
  return rel === "" || rel.startsWith("..") ? resolve(p) : rel;
}

function discover(inputs: string[]): string[] | undefined {
  const found = new Set<string>();
  let missing = false;
  for (const input of inputs) {
    if (!existsSync(input)) {
      process.stderr.write(`Not found: ${input}\n`);
      missing = true;
      continue;
    }
    if (statSync(input).isFile()) {
      found.add(input);
      continue;
    }
    for (const f of yamlFiles(join(input, ".github", "workflows"))) found.add(f);
    for (const f of [join(input, "action.yml"), join(input, "action.yaml")]) {
      if (existsSync(f)) found.add(f);
    }
    // Composite actions can live anywhere under .github/ (actions/, workflows/actions/, …).
    for (const f of actionFiles(join(input, ".github"))) found.add(f);
    // A path that is itself a workflows folder, or a repository's .github folder.
    if (basename(input) === "workflows") for (const f of yamlFiles(input)) found.add(f);
    if (basename(input) === ".github") {
      for (const f of yamlFiles(join(input, "workflows"))) found.add(f);
      for (const f of actionFiles(input)) found.add(f);
    }
  }
  if (missing) return undefined;
  // Deduplicate after normalising, so `w.yml` and `./w.yml` are one file.
  return [...new Set([...found].map(shown))].toSorted();
}

function yamlFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => /\.ya?ml$/.test(f))
    .map((f) => join(dir, f));
}

function actionFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((d) => d.isFile() && /^action\.ya?ml$/.test(d.name))
    .map((d) => join(d.parentPath, d.name));
}

function print(text: string, code: number): number {
  process.stdout.write(`${text}\n`);
  return code;
}

function fail(message: string): number {
  process.stderr.write(`${message}\n`);
  return 2;
}

process.exitCode = main(process.argv.slice(2));
