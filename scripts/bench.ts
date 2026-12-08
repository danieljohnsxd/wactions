/**
 * Performance benchmark with a correctness guard, for hill climbing.
 *
 *   pnpm bench            # build, measure, compare with bench-data/baseline.json
 *   pnpm bench:check      # same, but exit 1 on a findings change or a regression
 *   pnpm bench:accept     # record the current numbers and findings as the new baseline
 *
 * Every run first audits the whole pinned corpus and fingerprints the findings.
 * A perf change that alters any finding fails `bench:check`: speed may never
 * change results by accident. When results change on purpose (a rule change),
 * accept them with `bench:accept` in the same commit and say why.
 *
 * Flags: --dist <dir> (default dist), --iterations <n> (default 7), --save,
 * --check, --profile (audit timing only, no CLI or YAML-floor runs; used by `pnpm profile`).
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { cpus } from "node:os";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { parseDocument } from "yaml";
import type * as Wactions from "../dist/index.js";
import { CORPUS_DIR, loadCorpus, pins, repoDir } from "./lib/corpus.ts";

const { values } = parseArgs({
  options: {
    dist: { type: "string", default: "dist" },
    iterations: { type: "string", default: "7" },
    save: { type: "boolean", default: false },
    check: { type: "boolean", default: false },
    profile: { type: "boolean", default: false },
  },
});

const BASELINE = "bench-data/baseline.json";
const FINDINGS = "bench-data/findings.json";
/** Allowed slowdown before `bench:check` fails. Best-of-n timings, so 10% is above noise. */
const TOLERANCE = { auditMs: 1.1, coldStartMs: 1.25, cliRepoMs: 1.2 };

if (!existsSync(CORPUS_DIR)) {
  console.error("No corpus. Run `pnpm corpus` first.");
  process.exit(2);
}

const mod: typeof Wactions = await import(pathToFileURL(resolve(values.dist, "index.js")).href);
const sources = loadCorpus();
const bytes = sources.reduce((n, s) => n + s.text.length, 0);
const iterations = Number(values.iterations);

// ---- correctness: fingerprint every finding ---------------------------------
const lines = mod
  .audit(sources)
  .map((f) => `${f.file}:${f.line}:${f.column} ${f.severity} ${f.rule}`)
  .toSorted((a, b) => (a < b ? -1 : a > b ? 1 : 0));
const byRule: Record<string, number> = {};
for (const l of lines) {
  const rule = l.slice(l.lastIndexOf(" ") + 1);
  byRule[rule] = (byRule[rule] ?? 0) + 1;
}
const findings = {
  total: lines.length,
  sha256: createHash("sha256").update(lines.join("\n")).digest("hex"),
  byRule: Object.fromEntries(Object.entries(byRule).toSorted(([a], [b]) => (a < b ? -1 : 1))),
};

// ---- timing ------------------------------------------------------------------
/**
 * Best of n, in ms. The minimum is the least noisy single number: background load only ever
 * adds time, so the fastest run is the closest to the code's true cost.
 */
const time = (n: number, f: () => void) => {
  let best = Infinity;
  for (let i = 0; i < n; i++) {
    const t = performance.now();
    f();
    best = Math.min(best, performance.now() - t);
  }
  return best;
};

// One audit() call per file, as the CLI does. One warm-up pass first.
const auditAll = () => {
  for (const s of sources) mod.audit(s);
};
auditAll();
const auditMs = time(iterations, auditAll);
// The YAML parse alone: the floor that everything else sits on.
const yamlMs = values.profile
  ? 0
  : time(iterations, () => {
      for (const s of sources) parseDocument(s.text);
    });

let coldStartMs = 0;
let cliRepoMs = 0;
let cliRepo = "";
if (!values.profile) {
  const cli = resolve(values.dist, "cli.js");
  const node = (args: string[]) => () => {
    try {
      execFileSync("node", [cli, ...args], { stdio: "ignore" });
    } catch {
      // Exit 1 means findings; the timing is what matters.
    }
  };
  coldStartMs = time(15, node(["--version"]));
  // The repo with the most workflow files: a realistic single CLI run.
  const counts = new Map<string, number>();
  for (const s of sources) {
    const repo = s.path.split("/").slice(0, 2).join("/");
    counts.set(repo, (counts.get(repo) ?? 0) + 1);
  }
  [cliRepo] = [...counts].toSorted((a, b) => b[1] - a[1])[0] ?? [""];
  cliRepoMs = time(7, node([repoDir(cliRepo)]));
}

// ---- report --------------------------------------------------------------------
const current = {
  commit: execFileSync("git", ["rev-parse", "--short", "HEAD"], { encoding: "utf8" }).trim(),
  machine: `${cpus()[0]?.model ?? "?"} / node ${process.version}`,
  files: sources.length,
  repos: pins().length,
  auditMs: round(auditMs),
  usPerFile: round((auditMs * 1000) / sources.length),
  mbPerSecond: round(bytes / 1e6 / (auditMs / 1000)),
  yamlMs: round(yamlMs),
  coldStartMs: round(coldStartMs),
  cliRepo,
  cliRepoMs: round(cliRepoMs),
};

function round(n: number): number {
  return Math.round(n * 10) / 10;
}

const baseline: Partial<typeof current> = existsSync(BASELINE)
  ? (JSON.parse(readFileSync(BASELINE, "utf8")) as Partial<typeof current>)
  : {};
const accepted: Partial<typeof findings> = existsSync(FINDINGS)
  ? (JSON.parse(readFileSync(FINDINGS, "utf8")) as Partial<typeof findings>)
  : {};

const delta = (key: "auditMs" | "yamlMs" | "coldStartMs" | "cliRepoMs") => {
  const was = baseline[key];
  if (was === undefined || was === 0 || current[key] === 0) return "";
  const pct = ((current[key] - was) / was) * 100;
  return ` (${pct >= 0 ? "+" : ""}${pct.toFixed(1)}% vs ${was})`;
};

console.log(
  `corpus   ${current.files} files from ${current.repos} repos, ${round(bytes / 1e6)} MB`,
);
console.log(
  `audit    ${current.auditMs} ms${delta("auditMs")}  ${current.usPerFile} µs/file, ${current.mbPerSecond} MB/s`,
);
if (!values.profile)
  console.log(
    `  yaml   ${current.yamlMs} ms${delta("yamlMs")}  (parse alone; the rest is GitHub's schema parser and the rules)`,
  );
if (!values.profile) {
  console.log(
    `startup  ${current.coldStartMs} ms${delta("coldStartMs")}  node dist/cli.js --version`,
  );
  console.log(`cli      ${current.cliRepoMs} ms${delta("cliRepoMs")}  on ${cliRepo}`);
}
if (baseline.machine !== undefined && baseline.machine !== current.machine) {
  console.log(`note     baseline was measured on ${baseline.machine}; timings are not comparable`);
}

const sameFindings = accepted.sha256 === findings.sha256;
console.log(
  `findings ${findings.total} ${sameFindings ? "(unchanged)" : accepted.sha256 === undefined ? "(no snapshot yet)" : "CHANGED"}`,
);
if (!sameFindings && accepted.byRule) {
  for (const rule of new Set([...Object.keys(accepted.byRule), ...Object.keys(findings.byRule)])) {
    const was = accepted.byRule[rule] ?? 0;
    const now = findings.byRule[rule] ?? 0;
    if (was !== now) console.log(`  ${rule}: ${was} → ${now}`);
  }
}
// Keep the full list locally so a change can be diffed line by line.
writeFileSync("bench-data/findings.local.txt", `${lines.join("\n")}\n`);

if (values.save) {
  writeFileSync(BASELINE, `${JSON.stringify(current, null, 2)}\n`);
  writeFileSync(FINDINGS, `${JSON.stringify(findings, null, 2)}\n`);
  writeFileSync("bench-data/findings.accepted.local.txt", `${lines.join("\n")}\n`);
  console.log(`saved    ${BASELINE} and ${FINDINGS}`);
}

if (values.check) {
  const failures: string[] = [];
  if (!sameFindings) {
    failures.push(
      "findings changed: diff bench-data/findings.accepted.local.txt bench-data/findings.local.txt, then `pnpm bench:accept` if intended",
    );
  }
  const sameMachine = baseline.machine === current.machine;
  for (const key of ["auditMs", "coldStartMs", "cliRepoMs"] as const) {
    const was = baseline[key];
    if (!sameMachine || was === undefined || current[key] === 0) continue;
    if (current[key] > was * TOLERANCE[key]) {
      failures.push(`${key} regressed: ${current[key]} ms vs ${was} ms (limit ×${TOLERANCE[key]})`);
    }
  }
  for (const f of failures) console.log(`FAIL     ${f}`);
  if (failures.length === 0) console.log("ok       no findings change, no regression");
  process.exitCode = failures.length > 0 ? 1 : 0;
}
