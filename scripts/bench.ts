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
 * --check, --profile (audit timing only, no CLI, YAML-floor or scaling runs; used by
 * `pnpm bench:profile`), --only <substring> (audit only matching corpus files; no findings check).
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
  // pnpm forwards a literal `--` separator; drop it.
  args: process.argv.slice(2).filter((a) => a !== "--"),
  options: {
    dist: { type: "string", default: "dist" },
    iterations: { type: "string", default: "7" },
    save: { type: "boolean", default: false },
    "save-findings": { type: "boolean", default: false },
    check: { type: "boolean", default: false },
    profile: { type: "boolean", default: false },
    only: { type: "string" },
  },
});

const BASELINE = "bench-data/baseline.json";
const FINDINGS = "bench-data/findings.json";
/** Allowed slowdown before `bench:check` fails. Best-of-n timings, so 10% is above noise. */
const TOLERANCE = { auditMs: 1.1, coldPassMs: 1.1, coldStartMs: 1.25, cliRepoMs: 1.2 };

if (!existsSync(CORPUS_DIR)) {
  console.error("No corpus. Run `pnpm corpus` first.");
  process.exit(2);
}

const mod: typeof Wactions = await import(pathToFileURL(resolve(values.dist, "index.js")).href);
const sources = loadCorpus().filter(
  (s) => values.only === undefined || s.path.includes(values.only),
);
const bytes = sources.reduce((n, s) => n + s.text.length, 0);
const iterations = Number(values.iterations);

// ---- correctness: fingerprint every finding ---------------------------------
// Whole findings (message, help and fix edits included), in default and --strict mode, one JSON
// line each, so `diff` on the local copies shows exactly what moved.
const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const snapshot = (strict: boolean) =>
  mod
    .audit(sources, { strict })
    .map((f) => JSON.stringify(f))
    .toSorted(byText);
const lines = snapshot(false);
const strictLines = snapshot(true);
const sha = (l: string[]) => createHash("sha256").update(l.join("\n")).digest("hex");
const byRule: Record<string, number> = {};
for (const l of lines) {
  const rule = (JSON.parse(l) as { rule: string }).rule;
  byRule[rule] = (byRule[rule] ?? 0) + 1;
}
const findings = {
  total: lines.length,
  sha256: sha(lines),
  strictTotal: strictLines.length,
  strictSha256: sha(strictLines),
  byRule: Object.fromEntries(Object.entries(byRule).toSorted(([a], [b]) => byText(a, b))),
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

// Scaling: a file twice as big must cost about twice as much. For the largest and the densest
// (ms per KB) files, duplicate the `jobs:` block with renamed job keys and compare. Work that
// grows faster than the input shows up as a ratio near 4 instead of 2: yaml 2's Alias.resolve
// walked the whole document once per alias, so one 462 KB workflow with 314 aliases cost 10x per
// KB until the yaml 3 converter resolved aliases in a single pass.
const SCALING_LIMIT = 2.6;
const LARGE = 20 * 1024;
const doubled = (text: string): string | undefined => {
  const rows = text.split("\n");
  const start = rows.findIndex((l) => /^jobs:\s*(#.*)?$/.test(l));
  if (start === -1) return undefined;
  let end = start + 1;
  while (end < rows.length && !/^[^\s#]/.test(rows[end] ?? "")) end++;
  const body = rows.slice(start + 1, end);
  const indent = /^(\s+)\S/.exec(body.find((l) => /^\s+\S/.test(l)) ?? "")?.[1];
  if (indent === undefined) return undefined;
  const key = new RegExp(`^${indent}([\\w-]+):`);
  const copy = body.map((l) => l.replace(key, `${indent}$1__copy:`));
  return [...rows.slice(0, end), ...copy, ...rows.slice(end)].join("\n");
};
const scaling: { path: string; kb: number; msPerKb: number; ratio: number }[] = [];
if (!values.profile) {
  const large = sources
    .filter(
      (s) =>
        s.text.length >= LARGE && !s.path.endsWith("action.yml") && !s.path.endsWith("action.yaml"),
    )
    .map((s) => ({ s, msPerKb: time(3, () => mod.audit(s)) / (s.text.length / 1024) }));
  const pick = new Set([
    ...large.toSorted((a, b) => b.s.text.length - a.s.text.length).slice(0, 5),
    ...large.toSorted((a, b) => b.msPerKb - a.msPerKb).slice(0, 5),
  ]);
  for (const { s, msPerKb } of pick) {
    const text = doubled(s.text);
    if (text === undefined) continue;
    const big = { path: s.path, text };
    const ratio = time(5, () => mod.audit(big)) / time(5, () => mod.audit(s));
    scaling.push({ path: s.path, kb: s.text.length / 1024, msPerKb, ratio });
  }
  scaling.sort((a, b) => b.ratio - a.ratio);
}

// Cold: one pass per fresh process (best of 5). The in-process `audit` number repeats the same
// files, so caches that outlive a pass flatter it; this is what a real CLI run costs.
let coldPassMs = 0;
if (!values.profile && values.only === undefined) {
  coldPassMs = Infinity;
  for (let i = 0; i < 5; i++) {
    const out = execFileSync("node", ["scripts/lib/cold-pass.ts", values.dist], {
      encoding: "utf8",
    });
    coldPassMs = Math.min(coldPassMs, Number(out.trim()));
  }
}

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
  coldPassMs: round(coldPassMs),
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

const delta = (key: "auditMs" | "coldPassMs" | "yamlMs" | "coldStartMs" | "cliRepoMs") => {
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
if (coldPassMs > 0) {
  console.log(
    `cold     ${current.coldPassMs} ms${delta("coldPassMs")}  one pass, fresh process (what a CLI run costs)`,
  );
}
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
if (scaling.length > 0) {
  console.log(`scaling  time for 2× input / time for 1× (linear ≈ 2, limit ${SCALING_LIMIT}):`);
  for (const f of scaling.slice(0, 3)) {
    console.log(
      `           ${f.ratio.toFixed(2)}  ${f.path} (${Math.round(f.kb)} KB, ${f.msPerKb.toFixed(2)} ms/KB)`,
    );
  }
}
if (baseline.machine !== undefined && baseline.machine !== current.machine) {
  console.log(`note     baseline was measured on ${baseline.machine}; timings are not comparable`);
}

const sameFindings =
  values.only !== undefined ||
  (accepted.sha256 === findings.sha256 && accepted.strictSha256 === findings.strictSha256);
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
const all = [...lines, ...strictLines.map((l) => `strict ${l}`)].join("\n");
writeFileSync("bench-data/findings.local.txt", `${all}\n`);

// --save records timings and findings; --save-findings only findings (a rule change made on
// another machine must not replace this machine's timing baseline).
if (values.save || values["save-findings"]) {
  writeFileSync(FINDINGS, `${JSON.stringify(findings, null, 2)}\n`);
  writeFileSync("bench-data/findings.accepted.local.txt", `${all}\n`);
  console.log(`saved    ${FINDINGS}`);
}
if (values.save) {
  writeFileSync(BASELINE, `${JSON.stringify(current, null, 2)}\n`);
  console.log(`saved    ${BASELINE}`);
}

if (values.check) {
  const failures: string[] = [];
  if (!sameFindings) {
    failures.push(
      "findings changed: diff bench-data/findings.accepted.local.txt bench-data/findings.local.txt, then `pnpm findings:accept` if intended",
    );
  }
  const worst = scaling[0];
  if (worst && worst.ratio > SCALING_LIMIT) {
    failures.push(
      `${worst.path}: doubling the input costs ${worst.ratio.toFixed(2)}× (limit ${SCALING_LIMIT}); something grows faster than the input. Profile it with \`pnpm bench:profile --only ${worst.path}\``,
    );
  }
  const sameMachine = baseline.machine === current.machine;
  for (const key of ["auditMs", "coldPassMs", "coldStartMs", "cliRepoMs"] as const) {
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
