/**
 * Where does the time go? Builds an unminified bundle with source maps,
 * runs the corpus benchmark under `node --cpu-prof`, and attributes self time
 * to original source files and packages through the source map.
 *
 *   pnpm bench:profile               # summary in the terminal
 *   pnpm bench:profile --top 40   # more functions
 *   pnpm bench:profile --only microsoft/vscode   # only matching corpus files
 *
 * The raw .cpuprofile stays in .tmp/profile/ for Chrome DevTools or speedscope.
 */
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  // pnpm forwards a literal `--` separator; drop it.
  args: process.argv.slice(2).filter((a) => a !== "--"),
  options: { top: { type: "string", default: "25" }, only: { type: "string" } },
});
const OUT = ".tmp/profile";

execFileSync(
  "pnpm",
  [
    "exec",
    "tsdown",
    "--no-minify",
    "--sourcemap",
    "--no-publint",
    "-d",
    OUT,
    "--logLevel",
    "error",
  ],
  { stdio: "inherit" },
);
execFileSync(
  "node",
  [
    "--cpu-prof",
    `--cpu-prof-dir=${OUT}`,
    "scripts/bench.ts",
    "--dist",
    OUT,
    "--profile",
    "--iterations",
    // A single file needs many passes to give the profiler enough samples.
    values.only === undefined ? "5" : "200",
    ...(values.only === undefined ? [] : ["--only", values.only]),
  ],
  { stdio: "inherit" },
);

const newest = readdirSync(OUT)
  .filter((f) => f.endsWith(".cpuprofile"))
  .map((f) => join(OUT, f))
  .toSorted((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs)[0];
if (newest === undefined) throw new Error("no .cpuprofile written");

interface CallFrame {
  functionName: string;
  url: string;
  lineNumber: number;
  columnNumber: number;
}
interface ProfileNode {
  id: number;
  callFrame: CallFrame;
  hitCount?: number;
}
interface Profile {
  nodes: ProfileNode[];
  samples: number[];
}
const profile = JSON.parse(readFileSync(newest, "utf8")) as Profile;
const total = profile.samples.length;

// ---- source maps: decode once per bundle file -------------------------------
interface Mapped {
  source: string;
  line: number;
}
const maps = new Map<string, ((line: number, col: number) => Mapped | undefined) | undefined>();
function mapper(url: string) {
  if (!maps.has(url)) {
    let fn: ((line: number, col: number) => Mapped | undefined) | undefined;
    try {
      const raw = JSON.parse(readFileSync(`${fileURLToPath(url)}.map`, "utf8")) as {
        sources: string[];
        mappings: string;
      };
      fn = decode(raw.sources, raw.mappings);
    } catch {
      fn = undefined;
    }
    maps.set(url, fn);
  }
  return maps.get(url);
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/** Minimal source-map v3 decoder: generated (line, col) → original source and line. */
function decode(sources: string[], mappings: string) {
  const lines: [number, number, number][][] = [];
  let src = 0;
  let srcLine = 0;
  for (const text of mappings.split(";")) {
    const segs: [number, number, number][] = [];
    let col = 0;
    for (const seg of text.split(",")) {
      if (seg === "") continue;
      const v: number[] = [];
      let value = 0;
      let shift = 0;
      for (const ch of seg) {
        const digit = B64.indexOf(ch);
        value += (digit & 31) << shift;
        if (digit & 32) {
          shift += 5;
        } else {
          v.push(value & 1 ? -(value >>> 1) : value >>> 1);
          value = 0;
          shift = 0;
        }
      }
      col += v[0] ?? 0;
      if (v.length >= 4) {
        src += v[1] ?? 0;
        srcLine += v[2] ?? 0;
        segs.push([col, src, srcLine]);
      }
    }
    lines.push(segs);
  }
  return (line: number, col: number): Mapped | undefined => {
    const segs = lines[line];
    if (!segs) return undefined;
    let best: [number, number, number] | undefined;
    for (const s of segs) {
      if (s[0] > col) break;
      best = s;
    }
    return best ? { source: sources[best[1]] ?? "?", line: best[2] + 1 } : undefined;
  };
}

function packageOf(source: string): string {
  const m = /node_modules\/(?:\.pnpm\/[^/]+\/node_modules\/)?((?:@[^/]+\/)?[^/]+)/.exec(source);
  if (m?.[1] !== undefined) return m[1];
  if (source.includes("/src/") || source.startsWith("src/") || source.startsWith("../src/")) {
    return "wactions (src)";
  }
  return source;
}

// ---- attribute self time --------------------------------------------------------
const byPackage = new Map<string, number>();
const byFile = new Map<string, number>();
const byFunction = new Map<string, number>();
const add = (m: Map<string, number>, k: string, n: number) => m.set(k, (m.get(k) ?? 0) + n);

for (const node of profile.nodes) {
  const hits = node.hitCount ?? 0;
  if (hits === 0) continue;
  const { functionName, url, lineNumber, columnNumber } = node.callFrame;
  let pkg: string;
  let where: string;
  if (url.startsWith("file:") && url.includes(OUT.replace(".", ""))) {
    const mapped = mapper(url)?.(lineNumber, columnNumber);
    const source = mapped?.source ?? basename(url);
    pkg = packageOf(source);
    where = `${source.replace(/^.*node_modules\//, "").replace(/^(\.\.\/)+/, "")}:${mapped?.line ?? lineNumber + 1}`;
  } else if (url === "") {
    pkg = functionName.startsWith("(") ? functionName : "(native)";
    where = functionName;
  } else {
    pkg = url.includes("scripts/") ? "bench harness" : "node internals";
    where = basename(url);
  }
  add(byPackage, pkg, hits);
  add(byFile, where.replace(/:\d+$/, ""), hits);
  add(byFunction, `${functionName || "(anonymous)"}  ${where}`, hits);
}

const pct = (n: number) => `${((n / total) * 100).toFixed(1).padStart(5)}%`;
const show = (title: string, m: Map<string, number>, n: number) => {
  console.log(`\n${title}`);
  for (const [k, v] of [...m].toSorted((a, b) => b[1] - a[1]).slice(0, n)) {
    console.log(`  ${pct(v)}  ${k}`);
  }
};
console.log(`\nprofile  ${newest} (${total} samples)`);
show("self time by package", byPackage, 12);
show("self time by file", byFile, 15);
show("hottest functions", byFunction, Number(values.top));
