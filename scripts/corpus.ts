/**
 * Fetches the benchmark corpus: the `.github/` folder of every repository in
 * bench-data/corpus.json, at its pinned commit, into bench-data/corpus/.
 * Sparse, shallow and blob-filtered, so it downloads only workflow files.
 *
 *   pnpm corpus            # fetch what is missing (idempotent), prune what is not audited
 *   pnpm corpus --zip      # also write bench-data/corpus.local.zip of exactly the audited files
 *
 * The corpus is third-party code, so it is gitignored; only names and SHAs are
 * committed. Pinning keeps every benchmark and findings snapshot reproducible.
 */
import { execFile } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join, relative } from "node:path";
import { parseArgs, promisify } from "node:util";
import { CORPUS_DIR, loadCorpus, type Pin, pins, repoDir } from "./lib/corpus.ts";

const run = promisify(execFile);

async function fetchOne({ repo, sha }: Pin): Promise<"ok" | "cached" | "failed"> {
  const dir = repoDir(repo);
  const marker = join(dir, ".sha");
  if (existsSync(marker) && readFileSync(marker, "utf8") === sha) return "cached";
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  const git = (...args: string[]) => run("git", ["-C", dir, ...args]);
  try {
    await git("init", "-q");
    await git("remote", "add", "origin", `https://github.com/${repo}.git`);
    await git("sparse-checkout", "set", "--no-cone", "/.github/");
    await git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha);
    await git("checkout", "-q", "FETCH_HEAD");
    rmSync(join(dir, ".git"), { recursive: true, force: true });
    writeFileSync(marker, sha);
    return "ok";
  } catch {
    rmSync(dir, { recursive: true, force: true });
    return "failed";
  }
}

const list = pins();
mkdirSync(CORPUS_DIR, { recursive: true });
const counts = { ok: 0, cached: 0, failed: 0 };
const failed: string[] = [];
let next = 0;
await Promise.all(
  Array.from({ length: 16 }, async () => {
    while (next < list.length) {
      const pin = list[next++];
      if (!pin) break;
      const result = await fetchOne(pin);
      counts[result]++;
      if (result === "failed") failed.push(pin.repo);
    }
  }),
);
console.log(`corpus: ${counts.ok} fetched, ${counts.cached} cached, ${counts.failed} failed`);
if (failed.length > 0) console.log(`failed: ${failed.join(", ")}`);
if (failed.length > 0) {
  process.exitCode = 1;
} else {
  // Prune: keep only the files the bench audits (plus each repo's .sha marker), and drop repos
  // no longer pinned. Everything removed can be fetched again.
  const keep = new Set(loadCorpus().map((s) => join(CORPUS_DIR, s.path.replace("/", "__"))));
  const pinned = new Set(list.map((p) => repoDir(p.repo)));
  let removed = 0;
  for (const entry of readdirSync(CORPUS_DIR, { withFileTypes: true, recursive: true })) {
    const path = join(entry.parentPath, entry.name);
    const repo = join(CORPUS_DIR, relative(CORPUS_DIR, path).split("/")[0] ?? "");
    if (!pinned.has(repo)) {
      rmSync(repo, { recursive: true, force: true });
      removed++;
    } else if (entry.isFile() && entry.name !== ".sha" && !keep.has(path)) {
      rmSync(path);
      removed++;
    }
  }
  // Then empty folders, deepest first.
  const dirs = readdirSync(CORPUS_DIR, { withFileTypes: true, recursive: true })
    .filter((d) => d.isDirectory())
    .map((d) => join(d.parentPath, d.name))
    .toSorted((a, b) => b.length - a.length);
  for (const dir of dirs) if (readdirSync(dir).length === 0) rmdirSync(dir);
  console.log(`corpus: pruned ${removed} files not in the bench, ${keep.size} kept`);
  if (parseArgs({ options: { zip: { type: "boolean" } } }).values.zip === true) {
    const zip = "bench-data/corpus.local.zip";
    rmSync(zip, { force: true });
    const files = [...keep].map((f) => relative("bench-data", f)).concat("corpus.json");
    await run("zip", ["-q", "-9", relative("bench-data", zip), ...files], {
      cwd: "bench-data",
      maxBuffer: 1 << 26,
    });
    console.log(`corpus: wrote ${zip} (${files.length} files)`);
  }
}
