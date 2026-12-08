/**
 * Fetches the benchmark corpus: the `.github/` folder of every repository in
 * bench-data/corpus.json, at its pinned commit, into bench-data/corpus/.
 * Sparse, shallow and blob-filtered, so it downloads only workflow files.
 *
 *   pnpm corpus            # fetch what is missing (idempotent)
 *
 * The corpus is third-party code, so it is gitignored; only names and SHAs are
 * committed. Pinning keeps every benchmark and findings snapshot reproducible.
 */
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { CORPUS_DIR, type Pin, pins, repoDir } from "./lib/corpus.ts";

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
process.exitCode = failed.length > 0 ? 1 : 0;
