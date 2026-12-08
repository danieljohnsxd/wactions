import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export interface Pin {
  repo: string;
  sha: string;
  /** Paths within the repo to audit. Absent means every file the CLI would audit. */
  files?: string[];
}

export interface Source {
  path: string;
  text: string;
}

export const CORPUS_DIR = "bench-data/corpus";

export function pins(): Pin[] {
  const parsed: unknown = JSON.parse(readFileSync("bench-data/corpus.json", "utf8"));
  if (!Array.isArray(parsed)) throw new Error("bench-data/corpus.json must be an array");
  return parsed.filter(
    (p): p is Pin =>
      typeof p === "object" &&
      p !== null &&
      "repo" in p &&
      "sha" in p &&
      typeof p.repo === "string",
  );
}

export function repoDir(repo: string): string {
  return join(CORPUS_DIR, repo.replace("/", "__"));
}

/**
 * Every file the CLI would audit in each fetched repo, in a stable order:
 * .github/workflows/*.y(a)ml plus action.y(a)ml anywhere under .github/.
 * Paths are `owner/repo/<path in repo>`.
 */
export function loadCorpus(): Source[] {
  const sources: Source[] = [];
  for (const { repo, files: allow } of pins()) {
    const root = repoDir(repo);
    const github = join(root, ".github");
    if (!existsSync(github)) continue;
    const files: string[] = [];
    const workflows = join(github, "workflows");
    if (existsSync(workflows)) {
      for (const f of readdirSync(workflows)) {
        if (/\.ya?ml$/.test(f)) files.push(join(".github", "workflows", f));
      }
    }
    for (const d of readdirSync(github, { withFileTypes: true, recursive: true })) {
      if (d.isFile() && /^action\.ya?ml$/.test(d.name)) {
        files.push(join(d.parentPath, d.name).slice(root.length + 1));
      }
    }
    const keep = allow === undefined ? undefined : new Set(allow);
    for (const f of [...new Set(files)].toSorted()) {
      if (keep && !keep.has(f)) continue;
      sources.push({ path: `${repo}/${f}`, text: readFileSync(join(root, f), "utf8") });
    }
  }
  return sources;
}
