/**
 * One audit pass over the corpus in a fresh process, as a CLI run on many files does. Prints the
 * elapsed ms. Used by scripts/bench.ts: in-process timings repeat the same files, so any cache
 * that outlives a pass makes them look faster than a real run.
 */
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import type * as Wactions from "../../dist/index.js";
import { loadCorpus } from "./corpus.ts";

const sources = loadCorpus();
const mod: typeof Wactions = await import(
  pathToFileURL(resolve(process.argv[2] ?? "dist", "index.js")).href
);
const start = performance.now();
for (const s of sources) mod.audit(s);
console.log((performance.now() - start).toFixed(1));
