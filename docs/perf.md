# Performance

How to make wactions faster without changing what it finds.

## The loop

```sh
pnpm corpus           # once: fetch the pinned corpus into bench-data/corpus/ (gitignored)
pnpm bench:profile    # where does the time go? (by package, file and function)
# … change something …
pnpm test             # behaviour still right
pnpm bench:check      # findings byte-identical and no regression vs bench-data/baseline.json
pnpm bench:accept     # only after a confirmed win: record the new baseline
```

Then add a row to the experiment log below, whether the change stayed or not.

**The guard.** Every bench run audits the whole corpus and hashes every finding
(`file:line:col severity rule`). `bench:check` fails if the hash differs from
`bench-data/findings.json`, so a speed-up can never change results by accident. When a rule
change alters results on purpose, accept the new snapshot in that same commit and say why.
`bench-data/findings.local.txt` holds the full list from the last run and
`findings.accepted.local.txt` the last accepted one, so `diff` shows exactly what moved.

**What is measured** (medians, one Node process):

| Metric    | What it is                                                                 |
| --------- | -------------------------------------------------------------------------- |
| `audit`   | One `audit()` call per corpus file, as the CLI does. The number to climb.  |
| `yaml`    | `yaml.parseDocument` alone on every file: the floor under everything else. |
| `startup` | `node dist/cli.js --version`: bundle load cost.                            |
| `cli`     | The CLI on the corpus repo with the most workflow files.                   |

Timings only compare on the same machine; `bench:check` skips timing checks when
`baseline.json` came from a different one. Regression limits: audit +10%, startup +25%,
cli +20%.

## Corpus

`bench-data/corpus.json` pins each repository to a commit SHA, so numbers and findings are
reproducible. Only names and SHAs are committed; the files are third-party and fetched by
`pnpm corpus` (sparse, shallow, `.github/` only). `scripts/lib/corpus.ts` loads exactly the
files the CLI would audit.

## Where the time goes (baseline)

Profile of the first baseline (commit after `d55b4b6`, Apple Silicon, Node 24), 7,190 files:

| Share | Where                                    |
| ----- | ---------------------------------------- |
| 70%   | `yaml` (lexer and parser)                |
| 15%   | `@actions/workflow-parser` (schema walk) |
| 3%    | `@actions/expressions`                   |
| 3%    | wactions' own code                       |
| 9%    | native, GC, program                      |

At this baseline every file was parsed by `yaml` twice: once by wactions (`model.ts`) and
once inside `@actions/workflow-parser`'s `YamlObjectReader`. The first experiment below
removed the second parse; `yaml` remains the largest cost (the parse alone is ~58% of audit
time after it).

## Experiment log

Status: **Adopted** (shipped), **Rejected** (built, measured, removed: do not rebuild as is),
**Declined** (bounded below what it would cost), **Open** (not tried). Record before/after
pairs from one run; never compare totals across rows.

| Status  | Idea                                                                                                                    | Upper bound / result                                                           | Notes                                                                                                                                                                                                            |
| ------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Adopted | Parse YAML once and hand the same `Document` to GitHub's schema reader (`src/schema.ts`)                                | audit 10,521 → 6,650 ms (−36.8%); pytorch CLI 433 → 317 ms; findings identical | Subclasses `YamlObjectReader` and swaps in our document, so `@actions/workflow-parser` stays pinned to an exact version. Parse keeps `keepSourceTokens` because the reader reads block-scalar headers from them. |
| Open    | Skip GitHub's schema pass unless a cheap pre-check (unknown top-level keys, missing `jobs`/`runs-on`) suggests an error | up to ~15%                                                                     | Must keep `schema` findings identical.                                                                                                                                                                           |
| Open    | Lexer-only (CST) model instead of `parseDocument` composition                                                           | part of the 70%                                                                | `compose-*` and `Node` allocation are ~10% of samples.                                                                                                                                                           |
| Open    | Cache findings by content hash in the CLI                                                                               | repeat runs only                                                               | Agents rerun after each fix; most files are unchanged.                                                                                                                                                           |
