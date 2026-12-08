# Performance

How to make wactions faster without changing what it finds.

## The loop

```sh
pnpm corpus           # once: fetch the pinned corpus into bench-data/corpus/ (gitignored)
pnpm bench:profile    # where does the time go? (by package, file and function)
pnpm bench:profile --only <path>   # the same for matching corpus files only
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

**What is measured** (best of n runs, one Node process; background load only adds time, so the
minimum is the stable number). Run on a quiet machine: another benchmark or build running at
the same time still skews results.

| Metric    | What it is                                                                                                                                              |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cold`    | One pass over the corpus in a fresh process (best of 5): what a CLI run costs. Gated at +10%. Caches that outlive a pass flatter `audit`, never `cold`. |
| `audit`   | One `audit()` call per corpus file, as the CLI does. The number to climb.                                                                               |
| `yaml`    | `yaml.parseDocument` (the parser `src/yaml.ts` uses) alone on every file: the floor under everything else.                                              |
| `startup` | `node dist/cli.js --version`: bundle load cost.                                                                                                         |
| `cli`     | The CLI on the corpus repo with the most workflow files.                                                                                                |

Timings only compare on the same machine; `bench:check` skips timing checks when
`baseline.json` came from a different one. Regression limits: audit +10%, startup +25%,
cli +20%.

## Corpus

`bench-data/corpus.json` pins 478 repositories to commit SHAs (5,015 files, 33 MB), so numbers
and findings are reproducible. Only names, SHAs and file allowlists are committed; the files
are third-party and fetched by `pnpm corpus` (sparse, shallow, `.github/` only), which then prunes everything the bench does not
audit; `pnpm corpus --zip` also writes `bench-data/corpus.local.zip` of exactly that set.
`scripts/lib/corpus.ts` loads exactly the files the CLI would audit, limited to a pin's
`files` list when it has one.

How it was chosen (Dec 2026), to stay comparable with the tools we track:

1. **Start:** the top ~400 GitHub repos by stars plus the top 200 TypeScript repos that have
   workflows, and the published compatibility sets: zizmor's `bench/run.py` workloads
   (`python/cpython` and `grafana/grafana` at zizmor's SHAs, `woodruffw/gha-hazmat`) and
   jactionlint's 24-repo parity list (`scripts/zizmor-diff/corpus.txt`, the `jdx/*` repos).
   jactionlint's 1,109-repo run and Trail of Bits' 41k-workflow study publish no list.
2. **Drop duplicates:** files identical to an earlier one once comments and blank lines are
   ignored.
3. **Cap generated files:** at most one gh-aw `*.lock.yml` per repo.
4. **Cap big repos at 21 files,** always keeping each repo's largest file so the size tail
   (the power law) survives; the rest are picked by a hash of the path.
5. **Keep rare rules:** files with findings of a rule seen in fewer than 100 files are never
   capped, so `schema`, `overprovisioned-secrets`, `github-env` and `insecure-commands` stay
   exercised.

The shape matches the full 7,190-file set: the top 1% / 5% / 10% of files take 23% / 44% / 56%
of audit time.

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

| Status                                                                                      | Idea                                                                                                                                                                          | Upper bound / result                                                                                                                                                                         | Notes                                                                                                                                                                                                                                                                                                                                                                                   |
| ------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Adopted                                                                                     | Parse YAML once and hand the same `Document` to GitHub's schema reader (`src/schema.ts`)                                                                                      | audit 10,521 → 6,650 ms (−36.8%); pytorch CLI 433 → 317 ms; findings identical                                                                                                               | Subclasses `YamlObjectReader` and swaps in our document, so `@actions/workflow-parser` stays pinned to an exact version. Parse keeps `keepSourceTokens` because the reader reads block-scalar headers from them.                                                                                                                                                                        |
| Adopted                                                                                     | Own `ObjectReader` over a prebuilt event list instead of subclassing GitHub's generator-based `YamlObjectReader` (`src/schema.ts`)                                            | audit 4,352 → 4,118 ms (−5.4%) on the 5,015-file corpus; findings identical                                                                                                                  | Removes the private-field override and makes the schema pass parser-independent. A test pins schema errors to `parseWorkflow`'s own output, including positions inside block-scalar expressions.                                                                                                                                                                                        |
| Adopted                                                                                     | Parser-neutral tree (`src/yaml.ts`): model, rules, fixes and the schema pass read one small tree; each parser needs only a converter                                          | audit +5.1% (3,993 → 4,197 ms) for the conversion walk; findings identical                                                                                                                   | Paid on purpose: it is what lets `yaml` 3 and `@amritk/yaml` be tried by swapping one function.                                                                                                                                                                                                                                                                                         |
| Open                                                                                        | Skip GitHub's schema pass unless a cheap pre-check (unknown top-level keys, missing `jobs`/`runs-on`) suggests an error                                                       | up to ~15%                                                                                                                                                                                   | Must keep `schema` findings identical.                                                                                                                                                                                                                                                                                                                                                  |
| Open                                                                                        | Lexer-only (CST) model instead of `parseDocument` composition                                                                                                                 | part of the 70%                                                                                                                                                                              | `compose-*` and `Node` allocation are ~10% of samples.                                                                                                                                                                                                                                                                                                                                  |
| Open                                                                                        | Cache findings by content hash in the CLI                                                                                                                                     | repeat runs only                                                                                                                                                                             | Agents rerun after each fix; most files are unchanged.                                                                                                                                                                                                                                                                                                                                  |
| Adopted (fixed by the yaml 3 merge, guarded since)                                          | Why `openclaw/openclaw/.github/workflows/ci.yml` (462 KB, 143 anchors, 314 aliases) cost 0.92 ms/KB against a corpus mean of 0.21                                             | 296 → 26 ms on that file; now in line with `denoland/deno` `ci.generated.yml` (402 KB, no aliases, 20 ms)                                                                                    | Root cause: `yaml` 2's `Alias.resolve()` walks the whole document per alias, so cost was aliases × document size. The yaml 3 converter resolves aliases from a running anchor map in one pass. Bisected across commits. `bench:check` now doubles the largest and densest files and fails if 2× input costs more than 2.6× time; on the old build this file scores 3.70.                |
| Adopted (pnpm patch; upstream [#402](https://github.com/actions/languageservices/pull/402)) | Memoize GitHub's `DefinitionInfo` allowed-context merge per (definition, parent array) and `splitAllowedContext` per array (`patches/@actions__workflow-parser@0.3.62.patch`) | audit 2,015 → 1,760 ms (−12.6%); vscode `pr-win32-test.yml` 16.6 → 7.2 ms (−57%); findings identical                                                                                         | Results are read-only, so sharing arrays is safe (checked every reader). Same change sent upstream with tests; see “Upstream patches” in AGENTS.md.                                                                                                                                                                                                                                     |
| Open (branch `exp/amritk-yaml`, b81d552)                                                    | Replace `yaml` 2 with `@amritk/yaml` 0.8.1 in the converter (`src/yaml.ts`)                                                                                                   | audit 4,008 → 1,366 ms (**−66%**); grafana CLI run 123 → 87 ms; bundle 316 → 224 KB; findings identical; 0 node differences vs the `yaml` 2 tree over 954,823 nodes (`scripts/yaml-diff.ts`) | Ends of block scalars and block collections are rebuilt to match `yaml` 2's convention (ported from its lexer), as are empty-value positions and flow flags. Multi-document input is turned into an error. Error messages and some error positions differ from `yaml` 2 on malformed input (none in the corpus). Pre-alpha, one maintainer: exact pin, rerun `yaml-diff` on every bump. |
| Adopted (merged `exp/yaml-3`, dcb317e)                                                      | `yaml@3.0.0-2` (prerelease) in the converter                                                                                                                                  | audit 4,008 → 2,028 ms (**−50%**); bundle 316 → 280 KB; findings identical; identical trees on the corpus and ~30 edge cases                                                                 | Duplicate keys need the `mapKey` option (v3 keys maps by value and errors on duplicates). `doc.value`, `instanceof` checks, `YAMLSet` separate. Prerelease API may change before 3.0.                                                                                                                                                                                                   |
| Adopted                                                                                     | Parse each step's `uses` once in the model (`action`, `ref`, `major`) instead of in 11 places across rules                                                                    | audit −1.9%; findings identical                                                                                                                                                              | Also one place for the edge cases (case, `docker://`, SHA-pin version comments).                                                                                                                                                                                                                                                                                                        |
| Adopted                                                                                     | Memoize expression parsing by source text (`expressions.ts`), bounded at 50k entries                                                                                          | cold pass 1,891 → 1,814 ms (−4%); in-process `audit` showed −7%, inflated because the bench repeats the same files                                                                           | This is why the `cold` metric exists: judge caches on `cold`.                                                                                                                                                                                                                                                                                                                           |
| Adopted                                                                                     | Split `rules.ts` (1,177 lines) into rule-family modules under `src/rules/`                                                                                                    | no runtime change; findings identical                                                                                                                                                        | Structural: shared scans live once in `rules/rule.ts`.                                                                                                                                                                                                                                                                                                                                  |
| Declined                                                                                    | js-yaml 5, lightning-yaml, @visulima/yaml, @std/yaml, noyalib-wasm, tree-sitter-yaml                                                                                          | 53–54 corpus workflows throw ("deficient indentation"), values differ, or no offsets / slower                                                                                                | Survey and bench: Dec 2026. TanStack uses plain `yaml` 2.9.1.                                                                                                                                                                                                                                                                                                                           |
