# AGENTS

Conventions for this repo. Follow them for all changes.

## Product

- An agent-first GitHub Actions security linter. Collapse complexity: one knob (`--strict`), no
  config file, no network, no LSP. New options need a strong reason.
- The README's **Design** section lists what wactions deliberately does not do and why. Read it
  before adding a feature; if a change crosses one of those lines, update that section in the same
  change with the new reasoning.
- Rule ids match zizmor's where the checks overlap. A rule earns its place by catching an
  exploit path; pure style checks belong elsewhere.
- Every finding says what to do: a fix (`safe` only if behaviour is unchanged) or `help`.
- Rules live in `src/rules/<family>.ts` (injection, permissions, pinning, triggers, conditions,
  secrets, supply-chain, agents); `src/rules/index.ts` only registers them, and `src/rules/rule.ts` holds
  what they share (locations, env lookups, taint, `conditions(m)`, `fileExpressions(m)`). Steps
  arrive with `action`, `ref` and `major` already parsed: compare `step.action`, never re-parse
  `uses`. When two rules need the same scan, add it to `rule.ts` once (consolidate as rules grow).
- `audit()` and `fix()` stay pure: no `node:*`, `process`, `fetch` or file system in `src/`
  except `src/cli.ts`. oxlint enforces this.

## Toolchain

- TypeScript 7.1 (`typescript@7.1.1-rc`), strict and erasable-syntax only; `tsc` is the type gate.
- tsdown bundles `src/index.ts` and `src/cli.ts`. Every dependency is a devDependency and is
  bundled, so the published package has zero runtime dependencies. This also inlines the schema
  JSON that `@actions/workflow-parser` imports without import attributes, which is why tests run
  against `dist/` (`pnpm test` builds first).
- oxlint (type-aware) and oxfmt. `pnpm check` runs format check, lint and typecheck.
- Run TypeScript directly with Node (`node --test`); never `tsx`.
- `pre-commit install` (optional) audits staged workflows with the latest release. Its version
  pin, like the README's, must match `package.json`; `registry_test.ts` checks.

## Tests

- Node ≥ 22.18 (type stripping on by default) runs the `.ts` tests directly.
- `tests/audit_test.ts` covers each rule, fixes (idempotent, CRLF, comments kept) and the CLI.
- `tests/registry_test.ts` keeps the registry, README, skill and fixtures in step, and pins the
  full `--strict` fixture output as a snapshot (`pnpm test:update`, then review the diff).
- `tests/correctness_test.ts` holds one regression test per bug found in review.
- Add a test with every rule or fix change. `tests/fixtures/` holds deliberately vulnerable
  workflows; keep them vulnerable.

## Adding a rule

1. Write it in the matching `src/rules/<family>.ts` with `id`, `severities` (default first),
   `summary`, `docs` and `check`; register it in `src/rules/index.ts`.
2. Add a vulnerable case to `tests/fixtures/` and focused tests in `tests/audit_test.ts`.
3. Add a row to the README rule table and tag the matching item in
   `skills/wactions/WRITING-WORKFLOWS.md`; `registry_test.ts` fails until both exist.
4. `pnpm test:update`, `pnpm check`, then `pnpm bench:check`: read every new corpus finding,
   fix false positives, and `pnpm findings:accept` with the reason in the commit message.
5. Add a CHANGELOG line under "Unreleased".

## Performance

- Read `docs/perf.md` before optimizing. The loop is: `pnpm bench:profile`, change, `pnpm test`,
  `pnpm bench:check`, then `pnpm bench:accept` for a confirmed win, and a row in the experiment
  log either way (rejected ideas included, so nobody rebuilds them).
- `bench:check` fails if any finding on the pinned corpus changes. A perf change must leave
  findings byte-identical; a rule change that moves them accepts the new snapshot in the same
  commit and says why.
- Never edit `bench-data/baseline.json` or `findings.json` by hand.

## Upstream patches

`patches/@actions__workflow-parser@0.3.62.patch` (applied by pnpm through `patchedDependencies`
in `pnpm-workspace.yaml`) memoizes `DefinitionInfo`'s allowed-context merge and
`splitAllowedContext`: −12.6% audit on the corpus, −57% on expression-dense files, findings
identical. Dependencies stay pinned to exact versions so the patch always applies.

**TODO (check whenever `@actions/workflow-parser` is bumped, e.g. by Dependabot):**

- [ ] Upstream [issue #401](https://github.com/actions/languageservices/issues/401) and
      [PR #402](https://github.com/actions/languageservices/pull/402) (from `danieljohnsxd`). If the PR is merged and released, bump to that
      release, delete the patch and its `patchedDependencies` entry, and confirm `pnpm bench:check`
      still shows identical findings and no regression.
- [ ] If not merged, regenerate the patch for the new version (`pnpm patch
      @actions/workflow-parser@<version>`, reapply, `pnpm patch-commit`) and run `pnpm bench:check`.

## Releasing

Bump `version` in `package.json`, move the CHANGELOG entry from "unreleased" to the date, commit,
then `git tag vX.Y.Z && git push origin vX.Y.Z` (push the tag by name: `--follow-tags` skips
lightweight tags). `.github/workflows/release.yml` checks the tag matches `package.json`, runs
test, check, a `--strict` self-audit and an `npx` smoke test of the packed tarball, then
`pnpm publish`es through npm trusted publishing (OIDC; provenance attached automatically; no npm
token anywhere) and creates the GitHub release. Never publish from a laptop once trusted
publishing is set up.

One-time setup (done, December 2026): a GitHub environment `npm` on the repository, and an npm
trusted publisher for `wactions` = GitHub Actions, `danieljohnsxd/wactions`, workflow
`release.yml`, environment `npm` (`npm trust list wactions`). Lessons from the first release:
`npm trust` only works once the package exists, and with the account set to require 2FA and
disallow bypass tokens, a laptop `pnpm publish` is _staged_ (held for approval) rather than
published, and a staged version blocks CI from publishing that same version (409). 0.1.0
went out from a laptop that way; 0.1.1 is the first release with provenance. Never publish from
a laptop.

Because the package requires 2FA, npm **stages** every publish, CI's included: after the release
run succeeds, approve the staged version on npmjs.com before it appears on the registry. A
compromised workflow therefore cannot ship a version on its own.
