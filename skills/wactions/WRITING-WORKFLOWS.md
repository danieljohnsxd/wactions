# Writing GitHub Actions workflows

Read this before you write or edit a workflow or `action.yml`. When you are done, run
`npx wactions --json` and handle what it reports (see SKILL.md).

The prevalence numbers come from a pinned corpus of 5,015 workflow and action files from 478
popular repositories (December 2026): 4,670 workflows, 10,057 step-running jobs. "Files" means
workflow files unless stated otherwise. Items are ordered by impact: security first, then cost,
then reliability.

## Start from this

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read # grant more per job, only where needed
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
defaults:
  run:
    shell: bash # adds -o pipefail
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@<40-char-sha> # v6.0.2
        with:
          persist-credentials: false
      - uses: actions/setup-node@<40-char-sha> # v6.4.0
        with:
          node-version-file: .nvmrc
          cache: npm
      - run: npm ci
      - run: npm test
```

wactions also checks every file against GitHub's own workflow schema (`schema`).

Resolve every `<40-char-sha>` with `gh api repos/OWNER/REPO/commits/TAG --jq .sha`. Never
invent or copy a SHA from memory.

## Security (wactions checks these)

**1. Pin every third-party `uses:` to a full commit SHA.** (wactions: `unpinned-uses`) 44% of files, 62% of repos (11,608
findings: the most common by far). A tag or branch can be moved to malicious code; 134 files
still use `@main`/`@master`. Write `uses: OWNER/REPO@<sha> # vX.Y.Z` and keep the comment so
Dependabot or Renovate can update it.

**2. Declare `permissions:` at the top, read-only by default.** (wactions: `excessive-permissions`) Missing in 18% of files (51% of
repos). Without it every job gets the repository's default token, which may be write-all.

```yaml
permissions:
  contents: read
jobs:
  release:
    permissions:
      contents: write # only this job pushes tags
```

**3. Check out with `persist-credentials: false`.** (wactions: `artipacked`) 15% of files. Otherwise the token is
written to `.git/config`, where later steps, uploaded artifacts and caches can read it. Leave it
on only in a job that runs `git push`.

**4. Never put `${{ }}` with outside text inside `run:`.** (wactions: `template-injection`, `github-env`) 288 files (678 with `--strict`). PR
titles, branch names, issue bodies, commit messages and `workflow_dispatch` text inputs become
shell code. Pass them through `env:` and quote the variable.

```yaml
- env:
    TITLE: ${{ github.event.pull_request.title }}
  run: echo "$TITLE"
```

The same applies to `github-script` `script:` bodies and to values written to `$GITHUB_ENV` or
`$GITHUB_PATH` (51 files), which set variables for every later step.

**5. Treat `pull_request_target`, `workflow_run` and `issue_comment` as privileged.** (wactions: `dangerous-triggers`, `bot-conditions`) 10% of
files, 46% of repos. They run with secrets and a write token on events an outsider can cause.
Never check out or build the PR's code in them (22 findings do). Prefer `pull_request`; if you need
to comment on PRs, do the untrusted work in `pull_request` and the write in a separate
`workflow_run` job that only reads data, never executes it. Do not gate trust on `github.actor` being a bot there: an attacker can make a bot the actor of
their event; check `github.event.pull_request.user.login` instead.

**6. Hand secrets to the step that needs them, by name, through `env:`.** (wactions: `secrets-inherit`, `overprovisioned-secrets`, `unredacted-secrets`, `hardcoded-container-credentials`, `insecure-commands`)

- `secrets: inherit` passes every secret to a reusable workflow (2.5% of files): list them.
- `toJSON(secrets)` or `secrets[...]` exposes all of them (11 files).
- `${{ secrets.X }}` inline in `run:` (109 files, 15% of repos) lands in the script file and
  breaks on quotes; secrets in a workflow-level `env:` reach every job and action (130 files).
- Never store JSON or YAML as one secret and `fromJSON()` it: fields are not masked in logs.
- Never write a registry password into `container.credentials` / `services.*.credentials`; use a
  secret.
- Never set `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`: it lets any log line set env and PATH.
- For PyPI, npm, cloud providers: use OIDC / trusted publishing (`id-token: write`) instead of a
  long-lived token (wactions: `use-trusted-publishing`).

```yaml
- env:
    API_TOKEN: ${{ secrets.API_TOKEN }}
  run: ./scripts/upload.sh # reads $API_TOKEN
```

**6b. AI agents in workflows read outsider text as instructions.** (wactions: `agentic-actions`)
34 corpus workflows run Claude Code, Codex or Gemini CLI on issue or comment events. Never put
issue, comment or PR text into the agent's prompt with `${{ }}`; let it read them through its
tools. Gate who can trigger it (`author_association`), keep `allowed_non_write_users` /
`allow-users` unset, and give the job a read-only token unless it must write.

**6c. In `workflow_run`, the triggering run's artifacts are attacker data.** (wactions:
`untrusted-artifact`) Download to `$RUNNER_TEMP`, validate each field, never execute or extract
them into the workspace, and gate the job with
`if: github.event.workflow_run.head_repository.full_name == github.repository`.

## Security (partly checked; review the rest by hand)

**7. No dependency caches in release or privileged workflows.** wactions reports caches in jobs that publish (`cache-poisoning`). 70 files restore a cache in a
job that publishes (release, tag push, `publish`/`deploy` workflows); 47 use caches under
`pull_request_target`-style triggers. Any PR's job can write a cache entry the release later
restores (cache poisoning). Drop `cache:` and `actions/cache` from publishing jobs.

**8. Write `if:` as one expression.** wactions: `unsound-condition`, `unsound-contains`. `if: |` followed by `${{ ... }}` evaluates a string with a
trailing newline, which is always true (9 files in 4 repos, all guarding repository-owner
checks). Do not authorise by `github.actor == 'dependabot[bot]'` (spoofable, 10 files) or
`contains('a b', github.ref)` on a string (substring match).

```yaml
if: github.repository_owner == 'my-org' # not: if: |\n  ${{ ... }}
if: github.event.pull_request.user.login == 'dependabot[bot]'
```

**9. Do not pipe downloads into a shell, and pin images by digest.** wactions: `unverified-download` (`--strict`); it also reports untagged and `latest` images (`unpinned-images`; `--strict` adds missing digests). 40 files run
`curl ... | sh`; 321 of 465 `container:`/`services:` images have no `@sha256:` digest and 36
files use `:latest` or no tag. Download, verify a checksum, then run; or use a pinned action.

**10. No self-hosted runners for pull requests in public repositories** (10 files): any PR
runs code on that machine.

## Cost and speed

**11. Cancel superseded PR runs.** 46% of workflows that run on `pull_request` (815 of 1,753)
have no `concurrency:` at all. Every push to a PR keeps the previous run burning minutes.
Include `github.workflow` in the group, or different workflows on the same ref cancel each
other. Do not cancel releases or deploys (33 files do: a cancelled Pages or package publish can
leave things half-done):

```yaml
concurrency: # deploy / release workflows
  group: ${{ github.workflow }}
  cancel-in-progress: false
```

**12. Set `timeout-minutes` on every job.** 62% of jobs (6,195 of 10,057) and 62% of workflows
have none, so a hung test or a waiting prompt burns the default 360 minutes. Set it to about 2-3x
the normal duration.

**13. Cache dependencies through the setup action.** 568 of 2,482 `setup-node` uses (23%) and
393 of 795 `setup-python` uses (49%) sit in jobs that install dependencies with no `cache:` and
no `actions/cache`. `setup-go` caches by default. Commit a lockfile and use the frozen install
(`npm ci`, not `npm install`: 144 files).

```yaml
- uses: actions/setup-python@<sha> # v6.x
  with:
    python-version: "3.13"
    cache: pip # not in release jobs: see 7
```

**14. Do not run the same commit twice.** 138 workflows trigger on `pull_request` and on `push`
to every branch, so each PR commit runs twice. Restrict `push` to the default branch (and tags),
as in the template above.

**15. Filter heavy workflows by path.** 364 of 675 matrix or multi-step PR workflows have no
`paths`/`paths-ignore`, so a README fix runs the whole build. Caveat: a workflow skipped by a
path filter leaves its required check "Pending" and blocks merge; for required checks, filter
inside the job (for example with a changed-files step) and report success.

```yaml
on:
  pull_request:
    paths: ["src/**", "package.json", "package-lock.json", ".github/workflows/ci.yml"]
```

**16. Use `fetch-depth: 0` only when you read history.** 777 files (1,162 checkouts) fetch full
history; 410 of them run no command we could recognise as needing it (git log/describe/diff,
changelog, versioning or changed-files tools). On large repos that is minutes per job. Use the
default depth 1, or fetch just what you need (`fetch-depth: 2`, `git fetch origin main`).

**17. Set `retention-days` on uploaded artifacts.** 51% of `upload-artifact` steps (1,367 of
2,671) keep artifacts for the repository default (90 days unless changed), which counts against
storage. Use 1-7 days for test output and build intermediates.

```yaml
- uses: actions/upload-artifact@<sha> # v7.x
  with:
    name: coverage
    path: coverage/
    retention-days: 7
```

**18. Keep matrices small and deliberate.** 129 jobs expand to 10+ combinations, 6 to 50+ (limit
256). Test the full OS x version grid on `push` to main or a schedule, and a representative slice
on PRs. Keep `fail-fast` on (the default) unless you need every result.

**19. Do not schedule at minute 0.** Half of the 925 crons start at minute 0 and 141 at
`0 0 * * *`; GitHub delays schedules under the top-of-the-hour load. Pick an odd minute
(`17 3 * * *`). Scheduled workflows are disabled after 60 days without activity in public repos.

**20. Each job is a fresh machine.** 333 files check out the repo 5+ times. Merge small jobs that
repeat checkout + install (lint, typecheck, unit test) into one job with several steps; split
only when parallelism saves more than the setup costs.

## Reliability

**21. Use `shell: bash` so pipelines fail.** A `run:` with no `shell:` runs `bash -e {0}`,
without `pipefail`, so `make test | tee log` passes when `make test` fails. 640 workflows (14%)
have pipes in such steps. Set `defaults.run.shell: bash` (which runs `bash -eo pipefail`) at the
top of the workflow.

**22. Prefer `!cancelled()` to `always()`.** `always()` (2,136 steps in 523 files, 516 jobs)
also runs after a cancel and can hang a cancelled run until timeout. Use `!cancelled()` for
"run even if an earlier step failed", or `failure()` for failure-only steps.

**23. Avoid `continue-on-error: true`.** 1,897 steps (411 files) and 129 jobs use it; failures go
green and nobody looks. If a step is optional, say why in a comment, or make it its own
non-required job.

**24. Use current action majors and runner images.** Node 20 was removed from runners on
2026-09-23, so actions still declaring it are forced onto Node 24.

- 22.6% of files (1,057; 43% of repos) use Node 20-era majors of core actions
  (`checkout@v4`, `setup-node@v4`, `setup-python@v5`, `cache@v4`, `upload-artifact@v4`,
  `github-script@v7`...). Upgrade to the current major.
- `upload-artifact`/`download-artifact@v3` has failed since 2025-01-30 (5 files);
  `actions-rs/*`, `actions/create-release` and `actions/upload-release-asset` are archived
  (23 files).
- `::set-output`/`::save-state` are deprecated (7 files): write `>> "$GITHUB_OUTPUT"` /
  `"$GITHUB_STATE"`. Never set `ACTIONS_ALLOW_UNSECURE_COMMANDS`.
- Retired images: `ubuntu-20.04` (8 files), `windows-2019` (2), `macos-13` (16),
  `macos-14` (19, retired 2026-11-02). Jobs on them fail.
- `ubuntu-latest` (61% of runner labels) is fine; pin `ubuntu-24.04` when you depend on
  preinstalled tool versions, and plan the upgrade yourself.

**25. Move long scripts to files.** 838 files have a `run:` over 20 lines, 231 over 50 (the
largest has 660). Put them in `scripts/*.sh` or `.py`: they can be linted with shellcheck, run
locally, and they keep `${{ }}` out of shell code by construction.

**26. YAML anchors: few and small.** GitHub supports anchors and aliases since September 2025
but not merge keys (`<<:`). 48 files (1%) use them; one file has 143 anchors and 314 aliases in
462 KB. Each alias is expanded in place, so tools see the full size and some parsers have been
quadratic in alias count. Prefer a reusable workflow or composite action for shared steps.

**27. Do not hand-edit generated workflows.** gh-aw `*.lock.yml` files are compiled from a
Markdown source (median 139 KB vs 2.5 KB for a hand-written workflow); edit the `.md` and
recompile. The same goes for any workflow with a "generated" header (`ci.generated.yml`).

## Sources

GitHub docs: [security](https://docs.github.com/en/actions/reference/security/secure-use),
[workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
(timeout 360, matrix 256, default shell, path filters),
[expressions](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions),
[events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows).
Changelog: [Node 20](https://github.blog/changelog/2025-09-19-deprecation-of-node-20-on-github-actions-runners/),
[artifact v3](https://github.blog/changelog/2024-04-16-deprecation-notice-v3-of-the-artifact-actions),
[macOS 13](https://github.blog/changelog/2025-09-19-github-actions-macos-13-runner-image-is-closing-down/),
[macOS 14](https://github.blog/changelog/2026-10-01-github-actions-macos-14-runner-image-retirement),
[anchors](https://github.blog/changelog/2025-09-18-actions-yaml-anchors-and-non-public-workflow-templates/).
Rules: [zizmor](https://docs.zizmor.sh/audits/), [jactionlint](https://jactionlint.jdx.dev/rules).
