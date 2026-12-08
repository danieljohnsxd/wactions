# wactions

GitHub Actions security linter for agents and humans.

- **npx and done.** One self-contained JS file with zero runtime dependencies: no Homebrew, pip,
  cargo, Docker or native binary, and no install scripts.
- **Offline and config-free.** No network, no token, no config file. One knob: `--strict`.
- **Fixes, not just findings.** Safe fixes keep behaviour and preserve comments and formatting.
- **Built on GitHub's own parser.** Schema checks come from `@actions/workflow-parser`, the
  parser behind GitHub's Actions editor support.
- **Made for agents.** JSON output with fix edits, `explain` for every rule, and an agent skill.

```sh
npx wactions               # audit .github/workflows and action.yml files
npx wactions --fix         # apply safe fixes
npx wactions --fix=all     # also apply fixes that may change behaviour
npx wactions --json        # machine-readable findings
npx wactions --format sarif > wactions.sarif   # for GitHub code scanning
npx wactions --only template-injection,unpinned-uses   # just these rules (also --skip)
npx wactions explain template-injection
```

Run it with `npx`, `pnx` (or `pnpm dlx`), `bunx` or Deno. The package is plain ESM with a
`node` shebang and no install scripts:

```sh
npx wactions
pnx wactions          # or: pnpm dlx wactions
bunx wactions         # bunx --bun wactions runs it on Bun's runtime
deno run -A npm:wactions
```

Exit codes: 0 no findings, 1 findings, 2 usage error (unknown option or rule, missing path).

`--json` prints the summary first, then one finding per line:

```json
{"version":1,"summary":{"files":3,"findings":2,"high":1,"medium":0,"low":1,"fixable":2,"unsafe":0},"findings":[
{"rule":"template-injection","severity":"high","file":".github/workflows/triage.yml","line":9,"column":20,"endLine":9,"endColumn":50,"message":"…","help":"…","fix":{"safe":true,"description":"…","edits":[{"start":181,"end":211,"text":"${ISSUE_TITLE}"}]}},
{"rule":"excessive-permissions","severity":"low","file":".github/workflows/triage.yml","line":1,"column":1,"endLine":1,"endColumn":3,"message":"…","fix":{…}}
]}
```

Lines and columns are 1-based. `help` and `fix` are optional, but every finding has at least one.
Edit offsets index the file's text as a JavaScript string; `wactions --fix` applies them for you.
`fixable` counts safe fixes, `unsafe` the ones only `--fix=all` applies. Paths are relative to
the working directory, or absolute outside it. `version` changes only if a field is removed or
changes meaning.

## Rules

| Rule                              | Severity                                                 | Fix                                                                |
| --------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------ |
| `template-injection`              | high (outsider text) / medium (free-text inputs)         | Moves the expression into `env:`                                   |
| `dangerous-triggers`              | high (checks out PR code) / medium                       | —                                                                  |
| `github-env`                      | high                                                     | —                                                                  |
| `overprovisioned-secrets`         | high                                                     | —                                                                  |
| `insecure-commands`               | high                                                     | —                                                                  |
| `unpinned-uses`                   | high (third-party) / medium (`actions/*`, `github/*`)    | — (prints the `gh api` command to resolve the SHA)                 |
| `schema`                          | high                                                     | —                                                                  |
| `artipacked`                      | medium                                                   | Adds `persist-credentials: false`                                  |
| `secrets-inherit`                 | medium                                                   | —                                                                  |
| `excessive-permissions`           | high (`write-all`) / low (missing)                       | Adds `permissions: contents: read`                                 |
| `cache-poisoning`                 | medium                                                   | — (drop the cache from publishing jobs)                            |
| `unpinned-images`                 | medium (no tag / `latest`) / low (no digest, `--strict`) | — (prints the digest lookup)                                       |
| `use-trusted-publishing`          | low                                                      | — (switch to OIDC trusted publishing)                              |
| `bot-conditions`                  | high                                                     | — (compare `github.event.pull_request.user.login`)                 |
| `unsound-condition`               | high                                                     | — (write `if:` as one expression)                                  |
| `hardcoded-container-credentials` | high                                                     | — (use a secret)                                                   |
| `unsound-contains`                | medium                                                   | — (`contains(fromJSON(...), x)`)                                   |
| `unredacted-secrets`              | medium                                                   | — (one secret per value)                                           |
| `unverified-download`             | low, `--strict` only                                     | — (download, check a pinned checksum, then run)                    |
| `agentic-actions`                 | high / medium / low by what the job can write            | — (gate who can trigger it; never put outsider text in its prompt) |
| `untrusted-artifact`              | high / medium by what the job can write                  | — (treat the artifact as data)                                     |

`--strict` adds step outputs, job outputs and env in scripts, and unknown keys from GitHub's
schema (which lags new syntax such as `cache-mode`).

Ids match [zizmor](https://github.com/zizmorcore/zizmor)'s, and `# zizmor: ignore[...]`
comments are honoured, so switching is free. On the workflows of 455 popular repositories,
wactions finds 95–100% of what jactionlint 2.7.1 finds for pinning, template injection,
artipacked, dangerous triggers, inherited secrets, `toJSON(secrets)` and missing permissions,
and 87% for `github-env`, which traces values through `env:`, shell variables and
composite-action inputs.

## Agent skill

```sh
npx skills add danieljohnsxd/wactions
```

## API

```ts
import { audit, fix } from "wactions";

const findings = audit({ path: ".github/workflows/ci.yml", text });
const { text: fixed } = fix({ path: ".github/workflows/ci.yml", text });
```

`audit` and `fix` are pure: no file system or network, so they run in Node, Workers and browsers.

## CI and hooks

**Annotate pull requests** (no setup; findings show on the diff):

```yaml
- run: npx --yes wactions@0.2.0 --format github
```

**GitHub code scanning** (alerts in the Security tab, closed automatically when fixed):

```yaml
name: wactions
on:
  push:
    branches: [main]
  pull_request:
permissions: {}
jobs:
  wactions:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # Exit 1 means findings, which code scanning reports; exit 2 (a usage error) still fails.
      - run: npx --yes wactions@0.2.0 --format sarif > wactions.sarif || test $? -eq 1
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: wactions.sarif
          category: wactions
```

**pre-commit** ([pre-commit.com](https://pre-commit.com)); runs only when a workflow or action
file is staged:

```yaml
repos:
  - repo: https://github.com/danieljohnsxd/wactions
    rev: v0.2.0
    hooks:
      - id: wactions
```

Without pre-commit, a plain git hook does the same: `npx --yes wactions@0.2.0` in
`.git/hooks/pre-commit` (or your lefthook / husky config).

**A whole organization.** wactions reads files and never calls GitHub, so fetch first. A sparse,
shallow clone of each repository's `.github` folder (plus a root `action.yml`) is enough:

```sh
gh repo list my-org --no-archived --limit 1000 --json nameWithOwner --jq '.[].nameWithOwner' |
  while read -r repo; do
    git clone --quiet --depth 1 --filter=blob:none --sparse "https://github.com/$repo" "scan/$repo" &&
      git -C "scan/$repo" sparse-checkout set .github
  done
npx wactions --json scan/*/* > org.json   # or --format sarif, or plain text
```

## Design

wactions is built for one loop: an agent (or a person) edits a workflow, runs one command,
applies the fixes, and stops when it exits 0. Everything that does not serve that loop is left
out on purpose. Each omission below is a choice, with the reason, so a request to add one can
be weighed against it.

**What it optimises for**

- **Exploit paths, not style.** A rule earns its place by catching something an outsider can
  use: code execution, secret theft, a hijacked dependency. Rule ids match zizmor's.
- **Severity follows what the attacker gets.** The same open agent or untrusted artifact is high
  when the job's token can write and low when it is read-only. wactions cannot secure every repo:
  it points at paths outsiders can actually use and stays quiet where the author has gated them.
- **A fix or an instruction for every finding.** Safe fixes keep behaviour; unsafe ones say
  why; findings without a fix say what to do.
- **A pure core.** `audit()` and `fix()` take text and return data, so the CLI, the API and
  any future host share one implementation.

**What it does not do, and why**

| Not included                                                                                  | Why                                                                                                                                                                                                                                                           |
| --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Native binary, Homebrew, pip, cargo or Docker installs                                        | One JS file with no runtime dependencies and no install scripts is the smallest supply chain a security tool can ask you to trust, and it runs wherever `npx`, `pnx` (or `pnpm dlx`), `bunx` or Deno do.                                                      |
| Network access or a GitHub token (impostor commits, advisory lookups, resolving tags to SHAs) | Results are deterministic and work offline, in forks and in sandboxes. When a SHA is needed, the finding prints the `gh api` command, and the agent or person runs it with their own credentials.                                                             |
| A config file, profiles, severity remapping or baselines                                      | Config drifts away from the code it describes. The one knob is `--strict`; exceptions are inline `# wactions: ignore[rule]` comments next to the line they excuse, with a reason.                                                                             |
| An LSP or editor extension                                                                    | Agents run commands, not editors, and GitHub's own Actions extension already covers editing. `--json` gives tools everything an LSP would.                                                                                                                    |
| Correctness and style checks (expression types, shellcheck, formatting, key order)            | They are not security, and other tools do them well: actionlint for correctness, oxfmt and Biome for YAML formatting. GitHub's schema is used only for hard errors; unknown keys wait for `--strict` because GitHub ships syntax before its parser learns it. |
| Low-confidence findings by default (`env.*`, step outputs, matrix values in scripts)          | Noise trains people and agents to ignore output. `--strict` adds them for deliberate hardening passes; static matrix values are never reported.                                                                                                               |
| Running jobs locally, updating action versions, or opening PRs                                | Different jobs with different risks. jactionlint runs jobs; Dependabot and Renovate update pins.                                                                                                                                                              |
| Custom rule plugins                                                                           | A small, fixed rule set keeps the API and the security review surface small. Revisit when the core rules are stable.                                                                                                                                          |

**Known limits** (not refusals; candidates for later)

- Values produced by commands (`git show --format`, `gh pr view`) are not traced into
  `GITHUB_ENV` writes.
- Reusable workflows and composite actions are checked on their own, not followed from the
  caller.
- Checks that need the network (impostor commits, known-vulnerable actions, ref confusion) and
  self-hosted runners on PRs (needs to know whether the repository is public) are out of reach
  offline.
