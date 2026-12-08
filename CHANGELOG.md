# Changelog

## 0.2.0 (2026-12-08)

- `--format sarif`: SARIF 2.1.0 for GitHub code scanning, with every rule's docs, a
  `security-severity` per rule and result, and fixes as SARIF replacements.
- A pre-commit hook (`.pre-commit-hooks.yaml`), and README recipes for code scanning, git hooks
  and auditing a whole organization.
- The agent skill now walks through pinning: resolve each `OWNER/REPO@REF` once with the user's
  own `gh`, keep the ref, never invent a SHA, suggest Dependabot for `github-actions`. wactions
  itself stays offline.

- `--only <rules>` and `--skip <rules>` (also `only` / `skip` in `audit()` and `fix()`) select
  rules without a config file; unknown rule ids are an error (exit 2).
- New rules: `agentic-actions` (AI agents outsiders can steer: prompt sinks, agents opened to
  anyone, ungated agents on issue/comment events; graded by whether the job can write) and
  `untrusted-artifact` (workflow_run jobs that run commands after downloading the triggering
  run's artifacts, unless gated to pushes or same-repo runs). `dangerous-triggers` now also
  catches `gh pr checkout` and git fetches of PR refs.
- New rules: `bot-conditions`, `unsound-condition`, `hardcoded-container-credentials` (high),
  `unsound-contains`, `unredacted-secrets` (medium), `unverified-download` (low, `--strict`).
  Together with the existing rules they cover every offline example in zizmor's
  `woodruffw/gha-hazmat` collection.

- `--json` prints the summary first (now with `high` / `medium` / `low` counts) and one
  finding per line. Files outside the working directory are shown with absolute paths.
- Correctness fixes from a review of every rule: quote-aware `template-injection` fixes
  (heredocs, `$(…)`, YAML-quoted scalars, Windows runners, env name collisions), code-running
  action inputs as sinks, PowerShell and `${{ env.X }}` tracing in `github-env`, PR checkouts by
  `merge_commit_sha` or `repository:`, actions/checkout's own fork guard, `workflow_run.event ==
  'pull_request'` no longer mistaken for a gate, wrong schema values reported without
  `--strict`, and crashes on cyclic aliases and non-mapping files fixed.

## 0.1.1 (2026-12-08)

First release through npm trusted publishing, with provenance. Same contents as 0.1.0.

## 0.1.0 (2026-12-08)

Published from a laptop (no provenance) while trusted publishing was being set up.

First release: an agent-first GitHub Actions security linter.

- 13 rules with zizmor-compatible ids: template-injection, dangerous-triggers, github-env,
  overprovisioned-secrets, insecure-commands, unpinned-uses, unpinned-images, cache-poisoning,
  artipacked, secrets-inherit, excessive-permissions, use-trusted-publishing, and schema errors
  from GitHub's own parser.
- Quote-aware safe fixes (`--fix`), unsafe fixes on request (`--fix=all`), JSON output and
  `explain` for agents, `# wactions: ignore[...]` and `# zizmor: ignore[...]` comments.
- One bundled file with no runtime dependencies or install scripts; runs under npx, pnx (or
  pnpm dlx), bunx and Deno.
- Agent skill (`skills/wactions/SKILL.md`) and a workflow-writing guide.
