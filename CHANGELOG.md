# Changelog

## Unreleased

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
