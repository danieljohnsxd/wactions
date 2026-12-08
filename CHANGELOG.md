# Changelog

## 0.1.1 (2026-12-08)

First published release, through npm trusted publishing with provenance. 0.1.0 was tagged but never
published (a staged laptop publish blocked it); 0.1.1 has the same contents.

## 0.1.0 (2026-12-08, not published)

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
