---
name: wactions
description: Audit and fix GitHub Actions workflows and action.yml files for security problems (script injection, pwn requests, unpinned actions, token permissions, leaked credentials). Use when creating or editing anything under .github/workflows or an action.yml, when reviewing CI or supply-chain security, or when asked to harden GitHub Actions. Runs offline through npx with no config.
---

# wactions

Find and fix security problems in GitHub Actions workflows. The tool is deterministic and
offline; your job is to apply its fixes, judge the ones it marks unsafe, and stop when it exits 0.

## Workflow

Use the repository's package runner: `npx wactions`, `pnx wactions` (or `pnpm dlx wactions`),
or `bunx wactions`. The steps below say `npx`; substitute yours.

Before writing or editing a workflow, read [WRITING-WORKFLOWS.md](WRITING-WORKFLOWS.md): the
common security, cost and reliability mistakes, with fixes, ordered by impact.

1. From the repository root run `npx wactions --json`. Exit 0 means there is nothing to do;
   exit 2 means the command itself was wrong (unknown rule, missing path), so read stderr.
   The first line is the summary (`high`, `medium`, `low`, `fixable`, `unsafe` counts); each
   following line is one finding with `rule`, `severity`, `file`, `line`, `message` and a `fix`
   or `help`.
2. Run `npx wactions --fix` to apply every safe fix. Safe fixes keep the workflow's behaviour.
3. Run `npx wactions --json` again and handle what is left, highest severity first:
   - **`fix.safe: false`**: the fix works but may change behaviour. Read `fix.description`. Apply
     it with `npx wactions --fix=all` when the change is acceptable (for example the job does
     not push with git, or the value never contains spaces), otherwise edit by hand.
   - **No `fix`**: follow `help`, or run `npx wactions explain <rule>` for the full reasoning.
   - **`unpinned-uses`** and **`unpinned-images`**: wactions never touches the network, so
     pinning is yours to do. See [Pinning](#pinning).
4. Repeat until exit 0. To work through one kind of finding at a time, add `--only <rule>`
   (or `--skip <rule>`), e.g. `npx wactions --json --only template-injection`.

After editing any workflow yourself, run step 1 again before you finish.

## Severity

- **high**: exploitable as written (an outsider controls code or secrets). Fix before anything else.
- **medium**: a risky pattern that becomes exploitable with one more mistake.
- **low**: hardening, such as a missing `permissions:` block.

`--strict` adds lower-confidence findings: step outputs and env values in scripts, tagged images
without a digest, unknown schema keys, downloads piped into a shell. Use it when hardening a
repository on purpose, not on every edit; its extra findings are judgment calls, not bugs.

## Pinning

wactions reports unpinned actions and images but does not resolve them: it stays an offline
linter. Resolve them yourself, with the user's own credentials:

1. Collect the distinct `OWNER/REPO@REF` values from the `unpinned-uses` findings and resolve
   each once: `gh api repos/OWNER/REPO/commits/REF --jq .sha` (works for tags, annotated tags
   and branches; for `OWNER/REPO/path@REF`, use `OWNER/REPO`).
2. Replace every occurrence with `uses: OWNER/REPO@<40-char sha> # REF`, keeping the ref the
   workflow already used. Pinning is not upgrading: do not move to a newer version unasked.
3. A branch ref (`@main`, `@master`) pins whatever is on the branch today. Say so and suggest
   the latest release tag instead (`gh api repos/OWNER/REPO/releases/latest --jq .tag_name`).
4. Images: `docker buildx imagetools inspect IMAGE:TAG --format '{{json .Manifest.Digest}}'`,
   then write `IMAGE:TAG@sha256:<digest>`.
5. If `gh` (or `docker`) is missing or not signed in, do not guess: tell the user which actions
   and images need pinning and give them the commands. **Never invent a SHA or digest**; a wrong
   one fails the run, and a look-alike one is how impostor commits get in.
6. If the repository has no `.github/dependabot.yml` entry for `github-actions`, suggest one, so
   the pinned SHAs (and their `# TAG` comments) get updated instead of going stale.

## In CI

To gate a repository, add `npx --yes wactions@<version> --format github` to a workflow (PR
annotations), or `--format sarif` with `github/codeql-action/upload-sarif` for code scanning.
The README has both, and a pre-commit hook.

## False positives

There is no config file. Silence one finding with a comment on its line or the line above, and
say why:

```yaml
# wactions: ignore[template-injection] value is validated by the previous step
- run: echo "${{ steps.check.outputs.slug }}"
```

`# zizmor: ignore[...]` comments are honoured too. Never ignore a **high** finding without a
reason a reviewer can verify.

## Rules

Run `npx wactions rules` for the list and `npx wactions explain <rule>` for any of them.
Rule ids match zizmor's where the checks overlap.
