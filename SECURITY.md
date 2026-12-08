# Security

## Reporting a vulnerability

Report privately through GitHub's
[private vulnerability reporting](https://github.com/danieljohnsxd/wactions/security/advisories/new),
not in a public issue. Include a workflow that reproduces it and the version (`npx wactions --version`).

In scope:

- wactions misreading a workflow in a way that hides a real exploit (a false negative on a
  pattern a rule claims to cover).
- A `--fix` marked safe that changes behaviour or introduces a vulnerability.
- Anything that makes wactions itself unsafe to run on untrusted workflow files (it reads YAML
  only; it never executes, fetches or writes anything but the files you pass to `--fix`).
- The release pipeline: every version is published from `.github/workflows/release.yml` through
  npm trusted publishing with provenance, and npm holds each publish until a maintainer approves
  it. A version without provenance (other than 0.1.0) is suspect.

Missing rules and false positives are welcome as ordinary issues.
