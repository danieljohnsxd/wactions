import { isScalar } from "../yaml.ts";
import { addToMap, lineStart } from "../edit.ts";
import { entry, span, text, scalarAt } from "../model.ts";
import { at, type Rule } from "./rule.ts";
export const excessivePermissions: Rule = {
  id: "excessive-permissions",
  severities: ["high", "low"],
  summary: "GITHUB_TOKEN gets default or write-all permissions",
  docs: `Without a permissions: block, GITHUB_TOKEN gets the repository default, which is
read/write on older repos and orgs. A compromised step can then push code or publish releases.
Declare the least a workflow needs at the top, and widen per job:

    permissions:
      contents: read
    jobs:
      release:
        permissions:
          contents: write

The fix adds \`contents: read\` at the top. It is safe when every step is a known read-only
action and nothing uses the token; otherwise jobs that write need their own block afterwards.`,
  check(m, report) {
    if (m.kind !== "workflow") return;
    const top = entry(m.root, "permissions");
    if (top && isScalar(top.value) && top.value.value === "write-all") {
      report({
        ...at(top.value),
        severity: "high",
        message: "Workflow grants write-all permissions",
        help: "Replace write-all with the scopes the workflow needs, e.g. `contents: read`.",
      });
    }
    for (const job of m.jobs) {
      const p = entry(job.node, "permissions");
      if (p && isScalar(p.value) && p.value.value === "write-all") {
        report({
          ...at(p.value),
          severity: "high",
          message: `Job ${job.id} grants write-all permissions`,
          help: "Replace write-all with the scopes the job needs.",
        });
      }
    }
    // A workflow_call-only workflow runs with whatever token its caller grants.
    if (top || (m.triggers.size === 1 && m.triggers.has("workflow_call"))) return;
    const bare = m.jobs.filter((j) => !entry(j.node, "permissions")).map((j) => j.id);
    const jobs = entry(m.root, "jobs");
    if (bare.length === 0 || !jobs) return;
    const start = lineStart(m.text, span(jobs.key)[0]);
    const nl = m.text.includes("\r\n") ? "\r\n" : "\n";
    const readOnly =
      !/GITHUB_TOKEN|github\.token|GH_TOKEN|\bgh\s|git\s+push|api\.github\.com|secrets\./i.test(
        m.text,
      ) &&
      m.jobs.every(
        (j) =>
          !entry(j.node, "uses") &&
          j.steps.every((st) => st.uses === undefined || READ_ONLY.test(st.action)),
      );
    report({
      ...at(jobs.key),
      severity: "low",
      message: `No permissions: block, so ${bare.length === m.jobs.length ? "every job" : `job ${bare.join(", ")}`} gets the default GITHUB_TOKEN permissions`,
      ...(!m.root.flow && {
        fix: {
          safe: readOnly,
          description: readOnly
            ? "Add `permissions: contents: read` at the top"
            : "Add `permissions: contents: read` at the top; jobs that write need their own permissions: block",
          edits: [{ start, end: start, text: `permissions:${nl}  contents: read${nl}${nl}` }],
        },
      }),
      // A flow-style root (`{on: push, jobs: …}`) cannot take a block key: help only.
      ...(m.root.flow && {
        help: "Add a `permissions:` entry with `contents: read` to the workflow.",
      }),
    });
  },
};

const READ_ONLY =
  /^(actions\/(checkout|setup-[a-z]+|cache|upload-artifact|download-artifact)|pnpm\/action-setup|oven-sh\/setup-bun|astral-sh\/setup-uv|jdx\/mise-action|dtolnay\/rust-toolchain|swatinem\/rust-cache)$/;

export const artipacked: Rule = {
  id: "artipacked",
  severities: ["high", "medium"],
  summary: "actions/checkout leaves the token in .git/config",
  docs: `actions/checkout writes GITHUB_TOKEN into .git/config by default. Any later step, and any
artifact that uploads the workspace, can read it. Set persist-credentials: false and give a
token explicitly to the one step that pushes. Skipped for actions/checkout v6+, which keeps the
credential outside the workspace.

The fix is safe unless a later step in the job talks to a git remote; then it is marked unsafe.`,
  check(m, report) {
    for (const job of m.jobs) {
      job.steps.forEach((step, i) => {
        if (step.action !== "actions/checkout") return;
        if (entry(step.with, "persist-credentials")) return;
        // v6+ keeps the credential in $RUNNER_TEMP, not .git/config. SHA pins carry the tag in a comment.
        if (step.major !== undefined && step.major >= 6) return;
        const pushes = job.steps
          .slice(i + 1)
          .some(
            (s) =>
              /\bgit\s+(push|pull|fetch|clone|remote|submodule|lfs|ls-remote|commit|tag)\b/.test(
                text(s.run) ?? "",
              ) || /git-auto-commit|create-pull-request|push/.test(s.action),
          );
        const insert = step.with
          ? addToMap(m.text, step.with, ["persist-credentials: false"])
          : addToMap(m.text, step.node, ["with:", "  persist-credentials: false"]);
        // A PAT or deploy key reaches beyond this repository and this run.
        const token = text(scalarAt(step.with, "token")) ?? "";
        const strong =
          (/secrets\./.test(token) && !/secrets\.GITHUB_TOKEN/.test(token)) ||
          scalarAt(step.with, "ssh-key") !== undefined;
        report({
          ...at(step.uses ?? step.node),
          severity: strong ? "high" : "medium",
          message: strong
            ? "actions/checkout persists a personal access token or SSH key in .git/config"
            : "actions/checkout persists GITHUB_TOKEN in .git/config",
          help: pushes
            ? "A later step pushes with git: set persist-credentials: false and pass that step a token explicitly."
            : "Set `persist-credentials: false` on the checkout step.",
          ...(insert && {
            fix: { safe: !pushes, description: "Set persist-credentials: false", edits: [insert] },
          }),
        });
      });
    }
  },
};
