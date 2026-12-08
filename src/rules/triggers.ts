import { isMap } from "../yaml.ts";
import { entry, type Job, type Model, scalarAt, span, type Step, text } from "../model.ts";
import { at, conditions, PRIVILEGED, type Rule, grantsWrite, envText } from "./rule.ts";
/**
 * `gh pr checkout`, or git fetching a pull request's ref or head branch, as a command (at the start
 * of a line or after `;`, `&&`, `|`): not inside an `echo "…"`, not across commands.
 */
const PR_FETCH =
  /(?:^|[;&|]\s*)\s*(?:gh pr checkout\b|git\s+(?:fetch|pull)\b[^\n;&|]*(?:\bpull\/|refs\/pull\/|github\.head_ref|pull_request\.head\.(?:ref|sha)))/m;

/** A checkout ref or repository that points at the PR's own code. */
const PR_CODE =
  /pull_request\.head|pull_request\.merge_commit_sha|head_ref|workflow_run\.head|refs\/pull\//;

/** `if:` checks that only run the job for merged PRs, whose code is the repository's own. */
const MERGED_GATE = /pull_request\.merged\s*==\s*true|pull_request\.merged\s*(?:&&|\)|$)/;

/**
 * actions/checkout refuses to check out fork PR code on pull_request_target and workflow_run from
 * v7, v6.1, v5.1, v4.4, v3.7 and v2.8, unless `allow-unsafe-pr-checkout: true`. A floating major
 * tag (`@v4`) resolves to the latest, guarded release.
 */
function checkoutGuardsForks(step: Step): boolean {
  if (text(scalarAt(step.with, "allow-unsafe-pr-checkout")) === "true") return false;
  const { major, minor } = step;
  if (major === undefined) return false;
  if (major >= 7 || (minor === undefined && major >= 2)) return true;
  const guardedFrom: Record<number, number> = { 2: 8, 3: 7, 4: 4, 5: 1, 6: 1 };
  return minor !== undefined && minor >= (guardedFrom[major] ?? Infinity);
}

export const dangerousTriggers: Rule = {
  id: "dangerous-triggers",
  severities: ["high", "medium"],
  summary: "pull_request_target / workflow_run, worst when they check out PR code",
  docs: `pull_request_target, workflow_run and issue_comment run with the base repository's secrets and a
write token, even when a fork or any commenter triggers them. Checking out and building the PR's code there hands both to the
attacker (a "pwn request", as in the 2025 Nx s1ngularity attack). Prefer pull_request. If you
need the privileged trigger, never check out or run PR code in it; pass results between
workflows as artifacts and treat them as untrusted.`,
  check(m, report) {
    const hits = PRIVILEGED.filter((t) => m.triggers.has(t));
    if (hits.length === 0) return;
    const on = entry(m.root, "on");
    let pwned = false;
    for (const job of m.jobs) {
      for (const step of job.steps) {
        // `gh pr checkout`, or fetching a PR's ref with git, in a script.
        const fetched =
          step.run && !MERGED_GATE.test(text(scalarAt(job.node, "if")) ?? "")
            ? PR_FETCH.exec(text(step.run) ?? "")
            : null;
        if (step.run && fetched) {
          pwned = true;
          const [from, to] = span(step.run);
          const at0 = m.text.slice(from, to).indexOf(fetched[0].trim().replace(/^[;&|]\s*/, ""));
          const length = fetched[0].trim().replace(/^[;&|]\s*/, "").length;
          report({
            ...(at0 === -1 ? at(step.run) : { start: from + at0, end: from + at0 + length }),
            severity: "high",
            message: `Fetches untrusted PR code in a ${hits.join("/")} workflow, which has secrets and a write token`,
            help: "Do untrusted work in a pull_request workflow; never fetch or run PR code where secrets are available.",
          });
        }
        if (step.action !== "actions/checkout") continue;
        if (MERGED_GATE.test(text(scalarAt(job.node, "if")) ?? "")) continue;
        // checkout's own guard covers pull_request_target and workflow_run, not issue_comment.
        if (!m.triggers.has("issue_comment") && checkoutGuardsForks(step)) continue;
        const ref =
          [scalarAt(step.with, "ref"), scalarAt(step.with, "repository")].find((n) =>
            PR_CODE.test(text(n)?.toLowerCase() ?? ""),
          ) ?? undefined;
        if (ref) {
          pwned = true;
          report({
            ...at(ref),
            severity: "high",
            message: `Checks out untrusted PR code in a ${hits.join("/")} workflow, which has secrets and a write token`,
            help: "Do untrusted work in a pull_request workflow; never check out or run PR code where secrets are available.",
          });
        }
      }
    }
    if (pwned || !on) return;
    // Point at each trigger's own key when `on:` is a mapping, else at `on:`.
    for (const hit of hits) {
      const key = isMap(on.value) ? (entry(on.value, hit)?.key ?? on.key) : on.key;
      report({
        ...at(key),
        severity: "medium",
        message: `${hit} runs with secrets and a write token on events outsiders can trigger`,
        help: "Prefer pull_request. If you need this trigger, never run PR code in it and keep its permissions minimal.",
      });
    }
  },
};

/** `github.actor == 'x[bot]'` or the reverse, also via contains/startsWith, and the bot ids. */
const BOT_CHECK =
  /github\.(?:triggering_)?actor(?:_id)?\s*==\s*['"][^'"]*\[bot\]['"]|['"][^'"]*\[bot\]['"]\s*==\s*github\.(?:triggering_)?actor|(?:contains|startswith|endswith)\(\s*github\.(?:triggering_)?actor\s*,\s*['"][^'"]*\[bot\]|github\.actor_id\s*==\s*['"]?(?:49699333|41898282|29139614)\b/gi;

export const botConditions: Rule = {
  id: "bot-conditions",
  severities: ["high"],
  summary: "Trusts github.actor to be a bot in a privileged workflow",
  docs: `\`github.actor\` is whoever caused the latest event, not who wrote the code. In
pull_request_target, workflow_run and issue_comment workflows an attacker can make a bot the actor
(for example by asking Dependabot to rebase their PR), so a condition like

    if: github.actor == 'dependabot[bot]'

grants the attacker the bot's trust: auto-merge, secrets, a write token. Check who opened the PR
instead, and the PR's head repository:

    if: github.event.pull_request.user.login == 'dependabot[bot]'`,
  check(m, report) {
    if (!PRIVILEGED.some((t) => m.triggers.has(t))) return;
    for (const cond of conditions(m)) {
      const value = text(cond) ?? "";
      // A negated check (`!endsWith(github.actor, '[bot]')`) excludes bots and grants nothing.
      // Negated (`!endsWith(…)`, `!(github.actor == …)`) excludes bots; a condition that also checks
      // who opened the PR is sound.
      const trusted = [...value.matchAll(BOT_CHECK)].some(
        (hit) => !/!\s*\(?\s*$/.test(value.slice(0, hit.index)),
      );
      if (!trusted || /pull_request\.user\.login/.test(value)) continue;
      report({
        ...at(cond),
        message:
          "Trusts github.actor to be a bot; an attacker can make a bot the actor of their event",
        help: "Compare github.event.pull_request.user.login (who opened the PR) instead of github.actor.",
      });
    }
  },
};

/** `if:` checks that the triggering run was a push, came from this repository, or passed a trust job. */
const TRIGGER_GATE =
  /workflow_run\.event\s*==\s*'push'|workflow_run\.event\s*!=\s*'pull_request(?:_target)?'|head_repository\.full_name\s*==\s*github\.repository|github\.repository\s*==\s*github\.event\.workflow_run\.head_repository\.full_name|head_repository\.fork\s*==\s*false|\btrust/i;

/** Steps that download artifacts produced by the run that triggered this workflow_run. */
function downloadsTriggeringArtifacts(m: Model, job: Job, step: Step): boolean {
  if (step.action === "actions/download-artifact") {
    let runId = text(scalarAt(step.with, "run-id")) ?? "";
    // run-id: ${{ env.RUN_ID }}, with RUN_ID set from the event.
    const viaEnv = /^\$\{\{\s*env\.(\w+)\s*\}\}$/.exec(runId.trim())?.[1];
    if (viaEnv !== undefined) runId = envText(m, job, step, viaEnv) ?? runId;
    return /github\.event\.workflow_run\./.test(runId);
  }
  if (step.action === "dawidd6/action-download-artifact") return true;
  if (step.action === "actions/github-script") {
    return /downloadArtifact/.test(text(scalarAt(step.with, "script")) ?? "");
  }
  return /\bgh run download\b/.test(text(step.run) ?? "");
}

export const untrustedArtifact: Rule = {
  id: "untrusted-artifact",
  severities: ["high", "medium"],
  summary: "workflow_run uses artifacts built by the PR it reacts to",
  docs: `A workflow_run workflow runs with secrets and a write token after another workflow finishes,
including one that ran a fork's PR code. Artifacts from that run were produced by the PR: treat
them as attacker data. Executing them, extracting archives into the workspace, or writing their
contents to GITHUB_ENV / GITHUB_OUTPUT gives the attacker the privileged workflow.

Download into $RUNNER_TEMP, read only the fields you need, validate them (a number is a number),
and never run anything from the artifact. Reported high when the job can write. Not reported for
jobs whose if: checks that the triggering run was a push or came from this repository.`,
  check(m, report) {
    if (!m.triggers.has("workflow_run")) return;
    for (const job of m.jobs) {
      const i = job.steps.findIndex((s) => downloadsTriggeringArtifacts(m, job, s));
      const download = job.steps[i];
      if (download === undefined) continue;
      // The job only runs for pushes or same-repository runs, or behind an explicit trust check.
      if (TRIGGER_GATE.test(text(scalarAt(job.node, "if")) ?? "")) continue;
      // Something later runs code: a script, or an action from the workspace.
      const later = job.steps.slice(i + 1);
      if (!later.some((s) => s.run !== undefined || s.action.startsWith("./"))) continue;
      report({
        ...at(download.uses ?? download.run ?? download.node),
        severity: grantsWrite(m, job) ? "high" : "medium",
        message: `Downloads artifacts from the triggering run (built by its PR) and later steps run commands in job ${job.id}`,
        help: "Treat the artifact as data: download to $RUNNER_TEMP, validate each field, never execute it or write it to GITHUB_ENV.",
      });
    }
  },
};
