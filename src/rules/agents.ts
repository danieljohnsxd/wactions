/** Rules for AI coding agents running inside workflows. */
import { findSpans, parse } from "../expressions.ts";
import { type Job, type Model, scalarAt, span, type Step, text } from "../model.ts";
import { isScalar } from "../yaml.ts";
import { at, grantsWrite, type Report, type Rule, taintIn } from "./rule.ts";

/** Actions that run an LLM agent with tools (shell, file edits, the GitHub API). */
const AGENTS = new Set([
  "anthropics/claude-code-action",
  "anthropics/claude-code-action/base-action",
  "anthropics/claude-code-base-action",
  "openai/codex-action",
  "google-github-actions/run-gemini-cli",
  "warpdotdev/oz-agent-action",
  "sst/opencode/github",
]);

/** Events whose text (issue, comment, PR) anyone can write. */
const OUTSIDER_EVENTS = [
  "issues",
  "issue_comment",
  "pull_request_target",
  "pull_request_review",
  "pull_request_review_comment",
  "discussion",
  "discussion_comment",
];

/** `if:` checks that limit who can trigger the job: author association, or a named actor. */
const CALLER_GATE =
  /author_association|github\.(?:triggering_)?actor\s*==|github\.event\.(?:sender|comment\.user|issue\.user|pull_request\.user|review\.user)\.login\s*==/;

function gated(job: Job, step: Step): boolean {
  if (CALLER_GATE.test(text(scalarAt(job.node, "if")) ?? "")) return true;
  if (CALLER_GATE.test(text(scalarAt(step.node, "if")) ?? "")) return true;
  // Agent-side allowlists of who may invoke it.
  return ["allowed_users", "allowed-users", "allow-users"].some((k) => {
    const v = text(scalarAt(step.with, k)) ?? "";
    return v !== "" && v !== "*";
  });
}

/** Outsider-controlled `${{ }}` in any of the step's inputs: text that becomes the agent's prompt. */
function promptSink(m: Model, step: Step, report: (r: Report) => void): boolean {
  let hit = false;
  for (const pair of step.with?.items ?? []) {
    if (!isScalar(pair.value)) continue;
    const [from, to] = span(pair.value);
    for (const s of findSpans(m.text, from, to)) {
      const path = parse(s.source)?.paths.find((p) => taintIn(m, p) === "attacker");
      if (path === undefined) continue;
      hit = true;
      report({
        start: s.start,
        end: s.end,
        severity: "high",
        message: `${path} is attacker-controlled and goes straight into the ${step.action} agent's input`,
        help: "Let the agent read the issue or comment through its tools instead, and keep its tools and token minimal.",
      });
    }
  }
  return hit;
}

export const agenticActions: Rule = {
  id: "agentic-actions",
  severities: ["high", "medium", "low"],
  summary: "AI agent that outsiders can steer",
  docs: `An AI agent action (Claude Code, Codex, Gemini CLI, …) reads issues, comments and PRs and
acts with the job's token, secrets and tools. Text in those events is a prompt: anyone who can
open an issue or leave a comment can tell the agent to leak secrets, push code or approve
things (prompt injection).

- Never interpolate issue, comment or PR text into the agent's inputs with \${{ }} (high).
- Do not open the agent to everyone (\`allowed_non_write_users: '*'\`, \`allow-users: "*"\`) in a job
  whose token can write (high).
- On issue, comment and PR-target events, restrict who can trigger it, e.g.
  \`if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)\`
  (medium when missing). claude-code-action checks write access itself unless told not to.
- A deliberately open agent (an issue-triage bot) is reported low when its job's token is
  read-only: the agent can still be steered, but cannot change the repository.
- Give the job the least permissions and secrets it needs.`,
  check(m, report) {
    const outsider = OUTSIDER_EVENTS.filter((t) => m.triggers.has(t));
    for (const job of m.jobs) {
      for (const step of job.steps) {
        if (!AGENTS.has(step.action) || !step.uses) continue;
        if (promptSink(m, step, report)) continue;
        if (outsider.length === 0) continue;
        const writes = grantsWrite(m, job);
        const impact = writes ? "with a token that can write" : "with a read-only token";
        const claudeOpen = text(scalarAt(step.with, "allowed_non_write_users"));
        const anyone = claudeOpen === "*" || text(scalarAt(step.with, "allow-users")) === "*";
        if (anyone) {
          report({
            ...at(step.uses),
            severity: writes ? "high" : "low",
            message: `${step.action} is open to anyone on ${outsider.join("/")} events, ${impact}`,
            help: "Restrict who can trigger it, or keep its token read-only and its tools minimal.",
          });
          continue;
        }
        // claude-code-action refuses actors without write access unless allowed_non_write_users is set.
        const builtinGate =
          step.action === "anthropics/claude-code-action" && claudeOpen === undefined;
        if (builtinGate || gated(job, step)) continue;
        report({
          ...at(step.uses),
          severity: writes ? "medium" : "low",
          message: `${step.action} runs on ${outsider.join("/")} events with no check on who triggered it, ${impact}`,
          help: "Add an author_association check to the job's or step's if:, or the agent's own user allowlist.",
        });
      }
    }
  },
};
