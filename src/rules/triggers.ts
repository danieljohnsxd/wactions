import { isMap } from "../yaml.ts";
import { entry, scalarAt, text } from "../model.ts";
import { at, conditions, DANGEROUS, PRIVILEGED, type Rule } from "./rule.ts";
export const dangerousTriggers: Rule = {
  id: "dangerous-triggers",
  severity: "high",
  summary: "pull_request_target / workflow_run, worst when they check out PR code",
  docs: `pull_request_target, workflow_run and issue_comment run with the base repository's secrets and a
write token, even when a fork or any commenter triggers them. Checking out and building the PR's code there hands both to the
attacker (a "pwn request", as in the 2025 Nx s1ngularity attack). Prefer pull_request. If you
need the privileged trigger, never check out or run PR code in it; pass results between
workflows as artifacts and treat them as untrusted.`,
  check(m, report) {
    const hits = DANGEROUS.filter((t) => m.triggers.has(t));
    if (hits.length === 0) return;
    const on = entry(m.root, "on");
    let pwned = false;
    for (const job of m.jobs) {
      for (const step of job.steps) {
        if (step.action !== "actions/checkout") continue;
        const ref = scalarAt(step.with, "ref");
        const r = text(ref)?.toLowerCase() ?? "";
        if (ref && /pull_request\.head|head_ref|workflow_run\.head|refs\/pull\//.test(r)) {
          pwned = true;
          report({
            ...at(ref),
            severity: "high",
            message: `Checks out untrusted PR code in a ${hits.join("/")} workflow, which has secrets and a write token`,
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
      });
    }
  },
};

/** `github.actor == 'x[bot]'` or the reverse, also via contains/startsWith, and the bot ids. */
const BOT_CHECK =
  /github\.(?:triggering_)?actor(?:_id)?\s*==\s*['"][^'"]*\[bot\]['"]|['"][^'"]*\[bot\]['"]\s*==\s*github\.(?:triggering_)?actor|(?:contains|startswith|endswith)\(\s*github\.(?:triggering_)?actor\s*,\s*['"][^'"]*\[bot\]|github\.actor_id\s*==\s*['"]?(?:49699333|41898282|29139614)\b/gi;

export const botConditions: Rule = {
  id: "bot-conditions",
  severity: "high",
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
      const trusted = [...value.matchAll(BOT_CHECK)].some(
        (hit) => !/!\s*$/.test(value.slice(0, hit.index)),
      );
      if (!trusted) continue;
      report({
        ...at(cond),
        message:
          "Trusts github.actor to be a bot; an attacker can make a bot the actor of their event",
        help: "Compare github.event.pull_request.user.login (who opened the PR) instead of github.actor.",
      });
    }
  },
};
