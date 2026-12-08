import { findSpans } from "../expressions.ts";
import { text } from "../model.ts";
import { at, conditions, type Rule, taintIn } from "./rule.ts";
export const unsoundCondition: Rule = {
  id: "unsound-condition",
  severities: ["high"],
  summary: "`if:` with text around `${{ }}` is always true",
  docs: `GitHub evaluates \`if:\` as an expression only when the whole value is one \`\${{ … }}\` (or a
bare expression). Anything else, such as two expressions joined in text or a block scalar like

    if: |
      \${{ github.event_name == 'push' }}

is a string, and a non-empty string is always true: the step always runs, whatever guard it was
meant to have. Write the condition as one expression:

    if: github.event_name == 'push'`,
  check(m, report) {
    for (const cond of conditions(m)) {
      const value = text(cond) ?? "";
      if (!value.includes("${{")) continue;
      const spans = findSpans(value, 0, value.length);
      const whole = spans.length === 1 && spans[0]?.start === 0 && spans[0].end === value.length;
      if (whole) continue;
      report({
        ...at(cond),
        message:
          cond.type === "BLOCK_LITERAL" || cond.type === "BLOCK_FOLDED"
            ? "Block-scalar `if:` keeps a trailing newline, so it is a string and always true"
            : "`if:` mixes `${{ }}` with other text, so it is a string and always true",
        help: "Write it as a single expression without ${{ }} wrapping text, e.g. `if: a && b`.",
      });
    }
  },
};

/** contains('a b c', github.x): substring match on a string, not membership in a list. */
const UNSOUND_CONTAINS =
  /contains\(\s*'([^']*)'\s*,\s*((?:github|env|inputs|vars|steps|needs)\.[\w.*-]+)\s*\)/gi;

export const unsoundContains: Rule = {
  id: "unsound-contains",
  severities: ["medium"],
  summary: "contains('string', value) matches substrings, not list items",
  docs: `\`contains('refs/heads/main refs/heads/release', github.ref)\` is a substring test on a string: it
is also true for a branch named \`refs/heads/mai\` or \`main\`. Anyone who can create a branch or
choose an input can satisfy it. Test membership in an array instead:

    if: contains(fromJSON('["refs/heads/main", "refs/heads/release"]'), github.ref)`,
  check(m, report) {
    for (const cond of conditions(m)) {
      for (const hit of (text(cond) ?? "").matchAll(UNSOUND_CONTAINS)) {
        // Skip fixed values (github.event_name, github.repository): no one can choose them to
        // spell a bypass. Refs and user names stay: whoever pushes a branch or signs up picks them.
        const value = (hit[2] ?? "").toLowerCase();
        if (
          taintIn(m, value) === "safe" &&
          !/(?:^|\.)(?:ref|ref_name|head_ref|base_ref|actor|triggering_actor|login)$/.test(value)
        ) {
          continue;
        }
        report({
          ...at(cond),
          message: `contains('${hit[1] ?? ""}', ${hit[2] ?? ""}) is a substring test, so partial values match`,
          help: `Use contains(fromJSON('[...]'), ${hit[2] ?? "value"}) to test membership in a list.`,
        });
      }
    }
  },
};
