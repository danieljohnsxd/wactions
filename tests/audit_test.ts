import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import { audit, fix, type Finding } from "../dist/index.js";

const ids = (findings: Finding[]) => findings.map((f) => f.rule);
const wf = (text: string) => ({ path: ".github/workflows/t.yml", text });
const VULNERABLE = "tests/fixtures/.github/workflows/vulnerable.yml";

const CLEAN = `on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v4.2.2
        with:
          persist-credentials: false
      - run: echo "\${{ github.sha }} \${{ github.event.pull_request.number }}"
`;

describe("audit", () => {
  test("a hardened workflow has no findings", () => {
    assert.deepEqual(audit(wf(CLEAN)), []);
  });

  test("the vulnerable fixture trips every exploit-path rule", () => {
    const found = new Set(ids(audit({ path: VULNERABLE, text: readFileSync(VULNERABLE, "utf8") })));
    for (const id of [
      "template-injection",
      "dangerous-triggers",
      "github-env",
      "overprovisioned-secrets",
      "unpinned-uses",
      "excessive-permissions",
      "artipacked",
      "secrets-inherit",
    ]) {
      assert.ok(found.has(id), id);
    }
  });

  test("positions are 1-based and point at the expression", () => {
    const [f] = audit(wf(CLEAN.replace("github.sha", "github.event.issue.title")));
    assert.ok(f);
    assert.equal(f.rule, "template-injection");
    assert.equal(f.line, 11);
    assert.equal(f.column, 20);
  });

  test("ignore comments, ours and zizmor's, same line or line above", () => {
    const src = `${CLEAN}      - uses: foo/bar@v1 # wactions: ignore[unpinned-uses]
      # zizmor: ignore[unpinned-uses]
      - uses: foo/baz@v1
      - uses: foo/qux@v1
`;
    assert.deepEqual(
      audit(wf(src)).map((f) => f.message),
      ["foo/qux is pinned to the mutable ref v1"],
    );
  });

  test("safe contexts and boolean functions are not injection", () => {
    const run = (expr: string) =>
      ids(audit(wf(CLEAN.replace("${{ github.sha }}", `\${{ ${expr} }}`)), { strict: true }));
    assert.deepEqual(run("github.event.pull_request.head.sha"), []);
    assert.deepEqual(run("github.event.repository.name"), []);
    assert.deepEqual(run("contains(github.event.issue.title, 'x')"), []);
    assert.deepEqual(run("github.event.pull_request"), ["template-injection"]);
    assert.deepEqual(run("format('{0}', github.head_ref)"), ["template-injection"]);
  });

  test("step outputs only in strict mode", () => {
    const src = CLEAN.replace("${{ github.sha }}", "${{ steps.x.outputs.y }}");
    assert.deepEqual(ids(audit(wf(src))), []);
    assert.deepEqual(ids(audit(wf(src), { strict: true })), ["template-injection"]);
  });

  test("first-party actions on tags are medium, third-party high", () => {
    const src = CLEAN.replace(/actions\/checkout@\w+ # v4.2.2/, "actions/checkout@v4");
    assert.deepEqual(
      audit(wf(src)).map((f) => [f.rule, f.severity]),
      [["unpinned-uses", "medium"]],
    );
    const third = audit(wf(`${CLEAN}      - uses: foo/bar@v1\n`));
    assert.deepEqual(
      third.map((f) => [f.rule, f.severity]),
      [["unpinned-uses", "high"]],
    );
  });

  test("checkout v6+ keeps credentials out of .git/config", () => {
    const src = CLEAN.replace("        with:\n          persist-credentials: false\n", "");
    assert.deepEqual(ids(audit(wf(src))), ["artipacked"]);
    assert.deepEqual(ids(audit(wf(src.replace("# v4.2.2", "# v6.0.0")))), []);
  });

  test("composite actions are audited as actions", () => {
    const text = `name: x
description: y
runs:
  using: composite
  steps:
    - run: echo "\${{ inputs.name }}"
      shell: bash
`;
    const f = audit({ path: "action.yml", text });
    assert.deepEqual(
      f.map((x) => [x.rule, x.severity]),
      [["template-injection", "medium"]],
    );
  });

  test("GitHub's schema errors are reported; unknown keys only in strict", () => {
    const bogus = wf(CLEAN.replace("runs-on:", "bogus: 1\n    runs-on:"));
    assert.deepEqual(ids(audit(bogus)), []);
    const f = audit(bogus, { strict: true });
    assert.deepEqual(ids(f), ["schema"]);
    assert.match(f[0]?.message ?? "", /bogus/);
    assert.deepEqual(ids(audit(wf(CLEAN.replace("    runs-on: ubuntu-latest\n", "")))), ["schema"]);
  });

  test("github-env traces env:, shell variables, heredocs and composite inputs", () => {
    const workflow = `on: issues
permissions: {}
env:
  BODY: \${{ github.event.issue.body }}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: \${{ github.event.issue.title }}
        run: |
          echo "T=$TITLE" >> "$GITHUB_ENV"
          SAFE="x"
          echo "S=$SAFE" >> "$GITHUB_ENV"
          cat >> "$GITHUB_ENV" <<EOF
          B=$BODY
          EOF
`;
    const env = audit(wf(workflow)).filter((f) => f.rule === "github-env");
    assert.deepEqual(
      env.map((f) => [f.line, f.severity, f.message]),
      [
        [
          12,
          "high",
          "github.event.issue.title (via TITLE) is attacker-controlled and is written to GITHUB_ENV",
        ],
        [
          15,
          "high",
          "github.event.issue.body (via BODY) is attacker-controlled and is written to GITHUB_ENV",
        ],
      ],
    );
    const action = `name: x
description: y
runs:
  using: composite
  steps:
    - shell: bash
      run: |
        V="\${{ inputs.version }}"
        echo "VERSION=$V" >> "$GITHUB_ENV"
`;
    const f = audit({ path: "action.yml", text: action }).filter((x) => x.rule === "github-env");
    assert.deepEqual(
      f.map((x) => [x.line, x.severity]),
      [[9, "medium"]],
    );
  });

  test("schema errors match GitHub's own parseWorkflow (block scalars, aliases, merge keys)", () => {
    // Expected values were produced by @actions/workflow-parser 0.3.62 parseWorkflow on this
    // text. They pin error positions inside block-scalar expressions, which depend on the
    // source text the schema reader is fed, whatever YAML parser produces it.
    const text = `on: push
x: &a
  y: 1
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - name: block
        run: |
          echo ok
          echo \${{ github.event.foo( }}
      - run: >-
          echo \${{ fromJSON( }}
      - <<: *a
        run: echo \${{ 'unterminated }}
`;
    const got = audit(wf(text), { strict: true })
      .filter((f) => f.rule === "schema")
      .map((f) => [f.line, f.column, f.message]);
    assert.deepEqual(got, [
      [2, 1, "Unexpected value 'x'"],
      [11, 16, "Unexpected symbol: '('"],
      [13, 16, "Unexpected end of expression: '('"],
      [14, 9, "Unexpected value '<<'"],
      [
        15,
        14,
        "The expression is not closed. An unescaped ${{ sequence was found, but the closing }} sequence was not found.",
      ],
    ]);
  });

  test("cache-poisoning: caches in jobs that publish, not in dry runs or test jobs", () => {
    const pin = "@3d3c42e5aac5ba805825da76410c181273ba90b1 # v6.0.0";
    const workflow = (steps: string, on = "push", perms = "contents: read") => `on: ${on}
permissions:
  ${perms}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
${steps}`;
    const node = `      - uses: actions/setup-node${pin}\n        with:\n          cache: npm\n`;
    const rules = (text: string) => ids(audit(wf(text)));
    assert.deepEqual(rules(workflow(`${node}      - run: npm publish\n`)), ["cache-poisoning"]);
    assert.deepEqual(rules(workflow(`${node}      - run: npm publish --dry-run\n`)), []);
    assert.deepEqual(rules(workflow(`${node}      - run: npm test\n`)), []);
    // Tag-triggered: only jobs granted a write scope count as publishing.
    const tags = "\n  push:\n    tags: ['v*']";
    assert.deepEqual(rules(workflow(`${node}      - run: npm test\n`, tags)), []);
    assert.deepEqual(rules(workflow(`${node}      - run: npm test\n`, tags, "contents: write")), [
      "cache-poisoning",
    ]);
  });

  test("unpinned-images: floating images by default, missing digests in strict", () => {
    const job = (image: string) => `on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    container: ${image}
    services:
      db:
        image: postgres:16
    steps:
      - run: echo
`;
    assert.deepEqual(
      audit(wf(job("node"))).map((f) => [f.rule, f.severity]),
      [["unpinned-images", "medium"]],
    );
    assert.deepEqual(ids(audit(wf(job("node:latest")))), ["unpinned-images"]);
    assert.deepEqual(ids(audit(wf(job("node:22")))), []);
    assert.deepEqual(
      audit(wf(job("node:22")), { strict: true }).map((f) => [f.rule, f.severity]),
      [
        ["unpinned-images", "low"],
        ["unpinned-images", "low"],
      ],
    );
    assert.deepEqual(ids(audit(wf(job(`node:22@sha256:${"a".repeat(64)}`)))), []);
    assert.deepEqual(ids(audit(wf(job("${{ matrix.image }}")))), []);
  });

  test("use-trusted-publishing: long-lived publish tokens", () => {
    const base = (step: string) => `on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
${step}`;
    const npm = base(
      "      - run: npm publish\n        env:\n          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}\n",
    );
    assert.deepEqual(
      audit(wf(npm)).map((f) => f.message),
      ["Publishes to npm with a long-lived token (NODE_AUTH_TOKEN)"],
    );
    assert.deepEqual(ids(audit(wf(base("      - run: npm publish --provenance\n")))), []);
    const pypi = base(
      "      - uses: pypa/gh-action-pypi-publish@76f52bc884231f62b9a034ebfe128415bbaabdfc # v1.12.4\n        with:\n          password: ${{ secrets.PYPI_TOKEN }}\n",
    );
    assert.deepEqual(ids(audit(wf(pypi))), ["use-trusted-publishing"]);
  });

  test("bot-conditions: trusting github.actor in privileged workflows, not negated checks", () => {
    const flow = (on: string, cond: string) => `on: ${on}
permissions: {}
jobs:
  a:
    if: ${cond}
    runs-on: ubuntu-latest
    steps:
      - run: echo
`;
    const rules = (on: string, cond: string) =>
      ids(audit(wf(flow(on, cond)))).filter((r) => r === "bot-conditions");
    assert.deepEqual(rules("pull_request_target", "github.actor == 'dependabot[bot]'"), [
      "bot-conditions",
    ]);
    assert.deepEqual(rules("pull_request_target", "github.actor_id == 49699333"), [
      "bot-conditions",
    ]);
    assert.deepEqual(rules("pull_request_target", "!endsWith(github.actor, '[bot]')"), []);
    assert.deepEqual(rules("pull_request_target", "github.actor != 'dependabot[bot]'"), []);
    assert.deepEqual(rules("pull_request", "github.actor == 'dependabot[bot]'"), []);
  });

  test("unsound-condition and unsound-contains", () => {
    const step = (cond: string) => `on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - if: ${cond}
        run: echo
`;
    const rules = (cond: string) => ids(audit(wf(step(cond))));
    assert.deepEqual(rules("|\n          ${{ github.event_name == 'push' }}"), [
      "unsound-condition",
    ]);
    assert.deepEqual(rules("${{ github.ref == 'a' }} && ${{ github.ref == 'b' }}"), [
      "unsound-condition",
    ]);
    assert.deepEqual(rules("${{ github.ref == 'a' }}"), []);
    assert.deepEqual(rules("github.ref == 'a'"), []);
    assert.deepEqual(rules("contains('refs/heads/main refs/heads/dev', github.ref)"), [
      "unsound-contains",
    ]);
    assert.deepEqual(rules(`contains(fromJSON('["refs/heads/main"]'), github.ref)`), []);
  });

  test("unverified-download only in strict mode", () => {
    const src = CLEAN.replace(
      /run: echo ".*"/,
      "run: curl -fsSL https://example.com/install.sh | sh",
    );
    assert.deepEqual(ids(audit(wf(src))), []);
    assert.deepEqual(ids(audit(wf(src), { strict: true })), ["unverified-download"]);
    const pinned = CLEAN.replace(
      /run: echo ".*"/,
      "run: curl -fsSLo i.sh https://example.com/i.sh",
    );
    assert.deepEqual(ids(audit(wf(pinned), { strict: true })), []);
  });

  test("unredacted-secrets and hardcoded-container-credentials", () => {
    const src = `on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    container:
      image: ghcr.io/org/img:1@sha256:${"a".repeat(64)}
      credentials:
        username: me
        password: hunter2
    services:
      db:
        image: postgres:16
        credentials:
          username: me
          password: \${{ secrets.DB }}
    steps:
      - run: echo
        env:
          HOST: \${{ fromJSON(secrets.CONFIG).host }}
`;
    assert.deepEqual(ids(audit(wf(src))), [
      "hardcoded-container-credentials",
      "unredacted-secrets",
    ]);
  });

  test("agentic-actions: prompt sinks, open agents graded by write access, gates respected", () => {
    const agent = (on: string, perms: string, step: string, cond = "") => `on: ${on}
permissions:
  ${perms}
jobs:
  a:
    runs-on: ubuntu-latest${cond}
    steps:
${step}`;
    const claude =
      "      - uses: anthropics/claude-code-action@3d3c42e5aac5ba805825da76410c181273ba90b1 # v1\n";
    const codex =
      "      - uses: openai/codex-action@3d3c42e5aac5ba805825da76410c181273ba90b1 # v1\n";
    const find = (text: string) =>
      audit(wf(text))
        .filter((f) => f.rule === "agentic-actions")
        .map((f) => f.severity);
    // claude-code-action checks write access itself: nothing to report.
    assert.deepEqual(find(agent("issue_comment", "issues: write", claude)), []);
    // Opened to anyone: high with a writing token, low with a read-only one.
    const open = `${claude}        with:\n          allowed_non_write_users: '*'\n`;
    assert.deepEqual(find(agent("issue_comment", "issues: write", open)), ["high"]);
    assert.deepEqual(find(agent("issue_comment", "contents: read", open)), ["low"]);
    // Agents without a built-in gate need an author check.
    assert.deepEqual(find(agent("issues", "issues: write", codex)), ["medium"]);
    const gate =
      '\n    if: contains(fromJSON(\'["OWNER","MEMBER"]\'), github.event.issue.author_association)';
    assert.deepEqual(find(agent("issues", "issues: write", codex, gate)), []);
    // Outsider text interpolated into the agent's input: high on any trigger.
    const sink = `${codex}        with:\n          prompt: "Triage: \${{ github.event.issue.title }}"\n`;
    assert.deepEqual(find(agent("workflow_dispatch", "contents: read", sink)), ["high"]);
  });

  test("untrusted-artifact: workflow_run artifacts followed by commands, unless gated", () => {
    const flow = (cond: string, after: string) => `on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  pull-requests: write
jobs:
  a:
    runs-on: ubuntu-latest${cond}
    steps:
      - uses: actions/download-artifact@3d3c42e5aac5ba805825da76410c181273ba90b1 # v4
        with:
          run-id: \${{ github.event.workflow_run.id }}
${after}`;
    const rules = (text: string) => ids(audit(wf(text))).filter((r) => r === "untrusted-artifact");
    assert.deepEqual(rules(flow("", "      - run: ./report.sh\n")), ["untrusted-artifact"]);
    assert.deepEqual(rules(flow("", "")), []);
    const gated = "\n    if: github.event.workflow_run.event == 'push'";
    assert.deepEqual(rules(flow(gated, "      - run: ./report.sh\n")), []);
  });

  test("dangerous-triggers: gh pr checkout in a privileged workflow is a pwn request", () => {
    const src = `on: issue_comment
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: |
          gh pr checkout \${{ github.event.issue.number }}
          npm test
`;
    const f = audit(wf(src)).filter((x) => x.rule === "dangerous-triggers");
    assert.deepEqual(
      f.map((x) => [x.severity, x.line]),
      [["high", 8]],
    );
  });

  test("only and skip select rules; unknown ids are rejected", () => {
    const text = readFileSync(VULNERABLE, "utf8");
    const all = new Set(ids(audit({ path: VULNERABLE, text })));
    const only = new Set(ids(audit({ path: VULNERABLE, text }, { only: ["template-injection"] })));
    assert.deepEqual([...only], ["template-injection"]);
    const skipped = new Set(ids(audit({ path: VULNERABLE, text }, { skip: ["unpinned-uses"] })));
    assert.ok(all.has("unpinned-uses") && !skipped.has("unpinned-uses"));
    assert.equal(skipped.size, all.size - 1);
    assert.throws(
      () => audit({ path: VULNERABLE, text }, { only: ["nope"] }),
      /Unknown rule: nope/,
    );
  });

  test("same-repo $/ and ./ references need no pin", () => {
    const src = `${CLEAN}      - uses: $/.github/actions/setup\n      - uses: ./local\n`;
    assert.deepEqual(ids(audit(wf(src))), []);
  });

  test("typed inputs are not free text", () => {
    const src = CLEAN.replace(
      "on: pull_request",
      "on:\n  workflow_dispatch:\n    inputs:\n      dry:\n        type: boolean\n      tag:\n        type: string",
    ).replace("${{ github.sha }}", "${{ inputs.dry }} ${{ github.event.inputs.tag }}");
    const f = audit(wf(src));
    assert.deepEqual(
      f.map((x) => [x.rule, x.severity, x.message.split(" ")[0]]),
      [["template-injection", "medium", "github.event.inputs.tag"]],
    );
  });

  test("github-env flags dynamic writes in privileged workflows only", () => {
    const base = `on: pull_request_target
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "A=1" >> "$GITHUB_ENV"
          echo "B=$X" >> "$GITHUB_ENV"
          {
            echo "C=$Y"
          } >> "$GITHUB_ENV"
`;
    const lines = audit(wf(base))
      .filter((f) => f.rule === "github-env")
      .map((f) => f.line);
    assert.deepEqual(lines, [9, 12]);
    assert.deepEqual(
      ids(audit(wf(base.replace("pull_request_target", "push")))).filter((r) => r === "github-env"),
      [],
    );
  });

  test("YAML syntax errors do not throw", () => {
    assert.deepEqual(ids(audit(wf("on: [push\njobs: {"))).slice(0, 1), ["schema"]);
  });
});

describe("fix", () => {
  test("safe fixes leave nothing safe to fix and keep comments", () => {
    const text = readFileSync(VULNERABLE, "utf8");
    const out = fix({ path: VULNERABLE, text });
    assert.ok(out.applied >= 4);
    assert.ok(out.text.includes("# wactions: ignore[unpinned-uses]"));
    assert.ok(out.text.includes(`echo "Title: \${PULL_REQUEST_TITLE}"`));
    assert.ok(out.text.includes(`echo 'Branch: '"\${GITHUB_HEAD_REF}"`));
    assert.ok(out.text.includes("persist-credentials: false"));
    const after = audit({ path: VULNERABLE, text: out.text });
    assert.equal(after.filter((f) => f.fix?.safe === true).length, 0);
  });

  test("unsafe fixes apply only when asked", () => {
    const src = CLEAN.replace(/echo ".*"/, "echo ${{ github.event.comment.body }}");
    assert.ok(!fix(wf(src)).text.includes("COMMENT_BODY"));
    const all = fix(wf(src), { unsafe: true }).text;
    assert.ok(all.includes('echo "${COMMENT_BODY}"'));
    assert.deepEqual(ids(audit(wf(all))), []);
  });

  test("missing permissions fix is safe for read-only workflows", () => {
    const out = fix(wf(CLEAN.replace("permissions:\n  contents: read\n", ""))).text;
    assert.equal(out, CLEAN.replace("\njobs:", "\n\njobs:"));
  });

  test("CRLF files stay CRLF", () => {
    const src = CLEAN.replace("${{ github.sha }}", "${{ github.event.issue.title }}").replaceAll(
      "\n",
      "\r\n",
    );
    const out = fix(wf(src)).text;
    assert.ok(out.includes("ISSUE_TITLE"));
    assert.ok(!/[^\r]\n/.test(out));
  });

  test("fix is idempotent", () => {
    const once = fix(
      { path: VULNERABLE, text: readFileSync(VULNERABLE, "utf8") },
      { unsafe: true },
    );
    assert.equal(fix({ path: VULNERABLE, text: once.text }, { unsafe: true }).applied, 0);
  });
});

describe("cli", () => {
  const cli = (...args: string[]) => {
    try {
      return { out: execFileSync("node", ["dist/cli.js", ...args], { encoding: "utf8" }), code: 0 };
    } catch (error) {
      if (error instanceof Error && "stdout" in error && "status" in error) {
        return { out: String(error.stdout), code: Number(error.status) };
      }
      throw error;
    }
  };

  test("exit 1 and JSON an agent can act on", () => {
    const { out, code } = cli("tests/fixtures", "--json");
    assert.equal(code, 1);
    const report: unknown = JSON.parse(out);
    assert.ok(typeof report === "object" && report !== null && "version" in report);
    assert.ok("findings" in report && Array.isArray(report.findings));
    assert.equal(report.version, 1);
    const findings: Finding[] = report.findings;
    const f = findings.find((x) => x.rule === "template-injection");
    assert.ok(f?.fix?.edits[0] !== undefined);
  });

  test("explain, rules, usage errors", () => {
    assert.match(cli("explain", "template-injection").out, /env:/);
    assert.match(cli("rules").out, /unpinned-uses/);
    assert.equal(cli("explain", "nope").code, 2);
    assert.equal(cli("--format", "xml").code, 2);
    assert.equal(cli("tests/fixtures", "--skip", "nope").code, 2);
    assert.equal(cli("tests/fixtures", "--only", "template-injection,github-env").code, 1);
  });
});
