/**
 * Regression tests for bugs found by review: each case was a confirmed wrong result, a broken fix
 * or a crash. Keep them small and named after the behaviour they pin.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { audit, fix, type Finding } from "../dist/index.js";

const wf = (text: string) => ({ path: ".github/workflows/t.yml", text });
const ids = (f: Finding[]) => f.map((x) => x.rule);
const job = (steps: string, extra = "", on = "issues") => `on: ${on}
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest${extra}
    steps:
${steps}`;
const injection = (text: string) => audit(wf(text)).find((f) => f.rule === "template-injection");

describe("template-injection fixes", () => {
  test("inside $(…) the fix is offered but not marked safe", () => {
    const f = injection(
      job(
        `      - name: n\n        run: |\n          echo "$(echo '\${{ github.event.issue.title }}')"\n`,
      ),
    );
    assert.equal(f?.fix?.safe, false);
  });

  test("unquoted heredoc: bare ${NAME}, safe; quoted heredoc: no fix", () => {
    const body = (tag: string) =>
      job(
        `      - name: n\n        run: |\n          cat <<${tag}\n          It's \${{ github.event.issue.title }}\n          EOF\n`,
      );
    const open = injection(body("EOF"));
    assert.equal(open?.fix?.safe, true);
    assert.equal(open.fix.edits[0]?.text, "${ISSUE_TITLE}");
    assert.equal(injection(body("'EOF'"))?.fix, undefined);
  });

  test("an expression runs-on may be Windows: no bash fix", () => {
    const f = injection(
      job(
        `      - name: n\n        run: echo "\${{ github.head_ref }}"\n`,
        "\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]",
      ).replace("runs-on: ubuntu-latest", "runs-on: ${{ matrix.os }}"),
    );
    assert.equal(f?.fix, undefined);
  });

  test("fixes in YAML-quoted and expression-first scalars keep the YAML valid", () => {
    for (const run of [
      `"echo \${{ github.event.issue.title }}"`,
      `\${{ github.event.issue.title }} --flag`,
    ]) {
      const text = job(`      - name: n\n        run: ${run}\n`);
      const out = fix(wf(text), { unsafe: true }).text;
      assert.ok(out.includes("ISSUE_TITLE"), out);
      assert.deepEqual(
        ids(audit(wf(out))).filter((r) => r === "schema"),
        [],
        out,
      );
    }
  });

  test("the env name avoids one the job already defines", () => {
    const text = job(
      `      - name: n\n        run: echo "$ISSUE_TITLE \${{ github.event.issue.title }}"\n`,
      "\n    env:\n      ISSUE_TITLE: fixed",
    );
    const out = fix(wf(text)).text;
    assert.ok(out.includes("ISSUE_TITLE_2: ${{ github.event.issue.title }}"), out);
  });

  test("a step whose env is an expression gets no fix (a second env: key is invalid)", () => {
    const f = injection(
      job(
        `      - name: n\n        env: \${{ fromJSON(vars.E) }}\n        run: echo "\${{ github.event.issue.title }}"\n`,
      ),
    );
    assert.equal(f?.fix, undefined);
  });

  test("code-running action inputs are sinks", () => {
    const text = job(
      `      - uses: nick-fields/retry@3d3c42e5aac5ba805825da76410c181273ba90b1 # v3\n        with:\n          command: echo "\${{ github.event.issue.title }}"\n`,
    );
    assert.ok(injection(text));
  });
});

describe("expressions", () => {
  test("}} inside a string literal does not end the expression", () => {
    assert.ok(
      injection(job(`      - run: echo "\${{ format('{{x}} {0}', github.event.issue.title) }}"\n`)),
    );
  });

  test("whole objects carry taint; comparisons and ! do not", () => {
    const f = (expr: string) => injection(job(`      - run: echo "\${{ ${expr} }}"\n`))?.severity;
    assert.equal(f("toJSON(github.event.workflow_run.head_commit)"), "high");
    assert.equal(f("toJSON(inputs)"), "medium");
    assert.equal(f("github.event.pull_request.title == 'WIP'"), undefined);
    assert.equal(f("!github.event.pull_request.body"), undefined);
  });
});

describe("github-env", () => {
  const env = (run: string, shell = "") =>
    audit(
      wf(
        job(
          `      - env:\n          T: \${{ github.event.issue.title }}${shell}\n        run: |\n${run}`,
        ),
      ),
    ).filter((f) => f.rule === "github-env");
  test("PowerShell $env:X, ${{ env.X }} and continued lines are traced", () => {
    assert.equal(
      env(`          "T=$env:T" | Out-File $env:GITHUB_ENV -Append\n`, "\n        shell: pwsh")
        .length,
      1,
    );
    assert.equal(env(`          echo "T=\${{ env.T }}" >> $GITHUB_ENV\n`).length, 1);
    assert.equal(env(`          echo "TITLE=$T" \\\n            >> "$GITHUB_ENV"\n`).length, 1);
  });
});

describe("schema and permissions", () => {
  test("invalid values are reported without --strict; unknown keys wait for it", () => {
    assert.deepEqual(
      ids(
        audit(
          wf(
            "on: pushh\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n",
          ),
        ),
      ),
      ["schema"],
    );
    assert.deepEqual(
      ids(
        audit(
          wf(
            "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    bogus: 1\n    steps:\n      - run: echo\n",
          ),
        ),
      ),
      [],
    );
  });

  test("a flow-style root gets help, not a fix that breaks the YAML", () => {
    const f = audit(wf("{on: push, jobs: {a: {runs-on: x, steps: [{run: echo}]}}}\n")).find(
      (x) => x.rule === "excessive-permissions",
    );
    assert.ok(f && f.fix === undefined && f.help);
  });

  test("a non-mapping file is reported; a cyclic alias does not crash", () => {
    assert.deepEqual(ids(audit(wf("- a\n- b\n"))), ["schema"]);
    assert.doesNotThrow(() =>
      audit(wf("on: push\njobs: &j\n  a:\n    runs-on: *j\n    steps: []\n")),
    );
  });
});

describe("pwn requests and artifacts", () => {
  const checkout = (on: string, uses: string, w: string) =>
    audit(
      wf(
        job(
          `      - uses: actions/checkout@${uses}\n        with:\n${w}      - run: npm test\n`,
          "",
          on,
        ),
      ),
    )
      .filter((f) => f.rule === "dangerous-triggers")
      .map((f) => f.severity);
  test("merge_commit_sha and repository: count as PR code", () => {
    assert.deepEqual(
      checkout(
        "pull_request_target",
        "v4.2.2",
        "          ref: ${{ github.event.pull_request.merge_commit_sha }}\n",
      ),
      ["high"],
    );
    assert.deepEqual(
      checkout(
        "pull_request_target",
        "v4.2.2",
        "          repository: ${{ github.event.pull_request.head.repo.full_name }}\n",
      ),
      ["high"],
    );
  });
  test("checkout's own fork guard (v7, floating @v4) is trusted except on issue_comment", () => {
    const ref = "          ref: ${{ github.event.pull_request.head.sha }}\n";
    assert.deepEqual(checkout("pull_request_target", "v7", ref), ["medium"]);
    assert.deepEqual(checkout("pull_request_target", "v4", ref), ["medium"]);
    assert.deepEqual(checkout("issue_comment", "v7", ref), ["high"]);
    assert.deepEqual(
      checkout("pull_request_target", "v7", `${ref}          allow-unsafe-pr-checkout: true\n`),
      ["high"],
    );
  });
  test('echo "gh pr checkout" is not a checkout', () => {
    const f = audit(
      wf(job(`      - run: echo "run gh pr checkout to test"\n`, "", "issue_comment")),
    );
    assert.deepEqual(
      f.filter((x) => x.rule === "dangerous-triggers").map((x) => x.severity),
      ["medium"],
    );
  });
  test("`workflow_run.event == 'pull_request'` is not a gate", () => {
    const text = `on:\n  workflow_run:\n    workflows: [CI]\npermissions: {}\njobs:\n  a:\n    if: github.event.workflow_run.event == 'pull_request'\n    runs-on: x\n    steps:\n      - uses: actions/download-artifact@3d3c42e5aac5ba805825da76410c181273ba90b1 # v4\n        with:\n          run-id: \${{ github.event.workflow_run.id }}\n      - run: ./report.sh\n`;
    assert.ok(ids(audit(wf(text))).includes("untrusted-artifact"));
  });
  test("bot-conditions ignores !(…) and checks that also test who opened the PR", () => {
    const cond = (c: string) =>
      ids(audit(wf(job("      - run: echo\n", `\n    if: ${c}`, "pull_request_target")))).filter(
        (r) => r === "bot-conditions",
      );
    assert.deepEqual(cond("!(github.actor == 'dependabot[bot]')"), []);
    assert.deepEqual(
      cond("github.actor == 'x[bot]' && github.event.pull_request.user.login == 'x[bot]'"),
      [],
    );
  });
});

describe("images and positions", () => {
  test("a Docker action's runs.image is checked", () => {
    const text =
      "name: x\ndescription: y\nruns:\n  using: docker\n  image: docker://alpine:latest\n";
    assert.deepEqual(ids(audit({ path: "action.yml", text })), ["unpinned-images"]);
  });
  test("a byte-order mark does not shift columns", () => {
    const [f] = audit(
      wf(
        "\uFEFFon: pull_request_target\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n",
      ),
    );
    assert.equal(f?.column, 1);
  });
});

describe("cli paths", () => {
  const dir = mkdtempSync(join(tmpdir(), "wactions-"));
  writeFileSync(
    join(dir, "w.yml"),
    "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: foo/bar@v1\n",
  );
  const cli = (...args: string[]) => {
    try {
      return {
        out: execFileSync("node", [join(process.cwd(), "dist/cli.js"), ...args], {
          cwd: dir,
          encoding: "utf8",
          stdio: "pipe",
        }),
        code: 0,
      };
    } catch (error) {
      if (error instanceof Error && "status" in error && "stdout" in error)
        return { out: String(error.stdout), code: Number(error.status) };
      throw error;
    }
  };
  test("the same file twice is audited once; a missing path is an error", () => {
    assert.match(cli("w.yml", "./w.yml").out, /in 1 file\b/);
    assert.equal(cli("nope.yml", "w.yml").code, 2);
  });
});

describe("taint of counts and names", () => {
  test("pull_request.commits is a count; contains(…, github.actor) is still a substring test", () => {
    const run = (expr: string) => injection(job(`      - run: echo "\${{ ${expr} }}"\n`));
    assert.equal(run("github.event.pull_request.commits"), undefined);
    assert.equal(run("toJSON(github.event.commits)")?.severity, "high");
    const text = job(
      "      - run: echo\n",
      `\n    if: contains('["renovate[bot]"]', github.actor)`,
      "push",
    );
    assert.deepEqual(ids(audit(wf(text))), ["unsound-contains"]);
  });
});

describe("--json contract", () => {
  test("summary first, then one finding per line with fixed keys", () => {
    const dir = mkdtempSync(join(tmpdir(), "wactions-json-"));
    writeFileSync(
      join(dir, "w.yml"),
      'on: issues\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo "${{ github.event.issue.title }}"\n',
    );
    let out = "";
    try {
      execFileSync("node", [join(process.cwd(), "dist/cli.js"), "--json", "w.yml"], {
        cwd: dir,
        encoding: "utf8",
        stdio: "pipe",
      });
    } catch (error) {
      if (error instanceof Error && "stdout" in error) out = String(error.stdout);
    }
    const lines = out.split("\n");
    assert.match(
      lines[0] ?? "",
      /^\{"version":1,"summary":\{"files":1,"findings":2,"high":1,"medium":0,"low":1,"fixable":2,"unsafe":0\},"findings":\[$/,
    );
    const json: unknown = JSON.parse(out);
    assert.ok(
      typeof json === "object" &&
        json !== null &&
        "findings" in json &&
        Array.isArray(json.findings),
    );
    const keys = ["rule", "severity", "file", "line", "column", "endLine", "endColumn", "message"];
    for (const f of json.findings) {
      assert.deepEqual(Object.keys(f).slice(0, keys.length), keys);
      assert.equal(
        lines.filter((l) => l.startsWith(`{"rule":"${String(f.rule)}"`)).length > 0,
        true,
      );
    }
  });
});
