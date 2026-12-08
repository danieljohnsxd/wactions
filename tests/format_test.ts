/** Output formats other tools parse: SARIF for code scanning. (`--json` is pinned in correctness_test.ts.) */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { audit, format, rules } from "../dist/index.js";

const text = `on: issues
jobs:
  a:
    runs-on: x
    steps:
      - run: echo "\${{ github.event.issue.title }}"
`;

describe("sarif", () => {
  const findings = audit([
    { path: ".github/workflows/my triage.yml", text },
    {
      path: "/abs/action.yml",
      text: "name: x\ndescription: y\nruns:\n  using: docker\n  image: docker://alpine\n",
    },
  ]);
  const log: unknown = JSON.parse(format(findings, "sarif", 2));

  test("is SARIF 2.1.0 with every rule and one result per finding", () => {
    assert.ok(typeof log === "object" && log !== null && "version" in log && "runs" in log);
    assert.equal(log.version, "2.1.0");
    assert.ok(Array.isArray(log.runs));
    // The shape below is what this test checks; parsed JSON has no static type to guard.
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion
    const [run] = log.runs as {
      tool: {
        driver: { name: string; rules: { id: string; properties: Record<string, unknown> }[] };
      };
      results: {
        ruleId: string;
        ruleIndex: number;
        level: string;
        locations: {
          physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } };
        }[];
        fixes?: unknown[];
      }[];
    }[];
    assert.ok(run);
    const ids = run.tool.driver.rules.map((r) => r.id);
    assert.deepEqual(ids, [...rules.map((r) => r.id), "schema"]);
    for (const r of run.tool.driver.rules)
      assert.match(String(r.properties["security-severity"]), /^\d\.\d$/);
    assert.equal(run.results.length, findings.length);
    for (const [i, r] of run.results.entries()) {
      assert.equal(ids[r.ruleIndex], r.ruleId);
      assert.equal(r.locations[0]?.physicalLocation.region.startLine, findings[i]?.line);
      assert.ok(["error", "warning", "note"].includes(r.level));
    }
    const uris = run.results.map((r) => r.locations[0]?.physicalLocation.artifactLocation.uri);
    assert.ok(uris.includes(".github/workflows/my%20triage.yml"), String(uris));
    assert.ok(uris.includes("file:///abs/action.yml"), String(uris));
    assert.ok(
      run.results.some((r) => r.ruleId === "template-injection" && r.level === "error" && r.fixes),
    );
  });
});
