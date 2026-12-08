/**
 * Guardrails for the rule registry and its docs. When adding a rule, these fail until every place
 * that must know about it does: README table, workflow-writing skill, fixtures, severities.
 *
 * The fixture output is pinned as a snapshot (tests/registry_test.ts.snapshot). After an intended
 * change to messages, help or fixes, update it with `pnpm test:update` and review the diff.
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { audit, findRule, rules, type Severity, type Source } from "../dist/index.js";

const ids = [...rules.map((r) => r.id), "schema"];
const read = (path: string) => readFileSync(path, "utf8");

function fixtures(): Source[] {
  const dir = "tests/fixtures/.github";
  return readdirSync(dir, { recursive: true, encoding: "utf8" })
    .filter((f) => /\.ya?ml$/.test(f))
    .toSorted()
    .map((f) => ({ path: join(dir, f), text: read(join(dir, f)) }));
}

describe("rule registry", () => {
  test("ids are unique kebab-case and every rule explains itself", () => {
    assert.equal(new Set(ids).size, ids.length);
    for (const id of ids) {
      assert.match(id, /^[a-z]+(?:-[a-z]+)*$/, id);
      const rule = findRule(id);
      assert.ok(rule, id);
      assert.ok(rule.summary.length > 0 && rule.docs.length > 40, `${id} needs a summary and docs`);
      assert.ok(rule.severities.length > 0, id);
    }
  });

  test("the README rule table lists every rule", () => {
    const table = [...read("README.md").matchAll(/^\| `([a-z-]+)`\s*\|/gm)].map((m) => m[1]);
    const order = (a: string | undefined, b: string | undefined) =>
      (a ?? "").localeCompare(b ?? "");
    assert.deepEqual(table.toSorted(order), ids.toSorted(order));
  });

  test("the workflow-writing skill names every rule", () => {
    const skill = read("skills/wactions/WRITING-WORKFLOWS.md");
    const missing = ids.filter((id) => !skill.includes(`\`${id}\``));
    assert.deepEqual(missing, [], "tag the matching item in WRITING-WORKFLOWS.md");
  });

  test("README and pre-commit files pin the published version", () => {
    const pkg: unknown = JSON.parse(read("package.json"));
    assert.ok(typeof pkg === "object" && pkg !== null && "version" in pkg);
    const { version } = pkg;
    const docs = ["README.md", ".pre-commit-hooks.yaml", ".pre-commit-config.yaml"]
      .map(read)
      .join("\n");
    const pins = [...docs.matchAll(/wactions@(\d+\.\d+\.\d+)|rev: v(\d+\.\d+\.\d+)/g)];
    assert.ok(pins.length > 2);
    for (const m of pins) assert.equal(m[1] ?? m[2], version);
  });

  test("the library bundle imports no Node built-ins", () => {
    const seen = new Set<string>();
    const visit = (file: string) => {
      if (seen.has(file)) return;
      seen.add(file);
      const code = read(file);
      assert.doesNotMatch(code, /from\s*["']node:|import\(["']node:|require\(["']/, file);
      for (const m of code.matchAll(/from\s*["'](\.\/[^"']+)["']/g))
        visit(join(dirname(file), m[1] ?? ""));
    };
    visit("dist/index.js");
  });
});

describe("fixtures", () => {
  const findings = audit(fixtures(), { strict: true });

  test("every rule fires, at a severity it declares", () => {
    for (const id of ids) {
      const hits = findings.filter((f) => f.rule === id);
      assert.ok(hits.length > 0, `${id} never fires in tests/fixtures; add a case`);
      const declared: readonly Severity[] = findRule(id)?.severities ?? [];
      for (const f of hits)
        assert.ok(declared.includes(f.severity), `${id} reported ${f.severity}`);
    }
  });

  test("every finding says what to do", () => {
    for (const f of findings) assert.ok(f.fix ?? f.help, `${f.rule} at ${f.file}:${f.line}`);
  });

  test("full --strict output is unchanged", (t) => {
    t.assert.snapshot(findings);
  });
});
