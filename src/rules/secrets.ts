import { isMap, isScalar } from "../yaml.ts";
import { entry, mapAt, scalarAt, text } from "../model.ts";
import { at, fileExpressions, type Rule } from "./rule.ts";
export const secretsInherit: Rule = {
  id: "secrets-inherit",
  severities: ["medium"],
  summary: "Reusable workflow receives every secret",
  docs: `secrets: inherit passes every repository and org secret to the called workflow. Pass only
the ones it needs:

    secrets:
      NPM_TOKEN: \${{ secrets.NPM_TOKEN }}`,
  check(m, report) {
    for (const job of m.jobs) {
      const s = entry(job.node, "secrets");
      if (s && isScalar(s.value) && s.value.value === "inherit") {
        report({
          ...at(scalarAt(job.node, "uses") ?? s.value),
          message: `Job ${job.id} passes every secret to ${text(scalarAt(job.node, "uses")) ?? "a reusable workflow"}`,
          help: "List the secrets the called workflow needs under `secrets:` instead of `inherit`.",
        });
      }
    }
  },
};

export const overprovisionedSecrets: Rule = {
  id: "overprovisioned-secrets",
  severities: ["high"],
  summary: "toJSON(secrets) exposes every secret",
  docs: `\${{ toJSON(secrets) }} materialises every secret the workflow can see into one value, which
then leaks through env, logs or a compromised step. Reference the secrets you need by name.`,
  check(m, report) {
    for (const s of fileExpressions(m)) {
      const p = s.parsed;
      if (p && (p.calls.includes("tojson(secrets)") || p.paths.includes("secrets.*"))) {
        report({
          start: s.start,
          end: s.end,
          message: "Reads the whole secrets context instead of a named secret",
          help: "Reference each secret by name: ${{ secrets.NAME }}.",
        });
      }
    }
  },
};

export const insecureCommands: Rule = {
  id: "insecure-commands",
  severities: ["high"],
  summary: "ACTIONS_ALLOW_UNSECURE_COMMANDS re-enables set-env / add-path",
  docs: `ACTIONS_ALLOW_UNSECURE_COMMANDS=true brings back ::set-env and ::add-path, which GitHub disabled
because any text printed to the log (a PR title, a test name) could set environment variables
and PATH for later steps. Remove it and write to $GITHUB_ENV / $GITHUB_PATH instead.`,
  check(m, report) {
    const maps = [mapAt(m.root, "env")];
    for (const job of m.jobs) {
      maps.push(mapAt(job.node, "env"));
      for (const step of job.steps) maps.push(step.env);
    }
    for (const map of maps) {
      const e = entry(map, "ACTIONS_ALLOW_UNSECURE_COMMANDS");
      if (e && isScalar(e.value) && String(e.value.value).toLowerCase() === "true") {
        report({
          ...at(e.key),
          message: "ACTIONS_ALLOW_UNSECURE_COMMANDS lets log output set env and PATH",
          help: "Remove it and write to $GITHUB_ENV / $GITHUB_PATH instead.",
        });
      }
    }
  },
};

export const unredactedSecrets: Rule = {
  id: "unredacted-secrets",
  severities: ["medium"],
  summary: "fromJSON(secrets.X): fields of a structured secret are not masked",
  docs: `GitHub masks a secret's exact value in logs. Fields pulled out of a JSON secret with
\`fromJSON(secrets.X).field\` are new strings that were never registered as secrets, so they
print in clear text. Store each value you need as its own secret.`,
  check(m, report) {
    for (const s of fileExpressions(m)) {
      if (s.parsed?.calls.some((c) => c.startsWith("fromjson(secrets."))) {
        report({
          start: s.start,
          end: s.end,
          message: "fromJSON on a secret: the fields it yields are not masked in logs",
          help: "Store each value you need as its own secret.",
        });
      }
    }
  },
};

export const hardcodedContainerCredentials: Rule = {
  id: "hardcoded-container-credentials",
  severities: ["high"],
  summary: "Registry password written into the workflow",
  docs: `A literal \`password:\` under \`container.credentials\` or \`services.*.credentials\` is a registry
credential in plain text in the repository, readable by anyone who can read the code. Use a
secret:

    credentials:
      username: \${{ github.actor }}
      password: \${{ secrets.REGISTRY_TOKEN }}`,
  check(m, report) {
    for (const job of m.jobs) {
      const containers = [mapAt(job.node, "container")];
      for (const svc of mapAt(job.node, "services")?.items ?? []) {
        if (isMap(svc.value)) containers.push(svc.value);
      }
      for (const c of containers) {
        const password = scalarAt(mapAt(c, "credentials"), "password");
        const value = text(password) ?? "";
        if (password && value !== "" && !value.includes("${{")) {
          report({
            ...at(password),
            message: "Container registry password is hardcoded in the workflow",
            help: "Use a secret: password: ${{ secrets.REGISTRY_TOKEN }}.",
          });
        }
      }
    }
  },
};
