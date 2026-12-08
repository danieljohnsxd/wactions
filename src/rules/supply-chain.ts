import { isMap, isScalar, isSeq, type YMap } from "../yaml.ts";
import { entry, mapAt, type Model, scalarAt, span, type Step, text } from "../model.ts";
import { at, envText, type Rule, grantsWrite } from "./rule.ts";
const off = (v: string | undefined) => v === undefined || v === "" || v === "false";

/** Steps that restore a cache, by action, with the inputs that turn it off. */
const CACHE_STEPS: [RegExp, (m: Model, step: Step) => boolean][] = [
  [/^actions\/cache(\/restore)?$/, (_, s) => text(scalarAt(s.with, "lookup-only")) !== "true"],
  [/^actions\/setup-(node|python|java|dotnet)$/, (_, s) => !off(text(scalarAt(s.with, "cache")))],
  // setup-go caches by default from v4.
  [
    /^actions\/setup-go$/,
    (_, s) => text(scalarAt(s.with, "cache")) !== "false" && (s.major ?? 0) >= 4,
  ],
  [/^ruby\/setup-ruby$/, (_, s) => text(scalarAt(s.with, "bundler-cache")) === "true"],
  [/^astral-sh\/setup-uv$/, (_, s) => text(scalarAt(s.with, "enable-cache")) === "true"],
  [/^swatinem\/rust-cache$/, () => true],
  [/^jdx\/mise-action$/, (_, s) => text(scalarAt(s.with, "cache")) !== "false"],
  [
    /^gradle\/actions\/setup-gradle$/,
    (_, s) => text(scalarAt(s.with, "cache-disabled")) !== "true",
  ],
  [
    /^docker\/build-push-action$/,
    (_, s) => /type=gha/.test(text(scalarAt(s.with, "cache-from")) ?? ""),
  ],
];

/** Commands and actions that publish a release, a package or an image. */
const PUBLISH_RUN =
  /\b(?:(?:npm|pnpm|yarn)(?: npm)? publish|cargo publish|twine upload|uv publish|poetry publish|gem push|gh release (?:create|upload)|docker push|goreleaser)\b/;

const PUBLISH_USES =
  /^(?:pypa\/gh-action-pypi-publish|softprops\/action-gh-release|ncipollo\/release-action|changesets\/action|js-devtools\/npm-publish)$/;

/** Dry runs and checks do not publish. */
const NOT_PUBLISHING =
  /--dry-run|--dry_run|--snapshot|--skip[= ]publish|\bgoreleaser (?:check|build)\b/;

function publishesStep(step: Step): boolean {
  if (step.action === "goreleaser/goreleaser-action") {
    const args = text(scalarAt(step.with, "args")) ?? "release";
    return /\brelease\b/.test(args) && !NOT_PUBLISHING.test(args);
  }
  if (PUBLISH_USES.test(step.action)) return true;
  return (text(step.run) ?? "")
    .split("\n")
    .some((line) => PUBLISH_RUN.test(line) && !NOT_PUBLISHING.test(line));
}

export const cachePoisoning: Rule = {
  id: "cache-poisoning",
  severities: ["medium"],
  summary: "A job that publishes restores a cache",
  docs: `Caches are shared across workflow runs. If anything that runs on the default branch can be
made to write a poisoned cache entry (a compromised dependency, a pwn request, a malicious
action), a release job that restores that cache builds the attacker's code into what it
publishes. Publishing jobs should start from a clean state: remove \`cache:\` from setup-* actions
and \`actions/cache\` steps there, or use \`lookup-only: true\`.

A job counts as publishing when it runs a publish command (npm/cargo/twine/gem publish, gh
release, docker push) or a publishing action, or when the workflow runs on \`release\` or pushed
tags and the job is granted a write or \`id-token\` permission.`,
  check(m, report) {
    if (m.kind !== "workflow") return;
    const on = entry(m.root, "on")?.value;
    const releaseTrigger =
      m.triggers.has("release") || (isMap(on) && pushesTags(mapAt(on, "push")));
    for (const job of m.jobs) {
      const publishes =
        (releaseTrigger && grantsWrite(m, job, false)) || job.steps.some((s) => publishesStep(s));
      if (!publishes) continue;
      for (const step of job.steps) {
        const hit = CACHE_STEPS.find(([re]) => re.test(step.action));
        if (!step.uses || !hit?.[1](m, step)) continue;
        report({
          ...at(step.uses),
          message: `${step.action} restores a cache in job ${job.id}, which publishes`,
          help: "Remove the cache from publishing jobs (drop `cache:` or the actions/cache step), or set `lookup-only: true`.",
        });
      }
    }
  },
};

/** Registries that accept OIDC trusted publishing, and the token variables that bypass it. */
const TOKEN_PUBLISH: { registry: string; run: RegExp; env: string[] }[] = [
  {
    registry: "npm",
    run: /\b(?:npm|pnpm|yarn)(?: npm)? publish\b/,
    env: ["NODE_AUTH_TOKEN", "NPM_TOKEN", "NPM_AUTH_TOKEN"],
  },
  {
    registry: "PyPI",
    run: /\b(?:twine upload|uv publish|poetry publish)\b/,
    env: ["TWINE_PASSWORD", "UV_PUBLISH_TOKEN", "POETRY_PYPI_TOKEN_PYPI"],
  },
  { registry: "crates.io", run: /\bcargo publish\b/, env: ["CARGO_REGISTRY_TOKEN"] },
  { registry: "RubyGems", run: /\bgem push\b/, env: ["GEM_HOST_API_KEY"] },
];

export const useTrustedPublishing: Rule = {
  id: "use-trusted-publishing",
  severities: ["low"],
  summary: "Publishes a package with a long-lived token instead of trusted publishing",
  docs: `npm, PyPI, crates.io and RubyGems accept trusted publishing: the workflow proves who it is with
a short-lived OIDC token, so there is no long-lived secret to steal, and npm adds provenance.
Configure the repository and workflow as a trusted publisher on the registry, then:

    permissions:
      id-token: write
    # …and drop the token from env: / password:`,
  check(m, report) {
    for (const job of m.jobs) {
      for (const step of job.steps) {
        if (step.action === "pypa/gh-action-pypi-publish") {
          const password = scalarAt(step.with, "password");
          if (password && /secrets\./.test(text(password) ?? "")) {
            report({
              ...at(password),
              message: "Publishes to PyPI with a long-lived API token",
              help: "Configure a PyPI trusted publisher, grant `id-token: write`, and remove `password:`.",
            });
          }
          continue;
        }
        if (step.action === "js-devtools/npm-publish") {
          const token = scalarAt(step.with, "token");
          if (token)
            report({
              ...at(token),
              message: "Publishes to npm with a long-lived token",
              help: "Configure npm trusted publishing (`npm trust github`), grant `id-token: write`, and remove the token.",
            });
          continue;
        }
        const run = text(step.run) ?? "";
        for (const t of TOKEN_PUBLISH) {
          if (!step.run || !t.run.test(run)) continue;
          const token = t.env.find((name) => /secrets\./.test(envText(m, job, step, name) ?? ""));
          if (token) {
            report({
              ...at(step.run),
              message: `Publishes to ${t.registry} with a long-lived token (${token})`,
              help: `Configure ${t.registry} trusted publishing, grant \`id-token: write\`, and remove ${token}.`,
            });
          }
        }
      }
    }
  },
};

/** curl … | sh, bash <(curl …), iwr … | iex. */
const PIPE_TO_SHELL =
  /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da)?sh\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;]*\|\s*iex\b/i;

export const unverifiedDownload: Rule = {
  id: "unverified-download",
  severities: ["low"],
  summary: "Pipes a download straight into a shell (--strict)",
  docs: `\`curl https://… | sh\` runs whatever the server returns at that moment, with the job's token and
secrets, and leaves nothing to review or pin. Download to a file, check it against a pinned
checksum, then run it, or use a pinned action or package instead:

    curl -fsSLo install.sh https://example.com/install.sh
    echo "<sha256>  install.sh" | sha256sum -c -
    sh install.sh

Reported only with --strict: many official installers are distributed this way.`,
  check(m, report, strict) {
    if (!strict) return;
    for (const job of m.jobs) {
      for (const step of job.steps) {
        if (!step.run) continue;
        const [from, to] = span(step.run);
        const hit = PIPE_TO_SHELL.exec(m.text.slice(from, to));
        if (!hit) continue;
        report({
          start: from + hit.index,
          end: from + hit.index + hit[0].length,
          message: "Pipes a download straight into a shell without checking it",
          help: "Download to a file, check it against a pinned sha256, then run it.",
        });
      }
    }
  },
};

/** `push: tags:` with at least one pattern that matches tags (not only `!` exclusions). */
function pushesTags(push: YMap | undefined): boolean {
  const tags = entry(push, "tags")?.value;
  if (tags === undefined) return false;
  const patterns = isSeq(tags) ? tags.items : [tags];
  return patterns.some((p) => !isScalar(p) || !String(p.value).startsWith("!"));
}
