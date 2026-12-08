import {
  isMap,
  isScalar,
  isSeq,
  type LineIndex,
  parseYaml,
  type Range,
  type YMap,
  type YNode,
  type YScalar,
} from "./yaml.ts";

/** A step of a job or of a composite action. */
export interface Step {
  node: YMap;
  uses: YScalar | undefined;
  run: YScalar | undefined;
  with: YMap | undefined;
  env: YMap | undefined;
  /** Effective shell: the step's, else the defaults', else pwsh on Windows runners, else bash. */
  shell: string;
  /** `uses` without its ref, lowercased (`actions/checkout`, `./x`, `docker://img`); "" for run steps. */
  action: string;
  /** The ref after `@`, as written; "" when there is none. */
  ref: string;
  /** Major version from `@v4`, or from the `# v4.2.2` comment that follows a SHA pin. */
  major: number | undefined;
  /** Minor version when the ref or comment has one; undefined for a floating major (`@v4`). */
  minor: number | undefined;
}

export interface Job {
  id: string;
  key: YScalar;
  node: YMap;
  steps: Step[];
}

/** A parsed workflow or action file. */
export interface Model {
  kind: "workflow" | "action";
  path: string;
  text: string;
  root: YMap;
  lines: LineIndex;
  /** Event names from `on:`. Empty for actions. */
  triggers: Set<string>;
  /** Declared input types by lowercased name (workflow_dispatch / workflow_call). Untyped inputs are strings. */
  inputTypes: Map<string, string>;
  /** Workflow jobs, or a single job holding a composite action's steps. */
  jobs: Job[];
}

export interface Parsed {
  model?: Model;
  /** YAML syntax errors, as offsets. */
  errors: { start: number; end: number; message: string }[];
  /** The document's top-level node when it is not a mapping (a list or a scalar). */
  notMapping?: YNode;
  lines: LineIndex;
}

export function isActionPath(path: string): boolean {
  return /(?:^|[/\\])action\.ya?ml$/i.test(path);
}

export function load(path: string, source: string): Parsed {
  const { root, errors, lines } = parseYaml(source);
  if (errors.length > 0) return { errors, lines };
  if (!isMap(root)) return root === null ? { errors, lines } : { errors, lines, notMapping: root };

  const kind = isActionPath(path) ? "action" : "workflow";
  const model: Model = {
    kind,
    path,
    text: source,
    root,
    lines,
    triggers: new Set(),
    inputTypes: new Map(),
    jobs: [],
  };

  if (kind === "action") {
    const runs = mapAt(root, "runs");
    const steps = seqMaps(runs, "steps");
    const key = entry(root, "runs")?.key;
    if (key !== undefined && steps.length > 0) {
      model.jobs.push({
        id: "(composite)",
        key,
        node: root,
        steps: steps.map((s) => step(s, "bash", source)),
      });
    }
    return { model, errors, lines };
  }

  const on = entry(root, "on")?.value;
  if (isScalar(on) && typeof on.value === "string") model.triggers.add(on.value);
  if (isSeq(on)) for (const t of on.items) if (isScalar(t)) model.triggers.add(String(t.value));
  if (isMap(on)) {
    for (const p of on.items) if (isScalar(p.key)) model.triggers.add(String(p.key.value));
    for (const event of ["workflow_dispatch", "workflow_call"]) {
      for (const input of mapAt(mapAt(on, event), "inputs")?.items ?? []) {
        if (!isScalar(input.key) || !isMap(input.value)) continue;
        const type = text(scalarAt(input.value, "type"));
        if (type !== undefined) model.inputTypes.set(String(input.key.value).toLowerCase(), type);
      }
    }
  }

  const workflowShell = defaultShell(root);
  const jobs = mapAt(root, "jobs");
  for (const pair of jobs?.items ?? []) {
    if (!isScalar(pair.key) || !isMap(pair.value)) continue;
    const job = pair.value;
    const runsOn = labels(entry(job, "runs-on")?.value ?? null).toLowerCase();
    // An expression (`${{ matrix.os }}`) may be Windows, where the default shell is pwsh: unknown.
    const shell =
      defaultShell(job) ??
      workflowShell ??
      (runsOn.includes("${{") ? "unknown" : runsOn.includes("windows") ? "pwsh" : "bash");
    model.jobs.push({
      id: String(pair.key.value),
      key: pair.key,
      node: job,
      steps: seqMaps(job, "steps").map((s) => step(s, shell, source)),
    });
  }
  return { model, errors, lines };
}

/** Splits `owner/repo[/path]@ref` into the lowercased action and the ref as written. */
export function splitUses(uses: string): { action: string; ref: string } {
  const at = uses.startsWith("docker://") ? -1 : uses.lastIndexOf("@");
  return at === -1
    ? { action: uses.toLowerCase(), ref: "" }
    : { action: uses.slice(0, at).toLowerCase(), ref: uses.slice(at + 1) };
}

function step(node: YMap, shell: string, source: string): Step {
  const uses = scalarAt(node, "uses");
  const { action, ref } = splitUses(text(uses) ?? "");
  let version = /^v?(\d+)(?:\.(\d+))?/.exec(ref);
  if (uses && /^[0-9a-f]{40,64}$/i.test(ref)) {
    const start = uses.range[0];
    const end = source.indexOf("\n", start);
    version = /#\s*v?(\d+)(?:\.(\d+))?/.exec(source.slice(start, end === -1 ? source.length : end));
  }
  return {
    node,
    uses,
    action,
    ref,
    major: version ? Number(version[1]) : undefined,
    minor: version?.[2] === undefined ? undefined : Number(version[2]),
    run: scalarAt(node, "run"),
    with: mapAt(node, "with"),
    env: mapAt(node, "env"),
    shell: text(scalarAt(node, "shell"))?.toLowerCase() ?? shell,
  };
}

function defaultShell(map: YMap): string | undefined {
  return text(scalarAt(mapAt(mapAt(map, "defaults"), "run"), "shell"))?.toLowerCase();
}

// ---- small YAML helpers -------------------------------------------------

export interface Entry {
  key: YScalar;
  value: YNode | null;
}

export function entry(map: YMap | undefined, key: string): Entry | undefined {
  for (const pair of map?.items ?? []) {
    // An aliased value (`steps: *common`) reads as its anchor, as GitHub resolves it.
    if (isScalar(pair.key) && pair.key.value === key)
      return { key: pair.key, value: resolve(pair.value) };
  }
  return undefined;
}

export function mapAt(map: YMap | undefined, key: string): YMap | undefined {
  const value = entry(map, key)?.value;
  return isMap(value) ? value : undefined;
}

export function scalarAt(map: YMap | undefined, key: string): YScalar | undefined {
  const value = entry(map, key)?.value;
  return isScalar(value) ? value : undefined;
}

export function text(node: YScalar | undefined): string | undefined {
  const value = node?.value;
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return undefined;
}

function seqMaps(map: YMap | undefined, key: string): YMap[] {
  const value = entry(map, key)?.value;
  return isSeq(value) ? value.items.map(resolve).filter((i) => isMap(i)) : [];
}

/** An alias's anchored node (one level; cycles stop there), anything else as is. */
function resolve(node: YNode | null): YNode | null {
  return node?.kind === "alias" ? node.target : node;
}

/** The text of runs-on: a label, a list of labels, or a group/labels mapping. */
function labels(node: YNode | null): string {
  if (isScalar(node)) return text(node) ?? "";
  if (isSeq(node)) return node.items.map((i) => labels(resolve(i))).join(" ");
  if (isMap(node)) return labels(entry(node, "labels")?.value ?? null);
  return "";
}

/** Source offsets `[start, end)` of a node's value. */
export function span(node: { range: Range }): [number, number] {
  return [node.range[0], node.range[1]];
}
