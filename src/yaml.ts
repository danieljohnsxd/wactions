/**
 * The one place that knows which YAML parser wactions uses. Everything else (model, rules,
 * fixes, GitHub's schema pass) reads this small parser-neutral tree, so trying another parser
 * means writing one converter here and running `pnpm bench:check`.
 */
import {
  type Alias,
  isAlias,
  isMap as isYamlMap,
  isPair,
  isScalar as isYamlScalar,
  isSeq as isYamlSeq,
  parseDocument,
} from "yaml";

/** Source offsets `[start, end)` of a node's value, as `yaml` reports them. */
export type Range = readonly [number, number];

export type ScalarStyle =
  | "PLAIN"
  | "QUOTE_DOUBLE"
  | "QUOTE_SINGLE"
  | "BLOCK_LITERAL"
  | "BLOCK_FOLDED";

export interface YScalar {
  kind: "scalar";
  range: Range;
  value: unknown;
  type: ScalarStyle;
  /**
   * For strings: the scalar's source as `yaml`'s CST gives it (quotes included; for block
   * scalars the body only) and the block header (`|-`, `>+`). GitHub's schema reader uses them
   * to place errors inside multi-line expressions.
   */
  source?: string;
  header?: string;
}

export interface YPair {
  key: YNode | null;
  value: YNode | null;
}

export interface YMap {
  kind: "map";
  range: Range;
  flow: boolean;
  items: YPair[];
}

export interface YSeq {
  kind: "seq";
  range: Range;
  flow: boolean;
  items: (YNode | null)[];
}

export interface YAlias {
  kind: "alias";
  range: Range;
  /** The anchored node, or null when the anchor is unknown. May be an ancestor (a cycle). */
  target: YNode | null;
}

export type YNode = YScalar | YMap | YSeq | YAlias;

export const isScalar = (n: YNode | null | undefined): n is YScalar => n?.kind === "scalar";
export const isMap = (n: YNode | null | undefined): n is YMap => n?.kind === "map";
export const isSeq = (n: YNode | null | undefined): n is YSeq => n?.kind === "seq";

export interface YError {
  start: number;
  end: number;
  message: string;
}

export interface YDoc {
  root: YNode | null;
  errors: YError[];
  lines: LineIndex;
}

/** 1-based line and column for an offset; same answers as `yaml`'s LineCounter. */
export class LineIndex {
  readonly lineStarts: number[] = [0];

  constructor(text: string) {
    for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1))
      this.lineStarts.push(i + 1);
  }

  linePos(offset: number): { line: number; col: number } {
    const starts = this.lineStarts;
    let lo = 0;
    let hi = starts.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if ((starts[mid] ?? 0) <= offset) lo = mid + 1;
      else hi = mid;
    }
    return { line: lo, col: offset - (starts[lo - 1] ?? 0) + 1 };
  }
}

const range = (n: { range?: [number, number, number] | null }): Range =>
  n.range ? [n.range[0], n.range[1]] : [0, 0];

/** Parses one YAML document with `yaml` 2 and converts it to the neutral tree. */
export function parseYaml(text: string): YDoc {
  const doc = parseDocument(text, { uniqueKeys: false, keepSourceTokens: true });
  const errors = doc.errors.map((e) => ({ start: e.pos[0], end: e.pos[1], message: e.message }));
  const made = new Map<unknown, YNode>();
  const aliases: [YAlias, Alias][] = [];

  const convert = (n: unknown): YNode | null => {
    let out: YNode | null = null;
    if (isYamlScalar(n)) {
      const scalar: YScalar = {
        kind: "scalar",
        range: range(n),
        value: n.value,
        type: n.type ?? "PLAIN",
      };
      const src = n.srcToken;
      if (typeof n.value === "string" && src && "source" in src) {
        scalar.source = src.source;
        if (src.type === "block-scalar") {
          const prop = src.props.find((p) => p.type === "block-scalar-header");
          if (prop && "source" in prop) scalar.header = prop.source;
        }
      }
      out = scalar;
    } else if (isYamlMap(n)) {
      const map: YMap = { kind: "map", range: range(n), flow: n.flow === true, items: [] };
      made.set(n, map);
      for (const p of n.items) map.items.push({ key: convert(p.key), value: convert(p.value) });
      out = map;
    } else if (isYamlSeq(n)) {
      const seq: YSeq = { kind: "seq", range: range(n), flow: n.flow === true, items: [] };
      made.set(n, seq);
      for (const item of n.items) {
        // `[a: b]`: a pair directly in a flow sequence becomes a one-entry map.
        seq.items.push(
          isPair(item)
            ? {
                kind: "map",
                range: seq.range,
                flow: true,
                items: [{ key: convert(item.key), value: convert(item.value) }],
              }
            : convert(item),
        );
      }
      out = seq;
    } else if (isAlias(n)) {
      const alias: YAlias = { kind: "alias", range: range(n), target: null };
      aliases.push([alias, n]);
      out = alias;
    }
    if (out) made.set(n, out);
    return out;
  };

  const root = convert(doc.contents);
  for (const [alias, node] of aliases) alias.target = made.get(node.resolve(doc)) ?? null;
  return { root, errors, lines: new LineIndex(text) };
}
