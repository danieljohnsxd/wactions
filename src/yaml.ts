/**
 * The one place that knows which YAML parser wactions uses. Everything else (model, rules,
 * fixes, GitHub's schema pass) reads this small parser-neutral tree, so trying another parser
 * means writing one converter here and running `pnpm bench:check`.
 */
import { Alias, Pair, parseDocument, Scalar, YAMLMap, YAMLSeq, YAMLSet } from "yaml";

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

const range = (n: { range?: readonly [number, number, number] | null }): Range =>
  n.range ? [n.range[0], n.range[1]] : [0, 0];

/**
 * `yaml` 3 keys map entries by value and keeps only the last of duplicate keys. Keying by the key
 * node itself keeps every entry in source order and no DUPLICATE_KEY error, as `yaml` 2's
 * `uniqueKeys: false` did: GitHub's schema pass reports duplicates itself.
 */
const mapKey = (v: unknown): unknown => (v instanceof Pair ? v.key : v);

/** Parses one YAML document with `yaml` 3 and converts it to the neutral tree. */
export function parseYaml(text: string): YDoc {
  const doc = parseDocument(text, { keepSourceTokens: true, mapKey });
  const errors = doc.errors.map((e) => ({ start: e.pos[0], end: e.pos[1], message: e.message }));
  /** The last node seen so far for each anchor, in document order, as `Alias.resolve` finds it. */
  const anchors = new Map<string, YNode>();

  const pair = (p: Pair): YPair => ({ key: convert(p.key), value: convert(p.value) });

  const convert = (n: unknown): YNode | null => {
    if (n instanceof Scalar) {
      const scalar: YScalar = {
        kind: "scalar",
        range: range(n),
        value: n.value,
        type: n.type ?? "PLAIN",
      };
      // `Scalar.source` is the resolved value in `yaml` 3; the raw text is on the CST token.
      const src = n.srcToken;
      if (typeof n.value === "string" && src) {
        scalar.source = src.source;
        if (src.type === "block-scalar") {
          const prop = src.props.find((p) => p.type === "block-scalar-header");
          if (prop && "source" in prop) scalar.header = prop.source;
        }
      }
      if (n.anchor) anchors.set(n.anchor, scalar);
      return scalar;
    }
    if (n instanceof YAMLMap || n instanceof YAMLSet) {
      const map: YMap = { kind: "map", range: range(n), flow: n.flow === true, items: [] };
      if (n.anchor) anchors.set(n.anchor, map);
      if (n instanceof YAMLMap) for (const p of n.values.values()) map.items.push(pair(p));
      else for (const k of n.values.values()) map.items.push({ key: convert(k), value: null });
      return map;
    }
    if (n instanceof YAMLSeq) {
      const seq: YSeq = { kind: "seq", range: range(n), flow: n.flow === true, items: [] };
      if (n.anchor) anchors.set(n.anchor, seq);
      for (const item of n) {
        // `!!pairs` and `!!omap` items are pairs: each becomes a one-entry map spanning the
        // sequence. (`yaml` itself composes `[a: b]` as a one-entry map node.)
        seq.items.push(
          item instanceof Pair
            ? { kind: "map", range: seq.range, flow: true, items: [pair(item)] }
            : convert(item),
        );
      }
      return seq;
    }
    if (n instanceof Alias)
      return { kind: "alias", range: range(n), target: anchors.get(n.source) ?? null };
    return null;
  };

  // An empty stream gets a made-up null scalar with no range; `yaml` 2 gave no node at all.
  const root = doc.value.range ? convert(doc.value) : null;
  return { root, errors, lines: new LineIndex(text) };
}
