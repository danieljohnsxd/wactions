import { isScalar, type YAMLMap } from "yaml";
import type { Edit } from "./types.ts";
import { span } from "./model.ts";

export function lineStart(text: string, offset: number): number {
  return text.lastIndexOf("\n", offset - 1) + 1;
}

/** Offset of the line break ending the line that holds `offset` (before any `\r`). */
export function lineEnd(text: string, offset: number): number {
  const nl = text.indexOf("\n", offset);
  if (nl === -1) return text.length;
  return text[nl - 1] === "\r" ? nl - 1 : nl;
}

export function newline(text: string): string {
  return text.includes("\r\n") ? "\r\n" : "\n";
}

/**
 * Inserts `lines` as new entries of a block mapping, right after an entry whose
 * value fits on its key's line, at that entry's indentation. Nested lines keep
 * their own leading spaces. Returns undefined for flow mappings (`{ a: b }`)
 * or when no entry fits on one line, so callers offer no fix rather than a
 * risky one.
 */
export function addToMap(text: string, map: YAMLMap, lines: string[]): Edit | undefined {
  if (map.flow === true) return undefined;
  for (const pair of map.items) {
    const key = pair.key;
    const value = pair.value;
    if (!isScalar(key) || !isScalar(value)) continue;
    if (value.type === "BLOCK_LITERAL" || value.type === "BLOCK_FOLDED") continue;
    const [keyStart] = span(key);
    const end = lineEnd(text, keyStart);
    if (span(value)[1] > end) continue;
    const indent = " ".repeat(keyStart - lineStart(text, keyStart));
    const nl = newline(text);
    return { start: end, end, text: lines.map((l) => `${nl}${indent}${l}`).join("") };
  }
  return undefined;
}

const overlaps = (a: Edit, b: Edit): boolean =>
  a.start === b.start || (a.start < b.end && b.start < a.end);

/**
 * Applies non-overlapping edits. Two insertions at the same point overlap, so
 * a second fix touching the same spot waits for the next pass.
 * Returns the new text and how many edits were applied.
 */
export function applyEdits(text: string, groups: Edit[][]): { text: string; applied: number } {
  const taken: Edit[] = [];
  let applied = 0;
  for (const edits of groups) {
    if (edits.some((e) => taken.some((t) => overlaps(e, t)))) continue;
    taken.push(...edits);
    applied++;
  }
  taken.sort((a, b) => b.start - a.start);
  let out = text;
  for (const e of taken) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  return { text: out, applied };
}
