import { ACTION_ROOT, getActionSchema } from "@actions/workflow-parser/actions/index";
import type { ObjectReader } from "@actions/workflow-parser/templates/object-reader";
import { EventType, ParseEvent } from "@actions/workflow-parser/templates/parse-event";
import {
  TemplateContext,
  TemplateValidationErrors,
} from "@actions/workflow-parser/templates/template-context";
import { readTemplate } from "@actions/workflow-parser/templates/template-reader";
import {
  BooleanToken,
  type LiteralToken,
  MappingToken,
  NullToken,
  NumberToken,
  SequenceToken,
  StringToken,
} from "@actions/workflow-parser/templates/tokens/index";
import type { TokenRange } from "@actions/workflow-parser/templates/tokens/token-range";
import { NoOperationTraceWriter } from "@actions/workflow-parser/templates/trace-writer";
import { WORKFLOW_ROOT } from "@actions/workflow-parser/workflows/workflow-constants";
import { getWorkflowSchema } from "@actions/workflow-parser/workflows/workflow-schema";
import {
  type Document,
  isAlias,
  isMap,
  isNode,
  isPair,
  isScalar,
  isSeq,
  type LineCounter,
  type Scalar,
} from "yaml";
import type { Model } from "./model.ts";

/** Schema errors from GitHub's own parser, reading the document wactions already parsed. */
export function schemaErrors(model: Model): { line: number; col: number; message: string }[] {
  const action = model.kind === "action";
  const context = new TemplateContext(
    new TemplateValidationErrors(),
    action ? getActionSchema() : getWorkflowSchema(),
    new NoOperationTraceWriter(),
  );
  const fileId = context.getFileId(model.path);
  try {
    const events = documentEvents(model.doc, model.lines, fileId);
    readTemplate(context, action ? ACTION_ROOT : WORKFLOW_ROOT, new EventReader(events), fileId);
  } catch {
    return [];
  }
  return context.errors.getErrors().map((e) => ({
    line: e.range?.start.line ?? 1,
    col: e.range?.start.column ?? 1,
    message: e.rawMessage,
  }));
}

/**
 * GitHub's `ObjectReader` over a ready list of parse events. GitHub's own `YamlObjectReader`
 * parses the text itself and yields events from a generator; building the list from a tree
 * we already have keeps the parse to one pass and lets any parser feed the schema check.
 */
class EventReader implements ObjectReader {
  private readonly events: ParseEvent[];
  private index = -1;

  constructor(events: ParseEvent[]) {
    this.events = events;
  }

  private take(type: EventType): ParseEvent | undefined {
    const event = this.events[this.index];
    if (event?.type !== type) return undefined;
    this.index++;
    return event;
  }

  allowLiteral(): LiteralToken | undefined {
    // Literal events always carry a LiteralToken (see documentEvents).
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion
    return this.take(EventType.Literal)?.token as LiteralToken | undefined;
  }
  allowSequenceStart(): SequenceToken | undefined {
    const token = this.take(EventType.SequenceStart)?.token;
    return token instanceof SequenceToken ? token : undefined;
  }
  allowSequenceEnd(): boolean {
    return this.take(EventType.SequenceEnd) !== undefined;
  }
  allowMappingStart(): MappingToken | undefined {
    const token = this.take(EventType.MappingStart)?.token;
    return token instanceof MappingToken ? token : undefined;
  }
  allowMappingEnd(): boolean {
    return this.take(EventType.MappingEnd) !== undefined;
  }
  validateStart(): void {
    this.index = 0;
    if (!this.take(EventType.DocumentStart)) throw new Error("Expected start of reader");
  }
  validateEnd(): void {
    if (!this.take(EventType.DocumentEnd)) throw new Error("Expected end of reader");
  }
}

/**
 * The event stream GitHub's `YamlObjectReader` produces for a `yaml` 2 document, built
 * eagerly. Mirrors it exactly, including alias resolution with a cycle guard and the source
 * text and header of block scalars, which GitHub uses to place errors inside expressions.
 */
function documentEvents(doc: Document, lines: LineCounter, fileId: number): ParseEvent[] {
  const out: ParseEvent[] = [new ParseEvent(EventType.DocumentStart)];
  const range = (node: unknown): TokenRange | undefined => {
    const r = isNode(node) ? node.range : undefined;
    if (!r) return undefined;
    const start = lines.linePos(r[0]);
    const end = lines.linePos(r[1]);
    return {
      start: { line: start.line, column: start.col },
      end: { line: end.line, column: end.col },
    };
  };
  const walk = (node: unknown, seen: Set<unknown>): void => {
    if (isSeq(node)) {
      out.push(
        new ParseEvent(EventType.SequenceStart, new SequenceToken(fileId, range(node), undefined)),
      );
      for (const item of node.items) walk(item, seen);
      out.push(new ParseEvent(EventType.SequenceEnd));
    } else if (isMap(node)) {
      out.push(
        new ParseEvent(EventType.MappingStart, new MappingToken(fileId, range(node), undefined)),
      );
      for (const item of node.items) walk(item, seen);
      out.push(new ParseEvent(EventType.MappingEnd));
    } else if (isScalar(node)) {
      out.push(new ParseEvent(EventType.Literal, literal(fileId, range(node), node)));
    } else if (isAlias(node)) {
      const resolved = node.resolve(doc);
      // A cycle is dropped silently; the missing content fails schema validation downstream.
      if (resolved && !seen.has(resolved)) walk(resolved, new Set([...seen, resolved]));
    } else if (isPair(node)) {
      const key = node.key;
      if (key === null || typeof key !== "object") throw new TypeError("Mapping key is null");
      const value: unknown = "value" in key ? key.value : undefined;
      // GitHub passes the key's value through as is (numbers and booleans included).
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion
      const asString = value as string;
      out.push(
        new ParseEvent(EventType.Literal, new StringToken(fileId, range(key), asString, undefined)),
      );
      walk(node.value, seen);
    }
  };
  walk(doc.contents, new Set());
  out.push(new ParseEvent(EventType.DocumentEnd));
  return out;
}

function literal(fileId: number, range: TokenRange | undefined, node: Scalar): LiteralToken {
  const value = node.value;
  if (value === null || value === undefined) return new NullToken(fileId, range, undefined);
  if (typeof value === "number") return new NumberToken(fileId, range, value, undefined);
  if (typeof value === "boolean") return new BooleanToken(fileId, range, value, undefined);
  if (typeof value !== "string")
    throw new Error(`Unexpected value type '${typeof value}' when reading object`);
  const src = node.srcToken;
  let source: string | undefined;
  let header: string | undefined;
  if (src && "source" in src) {
    source = src.source;
    if (src.type === "block-scalar") {
      const prop = src.props.find((p) => p.type === "block-scalar-header");
      header = prop && "source" in prop ? prop.source : undefined;
    }
  }
  return new StringToken(fileId, range, value, undefined, source, header);
}
