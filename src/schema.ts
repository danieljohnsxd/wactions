// Not actions/index: it re-exports parseAction, which drags a second yaml and cronstrue into
// the bundle.
import { ACTION_ROOT } from "@actions/workflow-parser/actions/action-constants";
import { getActionSchema } from "@actions/workflow-parser/actions/action-schema";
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
import type { Model } from "./model.ts";
import type { LineIndex, YNode, YScalar } from "./yaml.ts";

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
    const events = documentEvents(model.root, model.lines, fileId);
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
 * The event stream GitHub's `YamlObjectReader` produces for a document, built eagerly from the
 * neutral tree. Mirrors it exactly, including alias resolution with a cycle guard and the
 * source text and header of block scalars, which GitHub uses to place errors inside
 * expressions.
 */
function documentEvents(root: YNode | null, lines: LineIndex, fileId: number): ParseEvent[] {
  const out: ParseEvent[] = [new ParseEvent(EventType.DocumentStart)];
  const range = (node: YNode): TokenRange => {
    const start = lines.linePos(node.range[0]);
    const end = lines.linePos(node.range[1]);
    return {
      start: { line: start.line, column: start.col },
      end: { line: end.line, column: end.col },
    };
  };
  const walk = (node: YNode | null, seen: Set<YNode>): void => {
    if (node === null) return;
    switch (node.kind) {
      case "seq":
        out.push(
          new ParseEvent(
            EventType.SequenceStart,
            new SequenceToken(fileId, range(node), undefined),
          ),
        );
        for (const item of node.items) walk(item, seen);
        out.push(new ParseEvent(EventType.SequenceEnd));
        return;
      case "map":
        out.push(
          new ParseEvent(EventType.MappingStart, new MappingToken(fileId, range(node), undefined)),
        );
        for (const { key, value } of node.items) {
          if (key === null) throw new TypeError("Mapping key is null");
          // GitHub passes the key's value through as is (numbers and booleans included).
          // oxlint-disable-next-line typescript/no-unsafe-type-assertion
          const name = (key.kind === "scalar" ? key.value : undefined) as string;
          out.push(
            new ParseEvent(EventType.Literal, new StringToken(fileId, range(key), name, undefined)),
          );
          walk(value, seen);
        }
        out.push(new ParseEvent(EventType.MappingEnd));
        return;
      case "scalar":
        out.push(new ParseEvent(EventType.Literal, literal(fileId, range(node), node)));
        return;
      case "alias":
        // A cycle is dropped silently; the missing content fails schema validation downstream.
        if (node.target && !seen.has(node.target))
          walk(node.target, new Set([...seen, node.target]));
        return;
    }
  };
  walk(root, new Set());
  out.push(new ParseEvent(EventType.DocumentEnd));
  return out;
}

function literal(fileId: number, range: TokenRange, node: YScalar): LiteralToken {
  const value = node.value;
  if (value === null || value === undefined) return new NullToken(fileId, range, undefined);
  if (typeof value === "number") return new NumberToken(fileId, range, value, undefined);
  if (typeof value === "boolean") return new BooleanToken(fileId, range, value, undefined);
  if (typeof value !== "string")
    throw new Error(`Unexpected value type '${typeof value}' when reading object`);
  return new StringToken(fileId, range, value, undefined, node.source, node.header);
}
