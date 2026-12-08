import { ACTION_ROOT, getActionSchema } from "@actions/workflow-parser/actions/index";
import { NoOperationTraceWriter } from "@actions/workflow-parser/templates/trace-writer";
import {
  TemplateContext,
  TemplateValidationErrors,
} from "@actions/workflow-parser/templates/template-context";
import { readTemplate } from "@actions/workflow-parser/templates/template-reader";
import { WORKFLOW_ROOT } from "@actions/workflow-parser/workflows/workflow-constants";
import { getWorkflowSchema } from "@actions/workflow-parser/workflows/workflow-schema";
import { YamlObjectReader } from "@actions/workflow-parser/workflows/yaml-object-reader";
import type { Document, LineCounter } from "yaml";
import type { Model } from "./model.ts";

/**
 * GitHub's YamlObjectReader over a document wactions already parsed, so each file is parsed by
 * `yaml` once instead of twice. The reader parses in its constructor; we give it an empty
 * string (free) and swap in our document, line counter and event generator. This reaches into
 * the reader's private fields, which is why @actions/workflow-parser is pinned to an exact
 * version: a bump must pass `pnpm bench:check`, whose findings snapshot covers schema errors.
 */
class DocumentReader extends YamlObjectReader {
  constructor(fileId: number, doc: Document, lineCounter: LineCounter) {
    super(fileId, "");
    Object.assign(this, { doc, lineCounter, _generator: this["getNodes"](doc, new Set()) });
  }
}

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
    readTemplate(
      context,
      action ? ACTION_ROOT : WORKFLOW_ROOT,
      new DocumentReader(fileId, model.doc, model.lines),
      fileId,
    );
  } catch {
    return [];
  }
  return context.errors.getErrors().map((e) => ({
    line: e.range?.start.line ?? 1,
    col: e.range?.start.column ?? 1,
    message: e.rawMessage,
  }));
}
