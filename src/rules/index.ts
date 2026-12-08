/** The rule registry. Rules live in one module per family; this file only lists them. */
import { type Severity } from "../types.ts";
import { agenticActions } from "./agents.ts";
import { unsoundCondition, unsoundContains } from "./conditions.ts";
import { githubEnv, templateInjection } from "./injection.ts";
import { artipacked, excessivePermissions } from "./permissions.ts";
import { unpinnedImages, unpinnedUses } from "./pinning.ts";
import { type Rule } from "./rule.ts";
import {
  hardcodedContainerCredentials,
  insecureCommands,
  overprovisionedSecrets,
  secretsInherit,
  unredactedSecrets,
} from "./secrets.ts";
import { cachePoisoning, unverifiedDownload, useTrustedPublishing } from "./supply-chain.ts";
import { botConditions, dangerousTriggers, untrustedArtifact } from "./triggers.ts";
export type { Report, Rule } from "./rule.ts";

export const rules: readonly Rule[] = [
  templateInjection,
  dangerousTriggers,
  githubEnv,
  overprovisionedSecrets,
  unpinnedUses,
  excessivePermissions,
  artipacked,
  secretsInherit,
  insecureCommands,
  cachePoisoning,
  unpinnedImages,
  useTrustedPublishing,
  botConditions,
  unsoundCondition,
  unsoundContains,
  unverifiedDownload,
  unredactedSecrets,
  hardcodedContainerCredentials,
  agenticActions,
  untrustedArtifact,
];

/** Not a Rule object: reported from GitHub's own schema parser in audit(). */
export const schemaRule = {
  id: "schema",
  severity: "high" as Severity,
  summary: "File does not match GitHub's workflow or action schema",
  docs: `Reported by @actions/workflow-parser, the parser behind GitHub's own Actions editor support.
GitHub refuses to run a workflow with these errors. Unknown keys are reported only with --strict,
because GitHub ships new syntax before its published parser learns it.`,
};

export function findRule(
  id: string,
): Pick<Rule, "id" | "severity" | "summary" | "docs"> | undefined {
  return id === schemaRule.id ? schemaRule : rules.find((r) => r.id === id);
}
