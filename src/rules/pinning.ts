import { isMap, isScalar, type YScalar } from "../yaml.ts";
import { entry, mapAt, scalarAt, text } from "../model.ts";
import { at, type Rule } from "./rule.ts";
export const unpinnedUses: Rule = {
  id: "unpinned-uses",
  severities: ["high", "medium"],
  summary: "Action or image referenced by a mutable tag or branch",
  docs: `Tags and branches can be moved. In tj-actions/changed-files (2025) and trivy-action (2026)
attackers force-pushed tags so every workflow using them ran a credential stealer. Pin to a
full commit SHA and keep the tag as a comment so Dependabot and Renovate still update it:

    uses: actions/checkout@<40-char sha> # v4.2.2

Resolve a tag with: gh api repos/OWNER/REPO/commits/TAG --jq .sha
First-party actions (actions/*, github/*) are medium; third-party ones are high.
Container images (docker://) need an @sha256: digest.`,
  check(m, report) {
    const refs: YScalar[] = [];
    for (const job of m.jobs) {
      const reusable = scalarAt(job.node, "uses");
      if (reusable) refs.push(reusable);
      for (const step of job.steps) if (step.uses) refs.push(step.uses);
    }
    for (const node of refs) {
      const uses = text(node) ?? "";
      // ./path and $/path (same-repo references) are versioned with the workflow itself.
      if (uses.startsWith("./") || uses.startsWith("$/") || uses.includes("${{")) continue;
      if (uses.startsWith("docker://")) {
        if (!uses.includes("@sha256:")) {
          report({
            ...at(node),
            severity: "medium",
            message: `${uses} is not pinned by digest`,
            help: "Pin it as docker://IMAGE@sha256:DIGEST.",
          });
        }
        continue;
      }
      const sep = uses.lastIndexOf("@");
      const ref = sep === -1 ? "" : uses.slice(sep + 1);
      if (/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(ref)) continue;
      const slug = sep === -1 ? uses : uses.slice(0, sep);
      const [owner = "", repo = ""] = slug.split("/");
      const firstParty = owner.toLowerCase() === "actions" || owner.toLowerCase() === "github";
      report({
        ...at(node),
        severity: firstParty ? "medium" : "high",
        message: ref === "" ? `${uses} has no ref` : `${slug} is pinned to the mutable ref ${ref}`,
        help: `Run \`gh api repos/${owner}/${repo}/commits/${ref || "HEAD"} --jq .sha\` and write \`uses: ${slug}@<sha> # ${ref}\`.`,
      });
    }
  },
};

export const unpinnedImages: Rule = {
  id: "unpinned-images",
  severities: ["medium", "low"],
  summary: "Job container or service image without a tag or digest",
  docs: `\`container:\` and \`services:\` images run with the job's token and secrets. An image without a
tag, or tagged \`latest\`, runs whatever was pushed last. Pin a tag at least, and a digest for
anything that matters:

    container:
      image: node:22-bookworm@sha256:<digest>

Get the digest with: docker buildx imagetools inspect IMAGE:TAG --format '{{json .Manifest.Digest}}'
--strict also reports tagged images without a digest.`,
  check(m, report, strict) {
    const images: YScalar[] = [];
    // A Docker action's own image: runs.image: docker://alpine:latest.
    const actionImage = scalarAt(mapAt(m.root, "runs"), "image");
    if (m.kind === "action" && actionImage && (text(actionImage) ?? "").startsWith("docker://")) {
      images.push(actionImage);
    }
    for (const job of m.jobs) {
      const container = entry(job.node, "container")?.value;
      if (isScalar(container)) images.push(container);
      const image = scalarAt(mapAt(job.node, "container"), "image");
      if (image) images.push(image);
      for (const svc of mapAt(job.node, "services")?.items ?? []) {
        const img = isMap(svc.value) ? scalarAt(svc.value, "image") : undefined;
        if (img) images.push(img);
      }
    }
    for (const node of images) {
      const image = (text(node) ?? "").replace(/^docker:\/\//, "");
      if (image === "" || image.includes("${{") || image.includes("@sha256:")) continue;
      const name = image.slice(image.lastIndexOf("/") + 1);
      const tag = name.includes(":") ? name.slice(name.indexOf(":") + 1) : "";
      const floating = tag === "" || tag === "latest";
      if (!floating && !strict) continue;
      report({
        ...at(node),
        severity: floating ? "medium" : "low",
        message: floating
          ? `Image ${image} floats: ${tag === "" ? "no tag" : "tagged latest"}`
          : `Image ${image} is not pinned by digest`,
        help: `Pin it: docker buildx imagetools inspect ${floating ? `${image.replace(/:latest$/, "")}:<tag>` : image} --format '{{json .Manifest.Digest}}', then write ${image.replace(/:latest$/, "")}${floating ? ":<tag>" : ""}@sha256:<digest>.`,
      });
    }
  },
};
