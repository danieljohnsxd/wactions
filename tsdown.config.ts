import { defineConfig } from "tsdown";

// Everything (yaml, @actions/*) is a devDependency and bundled in, so the
// published package has zero runtime dependencies: `npx wactions` fetches one
// tarball and runs no install scripts. The bundle also inlines the workflow
// schema JSON, which @actions/workflow-parser imports without attributes and
// so cannot load unbundled in Node.
export default defineConfig({
  entry: { index: "src/index.ts", cli: "src/cli.ts" },
  platform: "node",
  target: "node22",
  fixedExtension: false,
  minify: true,
  dts: true,
  exports: true,
  publint: true,
});
