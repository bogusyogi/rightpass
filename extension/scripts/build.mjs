// After `tsc -p tsconfig.build.json`: puts the manifest and the popup page beside the compiled scripts in dist/, and
// refuses a dist that would not load. Node built-ins only. The extension is the contents of dist/ and nothing else.
import { copyFileSync, existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "dist");

copyFileSync(join(root, "manifest.json"), join(dist, "manifest.json"));
copyFileSync(join(root, "src", "popup.html"), join(dist, "popup.html"));
copyFileSync(join(root, "src", "popup.css"), join(dist, "popup.css"));

const manifest = JSON.parse(readFileSync(join(dist, "manifest.json"), "utf8"));
const referenced = [
  manifest.background.service_worker,
  ...manifest.background.scripts,
  ...manifest.content_scripts.flatMap((entry) => entry.js),
  manifest.action.default_popup,
  "popup.js",
  "popup.css",
];
const missing = referenced.filter((file) => !existsSync(join(dist, file)));
if (missing.length > 0) {
  console.error(`dist is missing: ${missing.join(", ")}`);
  process.exit(1);
}

// A content script is a classic script: an import or an export would stop it loading.
for (const entry of manifest.content_scripts) {
  for (const file of entry.js) {
    const text = readFileSync(join(dist, file), "utf8");
    if (/^\s*(import|export)\s/m.test(text)) {
      console.error(`${file} is a content script and must not contain import or export`);
      process.exit(1);
    }
  }
}
console.log("extension build ok");
