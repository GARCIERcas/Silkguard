// Build a fresh unpacked release directory without development permissions.
import { cp, mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
if (!process.argv[2]) throw Error("Specify a new output directory");
const out = resolve(process.argv[2]);
await mkdir(out);
const manifest = JSON.parse(await readFile(join(root, "manifest.json"), "utf8"));
manifest.permissions = manifest.permissions.filter(p => p !== "declarativeNetRequestFeedback");
await writeFile(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
for (const name of ["background.js", "popup.html", "blocked.html", "src", "fonts", "icons", "rules", "vendor", "engine"]) {
  await cp(join(root, name), join(out, name), { recursive: true, filter: path => !path.endsWith(".rs") });
}
await mkdir(join(out, "native"));
await cp(join(root, "native/README.md"), join(out, "native/README.md"));
