import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(__dirname, "..", "dist");

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

for (const entry of fs.readdirSync(__dirname, { withFileTypes: true })) {
  if (entry.name === "build.mjs") continue;
  fs.cpSync(path.join(__dirname, entry.name), path.join(outDir, entry.name), { recursive: true });
}

for (const rel of ["index.html", "main.js", "style.css", "kit/veklom-ecosystem-kit.js", "kit/veklom-ecosystem-kit.css"]) {
  if (!fs.existsSync(path.join(outDir, rel))) throw new Error(`Missing output: ${rel}`);
}
console.log(`Built vgs-004-standard static landing cleanly -> ${outDir}`);
