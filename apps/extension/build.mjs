// Copies the static files next to the compiled scripts. No bundler, no
// runtime dependencies: everything the extension runs is in this folder.
import { cpSync, mkdirSync } from "node:fs";
mkdirSync("dist", { recursive: true });
cpSync("static", "dist", { recursive: true });
console.log("extension built in apps/extension/dist");
