// Runs the crypto block of a page (index.html by default) under node;
// called by main_test.go for both pages.
import { readFileSync } from "node:fs";

const html = readFileSync(new URL(process.argv[2] || "index.html", import.meta.url), "utf8");
const block = html.split("// crypto:begin")[1]?.split("// crypto:end")[0];
if (!block) {
	console.error("crypto block markers not found in index.html");
	process.exit(1);
}
const mod = await import("data:text/javascript," + encodeURIComponent(block + "\nexport { selfTest };"));
let failed = 0;
for (const r of await mod.selfTest()) {
	console.log((r.ok ? "ok   " : "FAIL ") + r.name);
	if (!r.ok) {
		failed++;
	}
}
process.exit(failed ? 1 : 0);
