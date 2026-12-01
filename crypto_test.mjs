// Runs the crypto block of index.html under node; called by crypto_test.go.
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("index.html", import.meta.url), "utf8");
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
