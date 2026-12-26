// Exercises the deployed Worker routes without network access.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const worker = (await import("../worker.js")).default;
const installerBytes = await readFile(new URL("../install.sh", import.meta.url));
const installer = installerBytes.toString("utf8");

globalThis.fetch = async () => {
  throw new Error("bundled Worker routes must not fetch at request time");
};

let res = await worker.fetch(new Request("https://synapse.cosmaxis.com/install"));
assert.equal(res.status, 200);
assert.equal(res.headers.get("Content-Type"), "text/x-shellscript");
assert.equal(res.headers.get("Cache-Control"), "no-cache, no-store, must-revalidate");
assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
const installBody = Buffer.from(await res.arrayBuffer());
assert.equal(Buffer.compare(installBody, installerBytes), 0, "worker /install must match install.sh byte-for-byte");

res = await worker.fetch(new Request("https://synapse.cosmaxis.com/install.sh"));
assert.equal(res.status, 200);
assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
assert.equal(await res.text(), installer);

res = await worker.fetch(new Request("https://synapse.cosmaxis.com/install", { method: "HEAD" }));
assert.equal(res.status, 200);
assert.equal(res.headers.get("Content-Type"), "text/x-shellscript");
assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
assert.equal(await res.text(), "");

res = await worker.fetch(new Request("https://synapse.cosmaxis.com/install", { method: "POST" }));
assert.equal(res.status, 405);
assert.equal(res.headers.get("Allow"), "GET, HEAD");
assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");

res = await worker.fetch(new Request("https://synapse.cosmaxis.com/", { method: "PUT" }));
assert.equal(res.status, 405);
assert.equal(res.headers.get("Allow"), "GET, HEAD");
assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");

res = await worker.fetch(new Request("https://synapse.cosmaxis.com/"));
assert.equal(res.status, 200);
assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
const help = await res.text();
assert.match(help, /curl -fsSL https:\/\/synapse\.cosmaxis\.com\/install \| sh/);
assert.match(help, /Synapse latest/);
assert.match(help, /github\.com\/Cosmaxis\/synapse/);
assert.match(help, /\/install/);

res = await worker.fetch(new Request("https://synapse.cosmaxis.com/nope"));
assert.equal(res.status, 404);
assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
assert.equal(await res.text(), "Not found");

console.log("worker-check ok");
