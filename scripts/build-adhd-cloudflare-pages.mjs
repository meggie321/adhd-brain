import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const output = resolve(root, "cloudflare-adhd/dist");
const html = await readFile(resolve(root, "index.html"), "utf8");
const worker = await readFile(resolve(root, "worker/index.js"), "utf8");
const embeddedHtmlResponse = `return new Response(request.method === "HEAD" ? null : env.APP_HTML, {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" },
    });`;

if (!worker.includes(embeddedHtmlResponse)) {
  throw new Error("Could not find the HTML fallback in worker/index.js");
}

const pagesWorker = worker.replace(embeddedHtmlResponse, "return env.ASSETS.fetch(request);");
await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
await writeFile(resolve(output, "index.html"), html, "utf8");
await writeFile(resolve(output, "_worker.js"), pagesWorker, "utf8");
await cp(resolve(root, "avatars"), resolve(output, "avatars"), { recursive: true });
console.log(`Built Cloudflare Pages app (${(Buffer.byteLength(html) / 1024).toFixed(0)} KiB HTML)`);
