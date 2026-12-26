// Opt-in interoperability check. Requires the linked Postkey.xcodeproj and built widget.
// Run: node scripts/test-ios-worker.mjs <iOS simulator UDID>
import { spawn, execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { generateKeyPairSync, X509Certificate } from "node:crypto";

const simulator = process.argv[2];
if (!/^[a-f0-9-]{36}$/i.test(simulator ?? "")) {
  throw new Error("Pass the UDID of a disposable iOS simulator.");
}
const worker = fileURLToPath(new URL("../worker/", import.meta.url));
const root = fileURLToPath(new URL("../", import.meta.url));
const require = createRequire(join(worker, "package.json"));
// Use the same local workerd runtime as the project's Wrangler installation.
const { Miniflare, Response, convertV4MiniflareOptions } = createRequire(require.resolve("wrangler"))("miniflare");
const { build } = require("esbuild");
execFileSync("pnpm", ["run", "-s", "build:admin"], { cwd: worker });
const { generateBootstrapBundle } = await import("../worker/dist/postkey-admin.mjs");
const setup = generateBootstrapBundle("postkey-simulator");
const { outputFiles } = await build({
  absWorkingDir: worker, entryPoints: ["src/index.ts"], bundle: true, write: false,
  external: ["cloudflare:*", "node:*"], format: "esm", target: "esnext",
});
const clientId = "https://cursor.com/oauth/mcp-client.json";
const { privateKey: httpsKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" },
});
const httpsCert = execFileSync("openssl", [
  "req", "-new", "-x509", "-key", "/dev/stdin", "-days", "1", "-sha256", "-subj", "/CN=127.0.0.1",
  "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "extendedKeyUsage=serverAuth",
], { input: httpsKey, encoding: "utf8" });
const server = new Miniflare(convertV4MiniflareOptions({
  host: "127.0.0.1", https: true, httpsKey, httpsCert, cf: false, modules: true, script: outputFiles[0].text,
  compatibilityDate: "2026-10-01",
  compatibilityFlags: ["nodejs_compat", "webcrypto_modern_algorithms", "fetch_redirect_error"],
  bindings: { ...setup.secrets, WORKER_ID: setup.worker_id, DCR_ENABLED: "false" },
  kvNamespaces: ["OAUTH_KV"],
  durableObjects: { WALLET_COORDINATOR: { className: "WalletCoordinatorDO", useSQLite: true } },
  // No network access. Model the metadata for Grok Bot's registered Cursor client.
  outboundService(request) {
    if (request.url !== clientId || request.method !== "GET") return new Response(null, { status: 403 });
    return Response.json({
      client_id: clientId, client_name: "Cursor",
      redirect_uris: ["https://www.cursor.com/bot/mcp/oauth/callback"],
    });
  },
}));
const scratch = mkdtempSync(join(tmpdir(), "postkey-local-"));
try {
  const { port } = await server.ready;
  // Only the simulator test host can contact the ephemeral loopback TLS server.
  // No system trust changes or edits to the app's production configuration.
  const plist = join(scratch, "Info.plist");
  copyFileSync(join(root, "apps/ios/Resources/Info.plist"), plist);
  execFileSync("plutil", ["-replace", "NSAppTransportSecurity.NSAllowsLocalNetworking", "-bool", "YES", plist]);
  const child = spawn("xcodebuild", [
    "test", "-scheme", "Postkey", "-destination", "platform=iOS Simulator,id=" + simulator,
    "-derivedDataPath", process.env.DERIVED_DATA || join(tmpdir(), "postkey-ios-worker"),
    "INFOPLIST_FILE=$(TEST_PLIST_$(PRODUCT_NAME))", "TEST_PLIST_Postkey=" + plist,
    "-parallel-testing-enabled", "NO", "-only-testing:PostkeyTests/WorkerJourneySmokeTests",
  ], {
    cwd: join(root, "apps/ios"),
    env: {
      ...process.env, TEST_RUNNER_POSTKEY_SMOKE_ORIGIN: "https://127.0.0.1:" + port,
      TEST_RUNNER_POSTKEY_SMOKE_CERT: new X509Certificate(httpsCert).raw.toString("base64"),
    },
    stdio: ["ignore", "pipe", "inherit"],
  });
  let output = "";
  child.stdout.on("data", chunk => { output += chunk; });
  const exit = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.on("close", resolve);
  });
  console.log(output.split("\n").filter(line => /Test Case|error:|TEST (FAILED|SUCCEEDED)|Executed [0-9]+ test/.test(line)).join("\n"));
  if (exit !== 0 || !/Test Case .*testConnectFromGrokBot.* passed/.test(output)) {
    throw new Error("The iOS/Worker journey did not complete.");
  }
} finally {
  await server.dispose();
  rmSync(scratch, { recursive: true });
}
