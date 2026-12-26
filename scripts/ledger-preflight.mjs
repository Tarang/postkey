#!/usr/bin/env node
// Read-only release gate. This module never opens a wallet or submits a transaction.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const jsonFile = path => JSON.parse(readFileSync(join(root, path), "utf8"));
const entryPoint = "0x0000000071727de22e5e9d8baf0edac6f37da032";
const addressPattern = /^0x[0-9a-f]{40}$/i;
const codePattern = /^0x([0-9a-f]{2})+$/i;
const wordPattern = /^0x[0-9a-f]{64}$/i;
const readMethods = new Set(["eth_chainId", "eth_blockNumber", "eth_getCode", "eth_call", "eth_supportedEntryPoints"]);

export function check(ok, message) {
  if (!ok) throw new Error(message);
}

export function chainConfig(id) {
  check(["84532", "421614", "8453", "42161"].includes(id), "Choose Base or Arbitrum using POSTKEY_LEDGER_CHAIN_ID.");
  const registry = jsonFile("registry/tokens.v1.json");
  const chain = registry.chains.find(c => c.chain_id === Number(id));
  const tokens = registry.tokens.filter(t => t.chain_id === Number(id) && t.symbol === "USDC");
  check(chain?.entry_point_v07?.toLowerCase() === entryPoint, "Unexpected EntryPoint in the registry.");
  check(tokens.length === 1 && tokens[0].decimals === 6 && addressPattern.test(tokens[0].contract),
    "Expected one six-decimal USDC contract in the registry.");
  return { id: Number(id), name: chain.name, usdc: tokens[0].contract, entryPoint };
}

// Use the existing known-good vector from P256Verifier.sol. No phone key is needed.
export function positiveVector() {
  const source = readFileSync(join(root, "contracts/src/libraries/P256Verifier.sol"), "utf8");
  return ["HASH", "R", "S", "QX", "QY"].map(key => {
    const value = source.match(new RegExp(`constant PROBE_${key} = 0x([0-9a-f]{64});`, "i"))?.[1];
    check(value, "Missing P-256 reference vector.");
    return value;
  });
}

export function readOnlyRpc(endpoint, label) {
  const url = URL.parse(endpoint ?? "");
  check(url?.protocol === "https:" && !url.username && !url.password && !url.hash,
    `Configure an HTTPS URL for ${label}.`);
  let seq = 0;
  return async (method, params = []) => {
    check(readMethods.has(method), "The release gate only reads network state.");
    const id = ++seq;
    // Do not print URLs, provider payloads or errors, which can contain private API keys.
    let response;
    try {
      response = await fetch(url, {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(12_000),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method, params, id }),
      });
    } catch { throw new Error(`${label} ${method} failed to connect.`); }
    check(response.ok, `${label} ${method} returned HTTP ${response.status}.`);
    const payload = await response.json().catch(() => null);
    check(payload?.jsonrpc === "2.0" && payload.id === id && !payload.error && payload.result != null,
      `${label} ${method} did not return a valid result.`);
    return payload.result;
  };
}

export function foundryPath(name) {
  const bin = join(homedir(), ".foundry", "bin", name);
  return existsSync(bin) ? bin : name;
}

export function foundry(name, ...args) {
  return execFileSync(foundryPath(name), args, {
    cwd: join(root, "contracts"), encoding: "utf8", timeout: 120_000,
    env: { ...process.env, FOUNDRY_PROFILE: "default" },
  }).trim();
}

export const artifact = (name, file = name) => jsonFile(`contracts/out/${file}.sol/${name}.json`);
export const addressWord = address => address.slice(2).toLowerCase().padStart(64, "0");

// ENTRY_POINT is the factory's only immutable. Match every other byte including metadata.
export function factoryRuntime(bytecode) {
  const { object, immutableReferences } = bytecode;
  const groups = Object.values(immutableReferences ?? {});
  check(codePattern.test(object) && groups.length === 1 && groups[0].length > 0,
    "Expected the V2 factory with one EntryPoint immutable.");
  const bytes = Buffer.from(object.slice(2), "hex");
  for (const { start, length } of groups[0]) {
    check(length === 32 && Number.isInteger(start) && start >= 0 && start + 32 <= bytes.length &&
      bytes.subarray(start, start + 32).every(byte => byte === 0), "Invalid EntryPoint immutable offset.");
    bytes.write(addressWord(entryPoint), start, 32, "hex");
  }
  return "0x" + bytes.toString("hex");
}

export function releaseBuild() {
  foundry("forge", "build", "--offline", "--quiet");
  const factory = artifact("PostkeyAccountFactoryV2");
  const account = artifact("PostkeySmartAccountV2");
  const manifest = jsonFile("contracts/abi/postkey-contracts.v2.json");
  check(manifest.version === 2, "V2 contract manifest required.");
  for (const [name, output] of [["PostkeySmartAccount", account], ["PostkeyAccountFactory", factory]]) {
    const code = output.bytecode.object;
    const pin = manifest.contracts[name];
    check(pin?.contractName === name + "V2" && codePattern.test(code) && code === pin.creationCode &&
      foundry("cast", "keccak", code).toLowerCase() === pin.creationCodeHash.toLowerCase(),
      `Compiled ${name}V2 differs from the V2 manifest. Reconcile the build and public bytecode pin first.`);
  }
  return {
    creationCodeHash: manifest.contracts.PostkeySmartAccount.creationCodeHash.toLowerCase(),
    factoryRuntime: factoryRuntime(factory.deployedBytecode),
    factoryInit: factory.bytecode.object + addressWord(entryPoint),
  };
}

export async function preflight({ chain, rpc, bundler, factory, build }) {
  const checkChain = async (request, label) => {
    const value = await request("eth_chainId");
    check(typeof value === "string" && value.toLowerCase() === "0x" + chain.id.toString(16),
      `${label} chain ID does not match ${chain.name}.`);
  };
  await checkChain(rpc, "RPC");
  await checkChain(bundler, "Bundler");
  const supported = await bundler("eth_supportedEntryPoints");
  check(Array.isArray(supported) && supported.some(s => typeof s === "string" && s.toLowerCase() === entryPoint),
    "Bundler does not list EntryPoint v0.7.");
  const block = await rpc("eth_blockNumber");
  check(typeof block === "string" && /^0x[0-9a-f]+$/i.test(block) && BigInt(block) > 0n, "Missing RPC block number.");
  const code = address => rpc("eth_getCode", [address, block]);
  const call = (to, data) => rpc("eth_call", [{ to, data }, block]);
  check(codePattern.test(await code(entryPoint)), "EntryPoint has no code.");
  check(wordPattern.test(await call(entryPoint, "0x35567e1a" + "0".repeat(128))), "EntryPoint getNonce failed.");
  check(codePattern.test(await code(chain.usdc)), "USDC has no code.");
  check(await call(chain.usdc, "0x313ce567") === "0x" + "6".padStart(64, "0"), "USDC must have six decimals.");
  const p256 = await call("0x0000000000000000000000000000000000000100", "0x" + positiveVector().join(""));
  check(p256 === "0x" + "1".padStart(64, "0"), "Network did not verify the P-256 reference signature.");
  if (build) {
    check(addressPattern.test(factory) && BigInt(factory) !== 0n, "Set POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS to the deployed factory.");
    check((await code(factory)).toLowerCase() === build.factoryRuntime, "Deployed factory code differs from the pinned V2 build.");
    check((await call(factory, "0x94430fa5")).toLowerCase() === "0x" + addressWord(entryPoint), "Factory EntryPoint differs.");
    check((await call(factory, "0x08a1a807")).toLowerCase() === build.creationCodeHash, "Factory account creation hash differs.");
  }
  return `${chain.name} (${chain.id}), block ${BigInt(block)} • EntryPoint v0.7, bundler, USDC, P-256` +
    (build ? " and factory verified." : " verified. Factory not checked.");
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const args = process.argv.slice(2);
    check(!args.length || (args.length === 1 && args[0] === "--network-only"),
      "Usage: node scripts/ledger-preflight.mjs [--network-only]");
    const chain = chainConfig(process.env.POSTKEY_LEDGER_CHAIN_ID);
    const factory = process.env.POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS;
    const rpc = readOnlyRpc(process.env.POSTKEY_LEDGER_RPC_URL, "RPC");
    const bundler = readOnlyRpc(process.env.POSTKEY_LEDGER_BUNDLER_URL, "bundler");
    if (!args.length) check(addressPattern.test(factory) && BigInt(factory) !== 0n,
      "Set POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS or use --network-only before deployment.");
    console.log(await preflight({ chain, rpc, bundler, factory, build: args.length ? null : releaseBuild() }));
  } catch (error) {
    console.error("Preflight stopped.", error.message);
    process.exitCode = 1;
  }
}
