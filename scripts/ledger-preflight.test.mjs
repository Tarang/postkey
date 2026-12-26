import assert from "node:assert/strict";
import test from "node:test";
import { addressWord, chainConfig, factoryRuntime, preflight, readOnlyRpc } from "./ledger-preflight.mjs";

const chain = chainConfig("84532");
const word = value => "0x" + value.toString(16).padStart(64, "0");
const factory = "0x" + "ab".repeat(20);
const build = { factoryRuntime: "0x6099", creationCodeHash: word(435) };

function fixture({ id = "0x14a34", support = [chain.entryPoint], decimals = 6, p256 = 1, entry = chain.entryPoint } = {}) {
  return {
    chain, factory, build,
    bundler: async method => {
      if (method === "eth_chainId") return id;
      assert.equal(method, "eth_supportedEntryPoints");
      return support;
    },
    rpc: async (method, params) => {
      if (method === "eth_chainId") return "0x14a34";
      if (method === "eth_blockNumber") return "0xa";
      assert.equal(params[1], "0xa", "Snapshot reads must use one block");
      if (method === "eth_getCode") return params[0] === factory ? build.factoryRuntime : "0x60";
      assert.equal(method, "eth_call");
      const { to, data } = params[0];
      if (to === factory) return data === "0x94430fa5" ? "0x" + addressWord(entry) : build.creationCodeHash;
      if (to === chain.usdc) return word(decimals);
      if (to === chain.entryPoint) return word(0);
      assert.equal(to, "0x0000000000000000000000000000000000000100");
      assert.equal(data.length, 2 + 5 * 64);
      return word(p256);
    },
  };
}

test("matches each supported chain to the bundled USDC and EntryPoint", () => {
  for (const id of ["84532", "421614", "8453", "42161"]) {
    assert.equal(chainConfig(id).id, Number(id));
  }
  assert.throws(() => chainConfig("137"), /Choose Base/);
});

test("checks both services, rejects incorrect network state and reads a single block", async () => {
  assert.match(await preflight(fixture()), /factory verified/);
  assert.match(await preflight({ ...fixture(), build: null }), /Factory not checked/);
  await assert.rejects(preflight(fixture({ id: "0x1" })), /Bundler chain ID/);
  await assert.rejects(preflight(fixture({ support: [] })), /does not list/);
  await assert.rejects(preflight(fixture({ decimals: 18 })), /six decimals/);
  await assert.rejects(preflight(fixture({ p256: 0 })), /reference signature/);
  await assert.rejects(preflight(fixture({ entry: factory })), /Factory EntryPoint/);
});

test("fills only the factory EntryPoint immutable fields", () => {
  const object = "0x60" + "00".repeat(32) + "09" + "00".repeat(32) + "00";
  const immutableReferences = { 7: [{ start: 1, length: 32 }, { start: 34, length: 32 }] };
  const ep = addressWord(chain.entryPoint);
  assert.equal(factoryRuntime({ object, immutableReferences }), "0x60" + ep + "09" + ep + "00");
  assert.throws(() => factoryRuntime({ object, immutableReferences: {} }), /immutable/);
  assert.throws(() => factoryRuntime({ object, immutableReferences: { 7: [{ start: 0, length: 32 }] } }), /offset/);
});

test("release gate accepts HTTPS reads only", async () => {
  assert.throws(() => readOnlyRpc("http://example.test", "RPC"), /HTTPS/);
  const request = readOnlyRpc("https://example.test", "RPC");
  await assert.rejects(request("eth_sendTransaction"), /only reads/);
});
