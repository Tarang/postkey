import { env as baseEnv } from "cloudflare:test";
import { afterEach, expect, it, vi } from "vitest";
import { EvmRpcClient } from "../src/providers/rpc.js";
import { resolveCanonicalToken, resolveChain } from "../src/registry.js";
import { buildPortfolioPayload, buildQuoteAndPersist } from "../src/routes/agent.js";
import type { Env } from "../src/types.js";
import { createTestDevice, createTestWorkerEnv, mintStaticToken, pairTestDevice, workerFetch } from "./helpers.js";

afterEach(() => vi.unstubAllGlobals());

const word = (amount: bigint) => "0x" + amount.toString(16).padStart(64, "0");
const result = (value: unknown) => Response.json({ jsonrpc: "2.0", id: 1, result: value });
const address = "0x1111111111111111111111111111111111111111";
const rpcURL = "https://rpc.test";

async function connected() {
  const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
  const device = createTestDevice();
  await pairTestDevice(env, bootstrap, device);
  const { token } = await mintStaticToken(env, device, ["portfolio:read"]);
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" };
  return {
    env,
    address: device.pocket_address.toLowerCase(),
    async rest(chain = "base") {
      const resp = await workerFetch(env, "/v1/portfolio?chain=" + chain, { headers });
      expect(resp.status).toBe(200);
      return resp.json();
    },
    async mcp(chain?: string) {
      const resp = await workerFetch(env, "/mcp", {
        method: "POST", headers,
        body: JSON.stringify({
          jsonrpc: "2.0", id: 1, method: "tools/call",
          params: { name: "wallet_portfolio", arguments: { chain } },
        }),
      });
      expect(resp.status).toBe(200);
      const { result } = await resp.json<{
        result: { content: [{ text: string }]; structuredContent: unknown; isError?: boolean };
      }>();
      return result;
    },
  };
}

it("does not invent zero balances before a wallet is connected", async () => {
  const { env } = createTestWorkerEnv(baseEnv as Env);
  const outbound = vi.fn();
  vi.stubGlobal("fetch", outbound);
  expect(await buildPortfolioPayload(env)).toMatchObject({
    status: "unpaired", pocket_address: null, chains: [],
  });
  expect(outbound).not.toHaveBeenCalled();
});

it("requires actual uint256 quantities and ABI words, including for zero", async () => {
  for (const invalid of [undefined, null, false, 0, "", "0x", "0", "-1", "0xgg", "0x" + "1".repeat(65)]) {
    const rpc = new EvmRpcClient({ fetchImpl: async () => result(invalid) });
    await expect(rpc.getNativeBalance(rpcURL, address)).rejects.toThrow();
    await expect(rpc.getErc20Balance(rpcURL, address, address)).rejects.toThrow();
  }
  const native = new EvmRpcClient({ fetchImpl: async () => result("0x0") });
  expect(await native.getNativeBalance(rpcURL, address)).toBe(0n);
  await expect(native.getErc20Balance(rpcURL, address, address)).rejects.toThrow();
  const token = new EvmRpcClient({ fetchImpl: async () => result(word(0n)) });
  expect(await token.getErc20Balance(rpcURL, address, address)).toBe(0n);
  await expect(token.getNativeBalance(rpcURL, address)).rejects.toThrow();
});

it("keeps known ERC-20 balances when native and other token reads fail, including in MCP text", async () => {
  const client = await connected();
  const usdc = resolveCanonicalToken(8453, "USDC").contract;
  const bridged = resolveCanonicalToken(8453, "USDC.e").contract;
  vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
    const { method, params } = JSON.parse(String(init.body));
    if (method === "eth_getBalance") return new Response(null, { status: 503 });
    if (params[0].to === usdc) return result(word(12_500_000n));
    if (params[0].to === bridged) return result(word(0n));
    return result("0x");
  });
  const rest = await client.rest();
  expect(rest).toMatchObject({
    status: "partial", coverage: "listed_assets_only",
    chains: [{
      status: "partial", warnings: ["INSPECT_PROVIDER_UNAVAILABLE"],
      native: { available: false, balance: "unavailable", balance_atomic: "unavailable" },
      tokens: [
        { symbol: "USDC", available: true, balance: "12.50", balance_atomic: "12500000" },
        { symbol: "USDC.e", available: true, balance: "0.00", balance_atomic: "0" },
        { symbol: "USDT", available: false, balance: "unavailable", balance_atomic: "unavailable" },
      ],
    }],
  });
  const mcp = await client.mcp("base");
  expect(mcp.structuredContent).toEqual(rest);
  expect(mcp.content[0].text).toContain("ETH unavailable");
  expect(mcp.content[0].text).toContain("12.50 USDC");
  expect(mcp.content[0].text).toContain("USDT unavailable");
  expect(mcp.content[0].text).toContain("Solana");
});

it("reports provider downtime without a fake amount, price, or raw provider message", async () => {
  const client = await connected();
  vi.stubGlobal("fetch", async () => {
    throw new Error("private provider message");
  });
  const mcp = await client.mcp("base");
  expect(mcp.structuredContent).toMatchObject({
    status: "unavailable",
    chains: [{ status: "unavailable", native: { balance: "unavailable" } }],
  });
  expect(JSON.stringify(mcp)).not.toMatch(/"balance(_atomic)?":"0|usd_estimate|private provider message/);
  expect(mcp.content[0].text).not.toContain("0 ETH");
});

it("preserves tiny balances in MCP text and keeps the CLI dust count separate", async () => {
  const client = await connected();
  vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
    const { method } = JSON.parse(String(init.body));
    return result(method === "eth_getBalance" ? "0x1" : word(1n));
  });
  const mcp = await client.mcp("base-sepolia");
  expect(mcp.structuredContent).toMatchObject({
    status: "available",
    chains: [{
      native: { balance_atomic: "1", balance: "0.000000000000000001" },
      is_testnet: true, tokens: [], dust_token_count: 2,
      dust_tokens: [{ symbol: "USDC", balance: "0.000001" }, { symbol: "USDT", balance: "0.000001" }],
    }],
  });
  expect(mcp.content[0].text).toContain("0.000000000000000001 ETH");
  expect(mcp.content[0].text).toContain("0.000001 USDC");
  expect(mcp.content[0].text).toContain("test network");
});

it("checks Polygon USDT once at the connected address only when explicitly selected", async () => {
  const client = await connected();
  const calls: { url: string; method: string; params: unknown[] }[] = [];
  // Unlike an arrow mock, the Workers fetch implementation rejects an
  // unrelated receiver. This must also work with the default RPC client.
  vi.stubGlobal("fetch", async function (this: unknown, url: string, init: RequestInit) {
    if (this !== undefined && this !== globalThis) throw new TypeError("Illegal invocation");
    const { method, params } = JSON.parse(String(init.body));
    calls.push({ url, method, params });
    if (method === "eth_chainId") return result("0x89");
    return result(method === "eth_getBalance" ? "0x1" : word(1n));
  });
  const defaults = await client.mcp();
  expect(defaults.content[0].text).toContain("Request Polygon separately");
  expect(defaults.structuredContent).toMatchObject({
    chains: [{ chain: "base-sepolia" }, { chain: "arbitrum-sepolia" }, { chain: "base" }, { chain: "arbitrum" }],
  });
  expect(calls.some(c => c.url.includes("polygon") || c.method === "eth_chainId")).toBe(false);
  calls.length = 0;
  const mcp = await client.mcp("polygon");
  const url = "https://polygon.drpc.org";
  const to = "0xc2132D05D31c914a87C6611C10748AEb04B58e8F";
  const data = "0x70a08231" + client.address.slice(2).padStart(64, "0");
  expect(calls).toEqual([
    { url, method: "eth_chainId", params: [] },
    { url, method: "eth_getBalance", params: [client.address, "latest"] },
    { url, method: "eth_call", params: [{ to, data }, "latest"] },
  ]);
  expect(mcp.structuredContent).toMatchObject({
    status: "available", pocket_address: client.address,
    chains: [{
      chain_id: 137, chain: "polygon", read_only: true,
      native: { symbol: "POL", balance_atomic: "1" },
      tokens: [{ symbol: "USDT0", decimals: 6, balance: "0.000001", balance_atomic: "1" }],
    }],
  });
  expect(mcp.content[0].text).toContain(client.address);
  expect(mcp.content[0].text).toContain("0.000001 USDT0");
  expect(mcp.content[0].text).toContain("0.000000000000000001 POL");
  expect(await client.rest("137")).toEqual(mcp.structuredContent);
});

it("stops before sending an address when the provider cannot confirm Polygon", async () => {
  const client = await connected();
  for (const chainId of ["0x1", null, 137]) {
    const rpc = vi.fn(async () => result(chainId));
    vi.stubGlobal("fetch", rpc);
    const failed = await client.mcp("137");
    expect(rpc).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(rpc.mock.calls)).not.toContain(client.address.slice(2));
    expect(failed.structuredContent).toMatchObject({
      status: "unavailable", chains: [{
        warnings: ["NETWORK_UNVERIFIED"], native: { balance: "unavailable" },
        tokens: [{ symbol: "USDT0", balance: "unavailable" }],
      }],
    });
    expect(failed.content[0].text).toContain("Couldn’t verify the Polygon network");
  }
});

it("keeps Polygon balances independent and Polygon out of spending and quoting", async () => {
  const client = await connected();
  const rpc = vi.fn(async (_url: string, init: RequestInit) => {
    const { method } = JSON.parse(String(init.body));
    if (method === "eth_chainId") return result("0x89");
    return result(method === "eth_getBalance" ? "0x0" : "0x");
  });
  vi.stubGlobal("fetch", rpc);
  expect(await client.rest("polygon")).toMatchObject({
    status: "partial", chains: [{
      native: { balance: "0", available: true },
      tokens: [{ symbol: "USDT0", balance: "unavailable", available: false }],
    }],
  });
  rpc.mockClear();
  expect(() => resolveChain("137")).toThrow("Unsupported chain");
  await expect(buildQuoteAndPersist(client.env, {
    clientId: "test", idempotencyKey: "polygon-test",
    body: { action: "transfer", chain: "polygon", token: "USDT0", amount: "1", recipient: address },
  })).rejects.toMatchObject({ code: "UNSUPPORTED_OPERATION" });
  expect(rpc).not.toHaveBeenCalled();
});
