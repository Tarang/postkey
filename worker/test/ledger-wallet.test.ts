import { env as baseEnv } from "cloudflare:test";
import { afterEach, expect, it, vi } from "vitest";
import artifact from "../../contracts/abi/postkey-contracts.v2.json" with { type: "json" };
import { decodeDeterministicCbor } from "../src/crypto/cbor.js";
import { base64UrlToBytes, bytesToHex, hexToBytes, keccak256 } from "../src/crypto/encoding.js";
import { ENTRYPOINT_V07_ADDRESS } from "../src/crypto/evm-tx.js";
import { openApprovalEnvelope } from "../src/crypto/pq.js";
import { ledgerConfiguration, smartFactoryVersion } from "../src/providers/ledger.js";
import type { Env, SealedApprovalEnvelope } from "../src/types.js";
import {
  createTestDevice, createTestWorkerEnv, mintStaticToken, pairTestDevice, signedDeviceFetch, workerFetch,
} from "./helpers.js";

afterEach(() => vi.unstubAllGlobals());

const factory = "0x" + "33".repeat(20);
const usdc = "0x036cbd53842c5426634e7929541ec2318f3dcf7e";
const recipient = "0x" + "99".repeat(20);
const word = (value: string | number | bigint) => BigInt(value).toString(16).padStart(64, "0");
const digest = (hex: string) => bytesToHex(keccak256(hexToBytes("0x" + hex)));

function createLedgerDevice() {
  const device = createTestDevice("smart_account");
  device.factory_address = factory;
  // Independently reproduce the factory salt and CREATE2 address using its compiled artifact.
  const params = bytesToHex(device.pocket_pub_key.slice(1)) + word(device.backup_owner!) + word(device.recovery_delay!);
  const salt = digest(params + word(device.account_salt!));
  const code = artifact.contracts.PostkeySmartAccount.creationCode.slice(2);
  const init = digest(code + word(ENTRYPOINT_V07_ADDRESS) + params);
  device.pocket_address = "0x" + digest("ff" + factory.slice(2) + salt + init).slice(-40);
  return device;
}

async function setup() {
  const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
  const device = createLedgerDevice();
  await pairTestDevice(env, bootstrap, device);
  const { token } = await mintStaticToken(env, device);

  const chain = {
    id: "0x14a34", code: "0x6000", expiry: Math.floor(Date.now() / 1000) + 3600, nonce: 7,
    token: usdc, frozen: 0, remainingGas: 30_000_000_000_000_000n, spent: 400_000_000,
    owner: bytesToHex(device.pocket_pub_key.slice(1)), recoveryOwner: device.backup_owner!,
    badPolicy: false, badNonce: false, version: 2,
  };
  const rpc = vi.fn(async (_url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body));
    const reply = (result: unknown) => Response.json({ id: req.id, jsonrpc: "2.0", result });
    switch (req.method) {
      case "eth_chainId": return reply(chain.id);
      case "eth_blockNumber": return reply("0x13");
      case "eth_gasPrice": return reply("0x123");
      case "eth_getBlockByNumber": return reply({ baseFeePerGas: "0x123" });
      case "eth_getCode": return reply(req.params[0] === device.pocket_address ? chain.code : "0x");
      case "eth_call": {
        const [{ to, data }, block] = req.params;
        if (to === ENTRYPOINT_V07_ADDRESS && data === "0x35567e1a" + word(device.pocket_address) + word(0)) {
          return reply(chain.badNonce ? "0x" : "0x" + word(chain.nonce));
        }
        if (block !== "0x13" || to !== device.pocket_address) return reply("0x");
        const fields: Record<string, string> = {
          "0xbc68c676": word(chain.version), "0x94430fa5": word(ENTRYPOINT_V07_ADDRESS),
          "0x1c54664f": chain.owner.slice(0, 64), "0xc8350c5e": chain.owner.slice(64),
          "0x8583c7c0": word(chain.recoveryOwner), "0x054f7d9c": word(chain.frozen),
          "0xd0e845e3": chain.badPolicy ? "00" :
            [chain.token, 100_000_000, 500_000_000, chain.expiry, chain.spent, 3].map(word).join(""),
          "0x7a4cc745": word(chain.remainingGas),
        };
        return reply("0x" + fields[data]);
      }
      default: throw Error("Unexpected RPC request");
    }
  });
  vi.stubGlobal("fetch", rpc);
  let requestId = 0;
  const post = (path: string, body: object) => workerFetch(env, path, {
    method: "POST",
    headers: { authorization: "Bearer " + token, "content-type": "application/json", "idempotency-key": "ledger-" + ++requestId },
    body: JSON.stringify(body),
  });
  const quote = (override: object = {}) => post("/v1/quotes", {
    action: "transfer", chain: "base-sepolia", token: "USDC", amount: "100", recipient, ...override,
  });
  return { env, bootstrap, device, quote, post, rpc, chain };
}

async function fails(request: Promise<Response>, code: string) {
  const res = await request;
  expect(res.ok).toBe(false);
  expect(await res.json()).toMatchObject({ error: { code } });
}

it("requires distinct factory pins and an explicit supported chain for Ledger accounts", () => {
  const env = baseEnv as Env;
  expect(ledgerConfiguration(env)).toMatchObject({ factory, usdc, chain: { chain_id: 84532 } });
  expect(smartFactoryVersion(env, env.POSTKEY_ACCOUNT_FACTORY_ADDRESS)).toBe(1);
  expect(smartFactoryVersion(env, factory)).toBe(2);
  expect(() => smartFactoryVersion(env, recipient)).toThrow(/factory/);
  for (const override of [
    { POSTKEY_ACCOUNT_FACTORY_ADDRESS: factory }, { POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS: "" },
    { POSTKEY_LEDGER_CHAIN_ID: "" }, { POSTKEY_LEDGER_CHAIN_ID: "137" },
  ]) expect(() => ledgerConfiguration({ ...env, ...override })).toThrow();
  const code = artifact.contracts.PostkeySmartAccount;
  expect("0x" + digest(code.creationCode.slice(2))).toBe(code.creationCodeHash.toLowerCase());
});

it("only quotes the configured network's native USDC, before querying providers", async () => {
  const { quote, rpc } = await setup();
  await fails(quote({ chain: "base" }), "LEDGER_WRONG_NETWORK");
  await fails(quote({ action: "swap" }), "LEDGER_TRANSFER_ONLY");
  await fails(quote({ token: "ETH" }), "LEDGER_USDC_ONLY");
  await fails(quote({ token: "USDT" }), "LEDGER_USDC_ONLY");
  expect(rpc).not.toHaveBeenCalled();
});

it("uses v2 bytecode when the configured factory is v2", async () => {
  const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
  const device = createTestDevice("smart_account");
  device.factory_address = factory;
  await expect(pairTestDevice(env, bootstrap, device)).rejects.toThrow(/SMART_ACCOUNT_ADDRESS_MISMATCH/);
});

it("distinguishes unavailable, undeployed, mismatched and suspended accounts", async () => {
  const { quote, chain, rpc } = await setup();
  chain.id = "0x1";
  await fails(quote(), "LEDGER_NETWORK_UNVERIFIED");
  expect(rpc.mock.calls.map(([, init]) => JSON.parse(String(init.body)).method)).not.toContain("eth_getCode");
  chain.id = "0x14a34";
  chain.code = "0x";
  await fails(quote(), "LEDGER_NOT_DEPLOYED");
  chain.code = "0x6000";
  chain.version = 1;
  await fails(quote(), "LEDGER_ACCOUNT_MISMATCH");
  chain.version = 2;
  chain.frozen = 1;
  await fails(quote(), "LEDGER_FROZEN");
  chain.frozen = 0;
  chain.owner = "0".repeat(128);
  await fails(quote(), "LEDGER_OWNER_CHANGED");
});

it("blocks missing or stale policy, noncanonical token and exhausted limits", async () => {
  const { quote, chain } = await setup();
  chain.badPolicy = true;
  await fails(quote(), "LEDGER_CHECK_UNAVAILABLE");
  chain.badPolicy = false;
  chain.token = "0x" + "00".repeat(20);
  await fails(quote(), "LEDGER_POLICY_INACTIVE");
  chain.token = recipient;
  await fails(quote(), "LEDGER_TOKEN_MISMATCH");
  chain.token = usdc;
  await fails(quote({ amount: "100.000001" }), "LEDGER_PAYMENT_LIMIT");
  chain.spent++;
  await fails(quote(), "LEDGER_ROLLING_LIMIT");
  chain.spent--;
  chain.remainingGas = 1n;
  await fails(quote(), "LEDGER_GAS_LIMIT");
  chain.expiry = 1;
  await fails(quote(), "LEDGER_POLICY_EXPIRED");
});

it("requires a new quote if a Ledger change moved the EntryPoint nonce", async () => {
  const { quote, post, chain } = await setup();
  const quoteId = (await (await quote()).json<{ quote_id: string }>()).quote_id;
  chain.badNonce = true;
  await fails(post("/v1/approvals", { quote_id: quoteId }), "LEDGER_CHECK_UNAVAILABLE");
  chain.badNonce = false;
  chain.nonce++;
  await fails(post("/v1/approvals", { quote_id: quoteId }), "LEDGER_NONCE_CHANGED");
});

it("preserves the iPhone approval fields on refresh and stops when the wallet changes", async () => {
  const { env, device, quote, post, chain } = await setup();
  const { quote_id } = await (await quote()).json<{ quote_id: string }>();
  const request = await post("/v1/approvals", { quote_id, reason: "Test Ledger payment" });
  const { approval_id } = await request.json<{ approval_id: string }>();
  const path = "/v1/device/approvals/" + approval_id + "/requote";
  const refresh = () => signedDeviceFetch(env, device, "POST", path, {});
  const result = await refresh();
  expect(await result.json()).toMatchObject({
    approval_id, quote_id, stated_reason: "Test Ledger payment",
    client_id: expect.any(String), client_name: expect.any(String),
    reserved_nonce: chain.nonce, sealed_envelope: expect.any(Object),
  });
  chain.nonce++;
  await fails(refresh(), "LEDGER_NONCE_CHANGED");
});

it("sends the exact v2 payment for iPhone approval and reconciles by UserOperation hash", async () => {
  const { env, bootstrap, device, quote, post, chain } = await setup();
  chain.expiry = Math.floor(Date.now() / 1000) + 45;
  const quoted = await quote();
  expect(quoted.status).toBe(201);
  const q = await quoted.json<{ quote_id: string; expires_at: number; expires_in: number }>();
  expect(q.expires_at).toBe(chain.expiry);
  expect(q.expires_in).toBeLessThanOrEqual(45);
  const request = await post("/v1/approvals", { quote_id: q.quote_id });
  expect(request.status).toBe(201);
  const approval = await request.json<{ approval_id: string; expires_at: number }>();
  expect(approval.expires_at).toBe(chain.expiry);
  const inbox = await (await signedDeviceFetch(env, device, "GET", "/v1/device/inbox"))
    .json<{ pending_approvals: Array<{ sealed_envelope: SealedApprovalEnvelope }> }>();
  const clear = await openApprovalEnvelope({
    envelope: inbox.pending_approvals[0]!.sealed_envelope, chain_id: 84532, recipientKeys: device.kemKeys,
    workerPubKeys: {
      ed25519PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_ED25519_PUBLIC_KEY),
      mldsa65PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY),
    },
  });
  const decoded = decodeDeterministicCbor(clear) as { tx_kind: string; unsigned_tx_bytes_hex: string };
  expect(decoded.tx_kind).toBe("erc4337_v07");
  const operation = JSON.parse(new TextDecoder().decode(hexToBytes(decoded.unsigned_tx_bytes_hex)));
  expect(operation).toMatchObject({
    nonce: "7", sender: device.pocket_address, chain_id: 84532, entry_point: ENTRYPOINT_V07_ADDRESS,
    init_code_hex: "0x", paymaster_and_data_hex: "0x", signature_hex: "0x", pre_verification_gas: "60000",
    account_gas_limits_hex: "0x" + word((350000n << 128n) + 300000n),
    call_data_hex: "0xb61d27f6" + word(usdc) + word(0) + word(96) + word(68) +
      "a9059cbb" + word(recipient) + word(100_000_000) + "00".repeat(28),
  });
  const report = (path: string, body: object) => signedDeviceFetch(
    env, device, "POST", "/v1/device/approvals/" + approval.approval_id + "/" + path, body
  );
  const hash = "0x" + "af".repeat(32);
  const submitted = await report("decision", { decision: "submitted", tx_hash: hash, nonce: 7 });
  const status = await submitted.json();
  expect(status).toMatchObject({ state: "SUBMITTED", user_op_hash: hash });
  expect(status).not.toHaveProperty("explorer_url");
  const mcp = await post("/mcp", {
    id: 1, jsonrpc: "2.0", method: "tools/call",
    params: { name: "wallet_status", arguments: { approval_id: approval.approval_id } },
  });
  const { result } = await mcp.json<{ result: { content: [{ text: string }] } }>();
  expect(result.content[0].text).toContain("User operation hash: " + hash);
  expect(result.content[0].text).not.toContain("Tx hash:");
  for (const [state, confirmations] of [["CONFIRMED", 1], ["FINALIZED", 5]]) {
    const res = await report("reconcile", { state, tx_hash: hash, block_number: 12345, confirmations });
    expect(await res.json()).toMatchObject({ state, tx_hash: hash });
  }
});
