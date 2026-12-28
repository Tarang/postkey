#!/usr/bin/env node
// Starts a fresh, isolated in-memory chain. Never accepts an RPC, key or deployment target.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import {
  addressWord, artifact, chainConfig, foundry, foundryPath, positiveVector, preflight, releaseBuild,
} from "./ledger-preflight.mjs";

const chain = chainConfig("84532");
const calldata = (signature, ...args) => foundry("cast", "calldata", signature, ...args.map(String));

async function localChain(run) {
  const server = spawn(foundryPath("anvil"), [
    "--host", "127.0.0.1", "--port", "0", "--no-cors", "--chain-id", String(chain.id),
    "--accounts", "1", "--mnemonic-random", "12",
  ], {
    // Ignore shell RPC, signing and fork settings. Never forward Anvil's dev-key output.
    env: { HOME: process.env.HOME, PATH: process.env.PATH, NO_COLOR: "1" },
    stdio: ["ignore", "pipe", "ignore"],
  });
  const stop = () => server.kill();
  process.once("exit", stop);
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    const endpoint = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("Timed out starting local Anvil.")), 12_000);
      timeout.unref();
      server.once("error", reject);
      server.once("exit", () => reject(new Error("Anvil stopped. Check your Foundry installation.")));
      let tail = "";
      server.stdout.on("data", chunk => {
        const text = tail + chunk.toString();
        const match = text.match(/Listening on (127\.0\.0\.1:\d+)/);
        tail = text.slice(-48);
        if (match) {
          clearTimeout(timeout);
          resolve("http://" + match[1]);
        }
      });
    });
    let id = 0;
    const rpc = async (method, params = []) => {
      assert.equal(server.exitCode, null, "The isolated node is no longer available.");
      const response = await fetch(endpoint, {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(10_000),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method, params, id: ++id }),
      });
      const result = await response.json();
      if (!response.ok || result.error) throw new Error(`Local Anvil failed ${method}: ${result.error?.message ?? response.status}`);
      return result.result;
    };
    assert.match(await rpc("web3_clientVersion"), /anvil/i);
    assert.equal(BigInt(await rpc("eth_chainId")), BigInt(chain.id));
    await run(rpc);
  } finally {
    stop();
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    process.off("exit", stop);
  }
}

async function rehearse(rpc, build) {
  const { usdc, entryPoint } = chain;
  const [ledger] = await rpc("eth_accounts");
  const submit = async (to, data) => {
    const hash = await rpc("eth_sendTransaction", [{ from: ledger, to, data, gas: "0x989680" }]);
    for (let i = 0; i < 30; i++) {
      const receipt = await rpc("eth_getTransactionReceipt", [hash]);
      if (receipt) {
        assert.equal(receipt.status, "0x1", `Local transaction failed: ${hash}`);
        return receipt.contractAddress;
      }
      await delay(100);
    }
    throw new Error("Local transaction did not mine.");
  };
  const call = (to, signature, ...args) =>
    rpc("eth_call", [{ to, data: calldata(signature, ...args) }, "latest"]);
  const send = (to, signature, ...args) => submit(to, calldata(signature, ...args));

  const mockUsdc = artifact("MockERC20");
  const tokenInit = foundry("cast", "abi-encode", "f(string,string,uint8)", "USD Coin", "USDC", "6");
  const tmp = await submit(undefined, mockUsdc.bytecode.object + tokenInit.slice(2));
  await rpc("anvil_setCode", [usdc, await rpc("eth_getCode", [tmp, "latest"])]);
  await rpc("anvil_setCode", [entryPoint, artifact("MockEntryPointV2").deployedBytecode.object]);
  const factory = await submit(undefined, build.factoryInit);
  const bundler = async method => {
    if (method === "eth_chainId") return rpc(method);
    assert.equal(method, "eth_supportedEntryPoints");
    return [entryPoint];
  };
  console.log("Local Anvil only. Mock USDC, EntryPoint, bundler discovery and recovery signer.");
  console.log(await preflight({ chain, rpc, bundler, factory, build }));

  // Confirm the release gate also stops when the operator supplies mismatched artifacts.
  await assert.rejects(preflight({ chain, rpc, bundler, factory,
    build: { ...build, factoryRuntime: build.factoryRuntime + "00" } }), /factory code differs/);
  await assert.rejects(preflight({ chain, rpc, bundler, factory,
    build: { ...build, creationCodeHash: "0x" + "0".repeat(64) } }), /creation hash differs/);

  const [, , , x, y] = positiveVector();
  const owner = ["0x" + x, "0x" + y, ledger, 0, 0];
  const types = "(bytes32,bytes32,address,uint64,uint256)";
  const predicted = await call(factory, "getAddress" + types, ...owner);
  const account = "0x" + predicted.slice(-40);
  assert.equal(await rpc("eth_getCode", [account, "latest"]), "0x");
  await send(factory, "createAccount" + types, ...owner);
  assert.equal(BigInt(await call(account, "ACCOUNT_VERSION()")), 2n);
  assert.equal(await call(account, "ownerQx()"), owner[0]);
  assert.equal(await call(account, "ownerQy()"), owner[1]);
  assert.equal(await call(account, "recoveryOwner()"), "0x" + addressWord(ledger));
  assert.equal(await call(account, "allowedToken()"), "0x" + addressWord(usdc));
  const policy = async () => {
    const data = await call(account, "spendingPolicy()");
    assert.equal(data.length, 2 + 64 * 6);
    return data.slice(2).match(/.{64}/g).map(value => BigInt("0x" + value));
  };
  assert.equal((await policy())[1], 0n);
  const latest = await rpc("eth_getBlockByNumber", ["latest", false]);
  const expiry = BigInt(latest.timestamp) + 86400n;
  await send(account, "setSpendingPolicy(address,uint128,uint128,uint64)", usdc, 100000000, 500000000, expiry);
  assert.deepEqual(await policy(), [BigInt(usdc), 100000000n, 500000000n, expiry, 0n, 1n]);
  assert.equal(BigInt(await call(account, "getNonce(uint192)", 0)), 1n);
  await send(account, "revokeSpendingPolicy()");
  assert.equal((await policy())[1], 0n);
  assert.equal(BigInt(await call(account, "getNonce(uint192)", 0)), 2n);
  console.log("Verified deterministic account creation, limits, expiry, revocation and nonce change.");

  await send(usdc, "mint(address,uint256)", account, 1000000);
  await send(account, "freeze()");
  assert.equal(BigInt(await call(account, "frozen()")), 1n);
  await send(account, "recoverErc20(address,address,uint256)", usdc, ledger, 1000000);
  assert.equal(BigInt(await call(usdc, "balanceOf(address)", ledger)), 1000000n);
  await send(account, "unfreeze()");
  assert.equal(BigInt(await call(account, "frozen()")), 0n);
  assert.equal((await policy())[1], 0n);
  console.log("Verified emergency freeze, recovery of one mock USDC and unfreeze with no active allowance.");
}

try {
  assert.equal(process.argv.length, 2, "Run node scripts/ledger-rehearsal.mjs without arguments.");
  const build = releaseBuild();
  await localChain(rpc => rehearse(rpc, build));
  console.log("Local rehearsal passed. No public deployment.");
} catch (error) {
  console.error("Local rehearsal stopped.", error.message);
  process.exitCode = 1;
}
