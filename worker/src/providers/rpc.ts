import { ENTRYPOINT_V07_ADDRESS } from "../crypto/evm-tx.js";
import { getChainById, type ChainConfig } from "../registry.js";
import type { Env } from "../types.js";

export interface EvmFeeEstimate {
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  baseFeePerGas: bigint;
  estimatedL1DataFeeWei: bigint;
}

export interface EvmTxReceipt {
  transactionHash: string;
  blockNumber: number;
  status: "0x1" | "0x0";
  confirmations: number;
}

export interface RpcProviderOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxConcurrency?: number;
}

const DEFAULT_TIMEOUT_MS = 4500;
const DEFAULT_MAX_CONCURRENCY = 4;

export function getRpcUrlForChain(env: Env, chain: ChainConfig): string {
  const aliasMap: Record<ChainConfig["slug"], string | undefined> = {
    base: env.RPC_URL_BASE,
    arbitrum: env.RPC_URL_ARBITRUM,
    "base-sepolia": env.RPC_URL_BASE_SEPOLIA,
    "arbitrum-sepolia": env.RPC_URL_ARBITRUM_SEPOLIA,
  };
  const configured = aliasMap[chain.slug] || env[chain.rpc_env_key];
  return configured && configured.trim().length > 0 ? configured.trim() : chain.default_rpc_url;
}

/**
 * Bounded-concurrency async map helper to prevent RPC fan-out spikes on Workers.
 */
export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIdx = 0;
  const workerCount = Math.max(1, Math.min(limit, items.length));

  async function run(): Promise<void> {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await fn(items[idx]!, idx);
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => run()));
  return results;
}

export class EvmRpcClient {
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  public readonly maxConcurrency: number;

  constructor(opts?: RpcProviderOptions) {
    this.fetchImpl = opts?.fetchImpl ?? fetch;
    this.timeoutMs = opts?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxConcurrency = opts?.maxConcurrency ?? DEFAULT_MAX_CONCURRENCY;
  }

  public async call<T = string>(rpcUrl: string, method: string, params: unknown[]): Promise<T> {
    // Workers rejects global fetch when invoked as a method of an RPC client.
    const fetchImpl = this.fetchImpl;
    const resp = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method,
        params,
      }),
      redirect: "manual",
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (resp.status >= 300 && resp.status < 400) {
      await resp.body?.cancel().catch(() => undefined);
      throw new Error(`RPC ${method} redirected unexpectedly (${resp.status})`);
    }
    if (!resp.ok) {
      await resp.body?.cancel().catch(() => undefined);
      throw new Error(`RPC ${method} HTTP ${resp.status}`);
    }
    const payload = (await resp.json()) as {
      result?: T;
      error?: { code: number; message: string };
    };
    if (payload.error) {
      throw new Error(`RPC ${method} error ${payload.error.code}: ${payload.error.message}`);
    }
    return payload.result as T;
  }

  public async getNativeBalance(rpcUrl: string, address: string): Promise<bigint> {
    const hex = await this.call<unknown>(rpcUrl, "eth_getBalance", [address, "latest"]);
    // A JSON-RPC quantity is unpadded. Only an explicit 0x0 means zero.
    if (typeof hex !== "string" || !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/.test(hex)) {
      throw new Error("Invalid native balance response");
    }
    return BigInt(hex);
  }

  public async getErc20Balance(
    rpcUrl: string,
    tokenContract: string,
    holderAddress: string
  ): Promise<bigint> {
    const padded = holderAddress.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const data = `0x70a08231${padded}`; // balanceOf(address)
    const hex = await this.call<unknown>(rpcUrl, "eth_call", [
      { to: tokenContract, data },
      "latest",
    ]);
    // balanceOf returns a 32-byte ABI word. An empty result (0x) carries no balance.
    if (typeof hex !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(hex)) {
      throw new Error("Invalid token balance response");
    }
    return BigInt(hex);
  }

  public async getTransactionCount(rpcUrl: string, address: string): Promise<bigint> {
    const hex = await this.call<string>(rpcUrl, "eth_getTransactionCount", [address, "pending"]);
    return BigInt(hex || "0x0");
  }

  /**
   * Queries ERC-4337 EntryPoint v0.7 `getNonce(address sender, uint192 key)` (selector `0x35567e1a`).
   */
  public async getEntryPointV07Nonce(
    rpcUrl: string,
    sender: string,
    entryPoint = ENTRYPOINT_V07_ADDRESS,
    key = 0n
  ): Promise<bigint> {
    const paddedSender = sender.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const paddedKey = key.toString(16).padStart(64, "0");
    const data = `0x35567e1a${paddedSender}${paddedKey}`;
    const hex = await this.call<string>(rpcUrl, "eth_call", [
      { to: entryPoint, data },
      "latest",
    ]);
    if (!hex || hex === "0x") return 0n;
    return BigInt(hex);
  }

  public async getCode(rpcUrl: string, address: string): Promise<string> {
    const code = await this.call<string>(rpcUrl, "eth_getCode", [address, "latest"]);
    return code || "0x";
  }

  public async estimateFees(rpcUrl: string, chainId: number): Promise<EvmFeeEstimate> {
    try {
      const [gasPriceHex, latestBlock] = await Promise.all([
        this.call<string>(rpcUrl, "eth_gasPrice", []),
        this.call<{ baseFeePerGas?: string } | null>(rpcUrl, "eth_getBlockByNumber", [
          "latest",
          false,
        ]),
      ]);
      const gasPrice = BigInt(gasPriceHex || "0x5f5e100"); // 0.1 gwei default
      const baseFee = latestBlock?.baseFeePerGas ? BigInt(latestBlock.baseFeePerGas) : gasPrice;
      const priority = chainId === 42161 || chainId === 421614 ? 10_000_000n : 100_000_000n;
      const maxFee = baseFee * 2n + priority;
      // Conservative L1 rollup data fee buffer for OP-Stack / Arbitrum Nitro
      const estimatedL1DataFeeWei =
        chainId === 8453 || chainId === 84532 ? 25_000_000_000_000n : 15_000_000_000_000n;
      return {
        baseFeePerGas: baseFee,
        maxPriorityFeePerGas: priority,
        maxFeePerGas: maxFee,
        estimatedL1DataFeeWei,
      };
    } catch {
      // Safe deterministic L2 fallback when RPC is unavailable (e.g. offline tests)
      return {
        baseFeePerGas: 100_000_000n,
        maxPriorityFeePerGas: 100_000_000n,
        maxFeePerGas: 500_000_000n,
        estimatedL1DataFeeWei: 20_000_000_000_000n,
      };
    }
  }

  public async getTransactionReceiptWithConfirmations(
    env: Env,
    chainId: number,
    txHash: string
  ): Promise<EvmTxReceipt | null> {
    const chain = getChainById(chainId);
    if (!chain) return null;
    const rpcUrl = getRpcUrlForChain(env, chain);
    const receipt = await this.call<{
      transactionHash: string;
      blockNumber: string;
      status: "0x1" | "0x0";
    } | null>(rpcUrl, "eth_getTransactionReceipt", [txHash]);
    if (!receipt || !receipt.blockNumber) return null;

    const latestHex = await this.call<string>(rpcUrl, "eth_blockNumber", []);
    const txBlock = Number(BigInt(receipt.blockNumber));
    const latestBlock = Number(BigInt(latestHex));
    const confirmations = Math.max(1, latestBlock - txBlock + 1);
    return {
      transactionHash: receipt.transactionHash,
      blockNumber: txBlock,
      status: receipt.status,
      confirmations,
    };
  }
}
