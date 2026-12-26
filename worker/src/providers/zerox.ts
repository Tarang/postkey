import { bytesToHex, concatBytes, hexToBytes } from "../crypto/encoding.js";
import {
  encodeAddressWord,
  encodeUint256Word,
  ENTRYPOINT_V07_ADDRESS,
  NATIVE_ETH_SENTINEL,
} from "../crypto/evm-tx.js";
import { normalizeEvmAddress, type CanonicalToken } from "../registry.js";
import { PostkeyError, type Env } from "../types.js";

export interface ZeroXSwapQuoteResult {
  adapter: "zero_ex_v2";
  expected_out_atomic: string;
  minimum_out_atomic: string;
  allowance_target: string;
  tx: {
    to: string;
    data: string;
    value: string;
    gas: string;
  };
  price_impact_bps?: number;
  source: "zerox_live" | "deterministic_fallback";
}

// Pinned 0x v2 AllowanceHolder & Settler contracts per supported chain (defense against compromised/MITM quote targets!)
export const ALLOWED_ZEROX_ALLOWANCE_TARGETS_BY_CHAIN: Readonly<Record<number, readonly string[]>> = {
  8453: ["0x0000000000001ff3684f28c67538d4d072c22734"],
  42161: ["0x0000000000001ff3684f28c67538d4d072c22734"],
  84532: ["0x0000000000001ff3684f28c67538d4d072c22734"],
  421614: ["0x0000000000001ff3684f28c67538d4d072c22734"],
};

export const ALLOWED_ZEROX_ROUTERS_BY_CHAIN: Readonly<Record<number, readonly string[]>> = {
  8453: [
    "0x0000000000001ff3684f28c67538d4d072c22734", // 0x AllowanceHolder Cancun
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff", // 0x Exchange Proxy
  ],
  42161: [
    "0x0000000000001ff3684f28c67538d4d072c22734",
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff",
  ],
  84532: [
    "0x0000000000001ff3684f28c67538d4d072c22734",
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff",
  ],
  421614: [
    "0x0000000000001ff3684f28c67538d4d072c22734",
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff",
  ],
};

const ZEROX_NATIVE_SENTINEL = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";

/**
 * Strictly validates returned 0x v2 swap target, allowance_target, and native value against
 * per-chain allowlisted 0x contracts and forbidden targets (zero, tokens, taker, EntryPoint, SwapGuard).
 *
 * CRITICAL (`SwapGuard.sol` / `PostkeySmartAccount.sol`):
 * - For native ETH input (`tokenIn.contract === null`), `allowanceTarget` MUST be `address(0)` (`NATIVE_ETH_SENTINEL`).
 * - For ERC-20 input (`tokenIn.contract !== null`), `allowanceTarget` MUST be in the chain's pinned 0x allowlist and NOT `address(0)`.
 */
export function validateZeroXQuoteTargetAndValue(params: {
  env: Env;
  chainId: number;
  tokenIn: CanonicalToken;
  tokenOut: CanonicalToken;
  amountInAtomic: bigint;
  takerAddress: string;
  txTo: string;
  allowanceTarget: string;
  txValue: string;
}): { txTo: string; allowanceTarget: string; txValue: string } {
  const txTo = normalizeEvmAddress(params.txTo);
  const isNativeIn = params.tokenIn.contract === null;
  const allowanceTarget = isNativeIn
    ? NATIVE_ETH_SENTINEL
    : normalizeEvmAddress(params.allowanceTarget);

  const forbiddenRouter = new Set<string>([
    NATIVE_ETH_SENTINEL,
    ENTRYPOINT_V07_ADDRESS,
    params.takerAddress.toLowerCase(),
  ]);
  if (params.env.SWAP_GUARD_ADDRESS?.trim()) {
    forbiddenRouter.add(normalizeEvmAddress(params.env.SWAP_GUARD_ADDRESS));
  }
  if (params.tokenIn.contract) forbiddenRouter.add(params.tokenIn.contract.toLowerCase());
  if (params.tokenOut.contract) forbiddenRouter.add(params.tokenOut.contract.toLowerCase());

  if (forbiddenRouter.has(txTo)) {
    throw new PostkeyError(
      502,
      "QUOTE_TARGET_FORBIDDEN",
      `Rejected forbidden 0x swap router target ${txTo}`
    );
  }

  const allowedRouters = ALLOWED_ZEROX_ROUTERS_BY_CHAIN[params.chainId] ?? [];
  if (!allowedRouters.includes(txTo)) {
    throw new PostkeyError(
      502,
      "QUOTE_ROUTER_UNPINNED",
      `0x swap router ${txTo} is not in the pinned allowlist for chain ${params.chainId}`
    );
  }

  if (isNativeIn) {
    // SwapGuard.sol & PostkeySmartAccount.sol require allowanceTarget == address(0) for native ETH swaps!
    const rawAllowance = params.allowanceTarget ? normalizeEvmAddress(params.allowanceTarget) : NATIVE_ETH_SENTINEL;
    if (rawAllowance !== NATIVE_ETH_SENTINEL) {
      throw new PostkeyError(
        502,
        "QUOTE_ALLOWANCE_TARGET_INVALID",
        `Native ETH swaps must set allowance_target to ${NATIVE_ETH_SENTINEL}`
      );
    }
  } else {
    if (forbiddenRouter.has(allowanceTarget)) {
      throw new PostkeyError(
        502,
        "QUOTE_TARGET_FORBIDDEN",
        `Rejected forbidden 0x allowance target ${allowanceTarget}`
      );
    }
    const allowedSpenders = ALLOWED_ZEROX_ALLOWANCE_TARGETS_BY_CHAIN[params.chainId] ?? [];
    if (!allowedSpenders.includes(allowanceTarget)) {
      throw new PostkeyError(
        502,
        "QUOTE_ALLOWANCE_TARGET_UNPINNED",
        `0x allowance_target ${allowanceTarget} is not in the pinned allowlist for chain ${params.chainId}`
      );
    }
  }

  let parsedValue: bigint;
  try {
    parsedValue = BigInt(params.txValue || "0");
  } catch {
    throw new PostkeyError(502, "QUOTE_PROVIDER_ERROR", "Invalid 0x transaction value");
  }
  const expectedValue = isNativeIn ? params.amountInAtomic : 0n;
  if (parsedValue !== expectedValue) {
    throw new PostkeyError(
      502,
      "QUOTE_VALUE_MISMATCH",
      `0x transaction value ${parsedValue.toString()} does not match expected native value ${expectedValue.toString()}`
    );
  }

  return { txTo, allowanceTarget, txValue: parsedValue.toString() };
}

/**
 * Fetches an exact-input swap quote from 0x v2 API (AllowanceHolder).
 * Recipient is ALWAYS bound to the pocket's own address and targets/values are strictly pinned!
 */
export async function fetchZeroXExactInputQuote(
  env: Env,
  params: {
    chainId: number;
    tokenIn: CanonicalToken;
    tokenOut: CanonicalToken;
    amountInAtomic: bigint;
    takerAddress: string;
    slippageBps: number;
    deadline: number;
  },
  fetchImpl: typeof fetch = fetch
): Promise<ZeroXSwapQuoteResult> {
  if (params.slippageBps < 1 || params.slippageBps > 500) {
    throw new PostkeyError(
      400,
      "POLICY_BLOCKED",
      `Slippage ${params.slippageBps} bps out of allowed bounds (1..500 bps)`
    );
  }

  const isNativeIn = params.tokenIn.contract === null;
  const sellToken = params.tokenIn.contract ?? ZEROX_NATIVE_SENTINEL;
  const buyToken = params.tokenOut.contract ?? ZEROX_NATIVE_SENTINEL;

  // Live 0x v2 request when ZEROX_API_KEY is configured
  if (env.ZEROX_API_KEY && env.ZEROX_API_KEY.trim().length > 0) {
    const baseUrl = (env.ZEROX_API_BASE_URL || "https://api.0x.org").replace(/\/+$/, "");
    const url = new URL(`${baseUrl}/swap/allowance-holder/quote`);
    url.searchParams.set("chainId", String(params.chainId));
    url.searchParams.set("sellToken", sellToken);
    url.searchParams.set("buyToken", buyToken);
    url.searchParams.set("sellAmount", params.amountInAtomic.toString());
    url.searchParams.set("taker", params.takerAddress);
    url.searchParams.set("slippageBps", String(params.slippageBps));

    const resp = await fetchImpl(url.toString(), {
      method: "GET",
      headers: {
        "0x-api-key": env.ZEROX_API_KEY,
        "0x-version": "v2",
        accept: "application/json",
      },
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });

    if (resp.status >= 300 && resp.status < 400) {
      await resp.body?.cancel().catch(() => undefined);
      throw new PostkeyError(
        502,
        "QUOTE_PROVIDER_ERROR",
        `0x v2 swap quote redirected unexpectedly (${resp.status})`
      );
    }
    if (!resp.ok) {
      await resp.body?.cancel().catch(() => undefined);
      throw new PostkeyError(
        502,
        "QUOTE_PROVIDER_ERROR",
        `0x v2 swap quote failed with HTTP ${resp.status}`,
        { retryable: true }
      );
    }

    const body = (await resp.json()) as {
      buyAmount?: string;
      minBuyAmount?: string;
      issues?: { allowance?: { spender?: string } };
      transaction?: { to?: string; data?: string; value?: string; gas?: string };
    };

    if (!body.buyAmount || !body.transaction?.to || !body.transaction?.data) {
      throw new PostkeyError(502, "QUOTE_PROVIDER_ERROR", "Malformed 0x v2 quote response");
    }

    const defaultAllowanceTarget = isNativeIn
      ? NATIVE_ETH_SENTINEL
      : ALLOWED_ZEROX_ALLOWANCE_TARGETS_BY_CHAIN[params.chainId]?.[0] ?? "";
    const validated = validateZeroXQuoteTargetAndValue({
      env,
      chainId: params.chainId,
      tokenIn: params.tokenIn,
      tokenOut: params.tokenOut,
      amountInAtomic: params.amountInAtomic,
      takerAddress: params.takerAddress,
      txTo: body.transaction.to,
      allowanceTarget: isNativeIn
        ? NATIVE_ETH_SENTINEL
        : body.issues?.allowance?.spender ?? defaultAllowanceTarget,
      txValue: body.transaction.value ?? (isNativeIn ? params.amountInAtomic.toString() : "0"),
    });

    const expectedOut = BigInt(body.buyAmount);
    const minOut = body.minBuyAmount
      ? BigInt(body.minBuyAmount)
      : (expectedOut * BigInt(10_000 - params.slippageBps)) / 10_000n;

    return {
      adapter: "zero_ex_v2",
      expected_out_atomic: expectedOut.toString(),
      minimum_out_atomic: minOut.toString(),
      allowance_target: validated.allowanceTarget,
      tx: {
        to: validated.txTo,
        data: body.transaction.data,
        value: validated.txValue,
        gas: body.transaction.gas ?? "260000",
      },
      source: "zerox_live",
    };
  }

  // Deterministic reference swap quote for testnet / local dev / unit tests when ZEROX_API_KEY is unset
  const scaleIn = 10n ** BigInt(params.tokenIn.decimals);
  const scaleOut = 10n ** BigInt(params.tokenOut.decimals);
  const usdValueMicros = (params.amountInAtomic * params.tokenIn.reference_usd_micros) / scaleIn;
  const expectedOut =
    (usdValueMicros * scaleOut) / params.tokenOut.reference_usd_micros;
  const minOut = (expectedOut * BigInt(10_000 - params.slippageBps)) / 10_000n;
  if (expectedOut <= 0n || minOut <= 0n) {
    throw new PostkeyError(400, "INVALID_AMOUNT", "Swap output amount too small");
  }

  const router = (
    ALLOWED_ZEROX_ALLOWANCE_TARGETS_BY_CHAIN[params.chainId]?.[0] ??
    "0x0000000000001ff3684f28c67538d4d072c22734"
  ).toLowerCase();

  const swapData = concatBytes(
    hexToBytes("0x5c11d795"),
    encodeAddressWord(params.tokenIn.contract ?? NATIVE_ETH_SENTINEL),
    encodeAddressWord(params.tokenOut.contract ?? NATIVE_ETH_SENTINEL),
    encodeUint256Word(params.amountInAtomic),
    encodeUint256Word(minOut),
    encodeAddressWord(params.takerAddress),
    encodeUint256Word(BigInt(params.deadline))
  );

  const validated = validateZeroXQuoteTargetAndValue({
    env,
    chainId: params.chainId,
    tokenIn: params.tokenIn,
    tokenOut: params.tokenOut,
    amountInAtomic: params.amountInAtomic,
    takerAddress: params.takerAddress,
    txTo: router,
    allowanceTarget: isNativeIn ? NATIVE_ETH_SENTINEL : router,
    txValue: isNativeIn ? params.amountInAtomic.toString() : "0",
  });

  return {
    adapter: "zero_ex_v2",
    expected_out_atomic: expectedOut.toString(),
    minimum_out_atomic: minOut.toString(),
    allowance_target: validated.allowanceTarget,
    tx: {
      to: validated.txTo,
      data: `0x${bytesToHex(swapData)}`,
      value: validated.txValue,
      gas: "240000",
    },
    source: "deterministic_fallback",
  };
}
