import { authenticateAgentRequest, authenticateDeviceRequest } from "../auth/middleware.js";
import { requireScope } from "../auth/scopes.js";
import { bytesToHex, sha256, utf8ToBytes } from "../crypto/encoding.js";
import {
  encodeErc20TransferCalldata,
  EOA_MIN_SWAP_GAS,
  requirePinnedSwapGuardAddress,
  SMART_ACCOUNT_MIN_SWAP_CALL_GAS,
  SMART_ACCOUNT_MIN_TRANSFER_CALL_GAS,
  SMART_ACCOUNT_PRE_VERIFICATION_GAS,
  SMART_ACCOUNT_VERIFICATION_GAS_LIMIT,
} from "../crypto/evm-tx.js";
import { getCoordinatorStub } from "../do/coordinator.js";
import { inspectTarget } from "../providers/inspect.js";
import { EvmRpcClient, getRpcUrlForChain, mapWithConcurrency } from "../providers/rpc.js";
import { fetchZeroXExactInputQuote } from "../providers/zerox.js";
import {
  abbreviateAddress,
  CHAINS,
  estimateUsdMicros,
  formatAtomicToDecimal,
  formatUsdMicros,
  getTokensForChain,
  normalizeEvmAddress,
  parseDecimalToAtomic,
  resolveCanonicalToken,
  resolveChain,
} from "../registry.js";
import { normalizeWarnings, sanitizeUntrustedString } from "../sanitize.js";
import {
  PostkeyError,
  type ApprovalSummary,
  type Env,
  type SupportedIntent,
  type WarningFlag,
} from "../types.js";

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

export async function getCoordinatorLocalState(env: Env): Promise<{
  frozen: boolean;
  freeze_reason: string | null;
  external_vault_address: string | null;
  address_book: Record<string, string>;
  pocket: { pocket_id: string; pocket_address: string; pocket_mode: "eoa" | "smart_account" } | null;
}> {
  const stub = getCoordinatorStub(env);
  const resp = await stub.fetch("http://do/internal/state");
  return (await resp.json()) as {
    frozen: boolean;
    freeze_reason: string | null;
    external_vault_address: string | null;
    address_book: Record<string, string>;
    pocket: { pocket_id: string; pocket_address: string; pocket_mode: "eoa" | "smart_account" } | null;
  };
}

export async function buildPortfolioPayload(
  env: Env,
  chainFilter?: string,
  rpcClient = new EvmRpcClient()
): Promise<Record<string, unknown>> {
  const state = await getCoordinatorLocalState(env);
  const targetChains = chainFilter ? [resolveChain(chainFilter)] : [...CHAINS];

  if (!state.pocket) {
    return {
      pocket_id: null,
      pocket_address: null,
      pocket_mode: null,
      frozen: state.frozen,
      chains: targetChains.map((c) => ({
        chain: c.slug,
        chain_id: c.chain_id,
        native: {
          asset_id: c.native_asset_id,
          symbol: c.native_symbol,
          decimals: 18,
          balance: "0",
          balance_atomic: "0",
        },
        tokens: [],
        dust_token_count: 0,
        unknown_token_count: 0,
      })),
    };
  }

  const pocketAddr = state.pocket.pocket_address;
  const chainsOut = await mapWithConcurrency(targetChains, 2, async (chain) => {
    const rpcUrl = getRpcUrlForChain(env, chain);
    const chainTokens = getTokensForChain(chain.chain_id);
    const erc20Tokens = chainTokens.filter((t) => t.contract !== null);

    let nativeAtomic = 0n;
    let rpcUnavailable = false;
    try {
      nativeAtomic = await rpcClient.getNativeBalance(rpcUrl, pocketAddr);
    } catch {
      rpcUnavailable = true;
    }

    const tokenBalances = await mapWithConcurrency(erc20Tokens, 3, async (token) => {
      let atomic = 0n;
      if (!rpcUnavailable && token.contract) {
        try {
          atomic = await rpcClient.getErc20Balance(rpcUrl, token.contract, pocketAddr);
        } catch {
          atomic = 0n;
        }
      }
      const usdMicros = estimateUsdMicros(token, atomic);
      return {
        asset_id: token.asset_id,
        symbol: sanitizeUntrustedString(token.symbol, 16, { asciiOnly: true }),
        name: sanitizeUntrustedString(token.name, 40, { asciiOnly: true }),
        representation: token.representation,
        decimals: token.decimals,
        balance: formatAtomicToDecimal(atomic, token.decimals),
        balance_atomic: atomic.toString(),
        usd_estimate: formatUsdMicros(usdMicros),
        is_dust: atomic > 0n && usdMicros < 10_000n, // < $0.01 separated cleanly
      };
    });

    const nonDust = tokenBalances.filter((t) => !t.is_dust).map(({ is_dust: _d, ...rest }) => rest);
    const dustCount = tokenBalances.filter((t) => t.is_dust).length;

    return {
      chain: chain.slug,
      chain_id: chain.chain_id,
      native: {
        asset_id: chain.native_asset_id,
        symbol: chain.native_symbol,
        decimals: 18,
        balance: formatAtomicToDecimal(nativeAtomic, 18, 6),
        balance_atomic: nativeAtomic.toString(),
      },
      tokens: nonDust,
      dust_token_count: dustCount,
      unknown_token_count: 0,
      ...(rpcUnavailable ? { warnings: ["INSPECT_PROVIDER_UNAVAILABLE"] } : {}),
    };
  });

  return {
    pocket_id: state.pocket.pocket_id,
    pocket_address: state.pocket.pocket_address,
    pocket_mode: state.pocket.pocket_mode,
    frozen: state.frozen,
    chains: chainsOut,
  };
}

export async function buildQuoteAndPersist(
  env: Env,
  params: {
    clientId: string;
    idempotencyKey: string;
    body: Record<string, unknown>;
    rpcClient?: EvmRpcClient;
    fetchImpl?: typeof fetch;
  }
): Promise<Response> {
  const { body, clientId, idempotencyKey } = params;
  const actionRaw = String(body["action"] ?? "").toLowerCase();

  // CLOSED INTENT MODEL: ONLY transfer | swap allowed — NEVER arbitrary calldata / wallet_call!
  if (actionRaw !== "transfer" && actionRaw !== "swap") {
    throw new PostkeyError(
      400,
      "UNSUPPORTED_OPERATION",
      `Unsupported action "${actionRaw}". Only typed "transfer" and "swap" intents are supported (arbitrary calls are prohibited).`
    );
  }
  if ("calldata" in body || "data" in body) {
    throw new PostkeyError(
      400,
      "UNSUPPORTED_OPERATION",
      "Raw calldata is prohibited; Postkey only accepts closed typed transfer/swap intents."
    );
  }

  const state = await getCoordinatorLocalState(env);
  if (state.frozen) {
    throw new PostkeyError(403, "WALLET_FROZEN", "Wallet is frozen by owner");
  }
  if (!state.pocket) {
    throw new PostkeyError(412, "NO_PAIRED_POCKET", "No paired pocket wallet available");
  }

  const chain = resolveChain(String(body["chain"] ?? ""));
  const rpc = params.rpcClient ?? new EvmRpcClient({ fetchImpl: params.fetchImpl });
  const fees = await rpc.estimateFees(getRpcUrlForChain(env, chain), chain.chain_id);
  const nativeToken = resolveCanonicalToken(chain.chain_id, chain.native_asset_id);

  let intent: SupportedIntent;
  let summary: ApprovalSummary;
  let execution: Record<string, unknown>;
  let usdMicros: bigint;
  let estimatedFeeAtomic: bigint;

  if (actionRaw === "transfer") {
    const tokenInput = String(
      body["asset_id"] ?? body["token"] ?? body["asset"] ?? body["asset_in"] ?? ""
    );
    if (!tokenInput) {
      throw new PostkeyError(
        400,
        "INVALID_REQUEST",
        "token, asset_id, or asset_in is required for transfer"
      );
    }
    const token = resolveCanonicalToken(chain.chain_id, tokenInput);
    const recipient = normalizeEvmAddress(String(body["recipient"] ?? body["to"] ?? ""));

    let amountAtomic: bigint;
    const rawAtomic = body["amount_atomic"] ?? body["amount_in_atomic"];
    if (typeof rawAtomic === "string" && /^\d+$/.test(rawAtomic)) {
      amountAtomic = BigInt(rawAtomic);
      if (amountAtomic <= 0n) throw new PostkeyError(400, "INVALID_AMOUNT", "Amount must be positive");
    } else {
      amountAtomic = parseDecimalToAtomic(
        String(body["amount"] ?? body["amount_in"] ?? ""),
        token.decimals
      );
    }

    const isSmartAccount = state.pocket.pocket_mode === "smart_account";
    const callGasLimit = isSmartAccount
      ? SMART_ACCOUNT_MIN_TRANSFER_CALL_GAS
      : token.contract
        ? 75_000n
        : 21_000n;
    const totalGasUnits = isSmartAccount
      ? callGasLimit + SMART_ACCOUNT_VERIFICATION_GAS_LIMIT + SMART_ACCOUNT_PRE_VERIFICATION_GAS
      : callGasLimit;
    estimatedFeeAtomic = totalGasUnits * fees.maxFeePerGas + fees.estimatedL1DataFeeWei;
    // 25% fee headroom cap enforced on-chain / on phone (includes UserOp verification + preVerification gas!)
    const maxTotalFeeAtomic = (estimatedFeeAtomic * 125n) / 100n;
    const gasLimit = callGasLimit;

    const inspect = await inspectTarget(
      env,
      chain.slug,
      recipient,
      {
        pocketAddress: state.pocket.pocket_address,
        externalVaultAddress: state.external_vault_address ?? undefined,
        addressBook: state.address_book,
      },
      { rpcClient: rpc, fetchImpl: params.fetchImpl }
    );

    const warnings: WarningFlag[] = [...inspect.warnings];
    if (token.transfer_profile === "usdt_legacy") warnings.push("LEGACY_USDT_PROFILE");

    if (token.contract === null) {
      intent = {
        kind: "native_transfer",
        chain_id: chain.chain_id,
        recipient,
        amount_atomic: amountAtomic.toString(),
        max_total_fee_native_atomic: maxTotalFeeAtomic.toString(),
      };
      execution = {
        to: recipient,
        data: "0x",
        value: amountAtomic.toString(),
        gas_limit: gasLimit.toString(),
        max_fee_per_gas: fees.maxFeePerGas.toString(),
        max_priority_fee_per_gas: fees.maxPriorityFeePerGas.toString(),
        estimated_l1_data_fee_wei: fees.estimatedL1DataFeeWei.toString(),
      };
    } else {
      intent = {
        kind: "erc20_transfer",
        chain_id: chain.chain_id,
        asset_id: token.asset_id,
        recipient,
        amount_atomic: amountAtomic.toString(),
        max_total_fee_native_atomic: maxTotalFeeAtomic.toString(),
      };
      execution = {
        to: token.contract.toLowerCase(),
        data: `0x${bytesToHex(encodeErc20TransferCalldata(recipient, amountAtomic))}`,
        value: "0",
        gas_limit: gasLimit.toString(),
        max_fee_per_gas: fees.maxFeePerGas.toString(),
        max_priority_fee_per_gas: fees.maxPriorityFeePerGas.toString(),
        estimated_l1_data_fee_wei: fees.estimatedL1DataFeeWei.toString(),
      };
    }

    const feeUsdMicros = estimateUsdMicros(nativeToken, estimatedFeeAtomic);
    usdMicros = estimateUsdMicros(token, amountAtomic);

    summary = {
      action: "transfer",
      chain: chain.slug,
      chain_label: chain.label,
      asset_in_symbol: token.symbol,
      amount_in: formatAtomicToDecimal(amountAtomic, token.decimals),
      recipient_display: inspect.sanitized_label
        ? `${inspect.sanitized_label} (${abbreviateAddress(recipient)})`
        : abbreviateAddress(recipient),
      recipient_status: inspect.recipient_status,
      estimated_fee_native: `${formatAtomicToDecimal(estimatedFeeAtomic, 18, 6)} ETH`,
      estimated_fee_usd: formatUsdMicros(feeUsdMicros),
      warnings: normalizeWarnings(warnings),
    };
  } else {
    // Exact-input swap (recipient is ALWAYS forced to own pocket address!)
    const tokenIn = resolveCanonicalToken(
      chain.chain_id,
      String(body["asset_in"] ?? body["token_in"] ?? body["from_token"] ?? "")
    );
    const tokenOut = resolveCanonicalToken(
      chain.chain_id,
      String(body["asset_out"] ?? body["token_out"] ?? body["to_token"] ?? "")
    );
    if (tokenIn.asset_id === tokenOut.asset_id) {
      throw new PostkeyError(400, "INVALID_REQUEST", "asset_in and asset_out must differ");
    }

    // Explicitly block caller attempting to redirect swap output to a third-party recipient!
    if (
      typeof body["recipient"] === "string" &&
      body["recipient"].toLowerCase() !== state.pocket.pocket_address.toLowerCase()
    ) {
      throw new PostkeyError(
        403,
        "POLICY_BLOCKED",
        "Swap recipient must strictly equal own pocket address"
      );
    }

    let amountInAtomic: bigint;
    if (typeof body["amount_in_atomic"] === "string" && /^\d+$/.test(body["amount_in_atomic"])) {
      amountInAtomic = BigInt(body["amount_in_atomic"]);
      if (amountInAtomic <= 0n) throw new PostkeyError(400, "INVALID_AMOUNT", "Amount must be positive");
    } else {
      amountInAtomic = parseDecimalToAtomic(
        String(body["amount_in"] ?? body["amount"] ?? ""),
        tokenIn.decimals
      );
    }

    const slippageBps =
      typeof body["slippage_bps"] === "number" && Number.isInteger(body["slippage_bps"])
        ? body["slippage_bps"]
        : 50;
    const deadline = Math.floor(Date.now() / 1000) + 300;

    const swapQuote = await fetchZeroXExactInputQuote(
      env,
      {
        chainId: chain.chain_id,
        tokenIn,
        tokenOut,
        amountInAtomic,
        takerAddress: state.pocket.pocket_address,
        slippageBps,
        deadline,
      },
      params.fetchImpl
    );

    const isSmartAccount = state.pocket.pocket_mode === "smart_account";
    // BOTH Smart Account and EOA swaps MUST route through pinned SwapGuard (opaque router calldata is refused on phone!)
    const swapGuardAddr = requirePinnedSwapGuardAddress(env);

    const rawGasLimit = BigInt(swapQuote.tx.gas || "280000");
    const minSwapGas = isSmartAccount ? SMART_ACCOUNT_MIN_SWAP_CALL_GAS : EOA_MIN_SWAP_GAS;
    const callGasLimit = rawGasLimit < minSwapGas ? minSwapGas : rawGasLimit;
    const totalGasUnits = isSmartAccount
      ? callGasLimit + SMART_ACCOUNT_VERIFICATION_GAS_LIMIT + SMART_ACCOUNT_PRE_VERIFICATION_GAS
      : callGasLimit;
    estimatedFeeAtomic = totalGasUnits * fees.maxFeePerGas + fees.estimatedL1DataFeeWei;
    const maxTotalFeeAtomic = (estimatedFeeAtomic * 125n) / 100n;
    const gasLimit = callGasLimit;
    const feeUsdMicros = estimateUsdMicros(nativeToken, estimatedFeeAtomic);
    usdMicros = estimateUsdMicros(tokenIn, amountInAtomic);

    const warnings: WarningFlag[] = [];
    if (slippageBps > 150) warnings.push("HIGH_SLIPPAGE");
    if (tokenIn.transfer_profile === "usdt_legacy") warnings.push("LEGACY_USDT_PROFILE");

    intent = {
      kind: "exact_input_swap",
      chain_id: chain.chain_id,
      asset_in: tokenIn.asset_id,
      asset_out: tokenOut.asset_id,
      amount_in_atomic: amountInAtomic.toString(),
      minimum_out_atomic: swapQuote.minimum_out_atomic,
      recipient: state.pocket.pocket_address.toLowerCase(),
      deadline,
      adapter: {
        adapter_id: `zeroex-v2-${chain.slug}`,
        protocol: "zero_ex_v2",
        router_address: swapQuote.tx.to.toLowerCase(),
        allowance_target: swapQuote.allowance_target.toLowerCase(),
        swap_guard: swapGuardAddr,
      },
      max_total_fee_native_atomic: maxTotalFeeAtomic.toString(),
    };

    execution = {
      to: swapQuote.tx.to,
      data: swapQuote.tx.data,
      value: swapQuote.tx.value,
      gas_limit: gasLimit.toString(),
      max_fee_per_gas: fees.maxFeePerGas.toString(),
      max_priority_fee_per_gas: fees.maxPriorityFeePerGas.toString(),
      estimated_l1_data_fee_wei: fees.estimatedL1DataFeeWei.toString(),
      allowance_target: swapQuote.allowance_target,
      expected_out_atomic: swapQuote.expected_out_atomic,
    };

    summary = {
      action: "swap",
      chain: chain.slug,
      chain_label: chain.label,
      asset_in_symbol: tokenIn.symbol,
      amount_in: formatAtomicToDecimal(amountInAtomic, tokenIn.decimals),
      asset_out_symbol: tokenOut.symbol,
      expected_out: formatAtomicToDecimal(BigInt(swapQuote.expected_out_atomic), tokenOut.decimals, 6),
      minimum_out: formatAtomicToDecimal(BigInt(swapQuote.minimum_out_atomic), tokenOut.decimals, 6),
      recipient_display: abbreviateAddress(state.pocket.pocket_address),
      recipient_status: "SELF_POCKET",
      estimated_fee_native: `${formatAtomicToDecimal(estimatedFeeAtomic, 18, 6)} ETH`,
      estimated_fee_usd: formatUsdMicros(feeUsdMicros),
      warnings: normalizeWarnings(warnings),
    };
  }

  const requestHash = bytesToHex(sha256(utf8ToBytes(JSON.stringify(body))));
  const stub = getCoordinatorStub(env);
  return stub.fetch("http://do/internal/quotes", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_id: clientId,
      idempotency_key: idempotencyKey,
      request_hash: requestHash,
      intent,
      summary,
      execution,
      usd_micros: usdMicros.toString(),
      estimated_fee_native_atomic: estimatedFeeAtomic.toString(),
    }),
  });
}

export async function fetchPendingNonceHintForQuote(
  env: Env,
  quoteId: string,
  rpcClient = new EvmRpcClient()
): Promise<number> {
  if (!quoteId) return 0;
  try {
    const stub = getCoordinatorStub(env);
    const metaResp = await stub.fetch(
      `http://do/internal/quotes/meta?quote_id=${encodeURIComponent(quoteId)}`
    );
    if (!metaResp.ok) return 0;
    const meta = (await metaResp.json()) as {
      found: boolean;
      chain_id?: number;
      pocket_address?: string;
      pocket_mode?: "eoa" | "smart_account";
    };
    if (!meta.found || !meta.chain_id || !meta.pocket_address) return 0;
    const chain = resolveChain(meta.chain_id);
    const rpcUrl = getRpcUrlForChain(env, chain);
    const nonce =
      meta.pocket_mode === "smart_account"
        ? await rpcClient.getEntryPointV07Nonce(rpcUrl, meta.pocket_address)
        : await rpcClient.getTransactionCount(rpcUrl, meta.pocket_address);
    return Number(nonce);
  } catch {
    return 0;
  }
}

function safeDecodePathParam(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new PostkeyError(400, "INVALID_REQUEST", "Malformed URL percent-encoding in path");
  }
}

export async function handleAgentRoutes(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  // --- GET /v1/ws (WebSocket Hibernation; STRICTLY single-use WS ticket — NEVER bearer in query!) ---
  if (method === "GET" && path === "/v1/ws") {
    if (
      url.searchParams.has("token") ||
      url.searchParams.has("access_token") ||
      url.searchParams.has("bearer") ||
      url.searchParams.has("authorization")
    ) {
      throw new PostkeyError(
        401,
        "BEARER_IN_QUERY_FORBIDDEN",
        "Bearer tokens are strictly forbidden in WebSocket query parameters; exchange for a single-use ticket via POST /v1/ws/ticket"
      );
    }
    const ticket = url.searchParams.get("ticket");
    if (!ticket) {
      throw new PostkeyError(401, "AUTH_REQUIRED", "Missing single-use WS ticket");
    }
    const upgrade = request.headers.get("upgrade");
    if (!upgrade || upgrade.toLowerCase() !== "websocket") {
      throw new PostkeyError(426, "UPGRADE_REQUIRED", "Expected WebSocket upgrade");
    }
    const stub = getCoordinatorStub(env);
    return stub.fetch(`http://do/internal/ws?ticket=${encodeURIComponent(ticket)}`, {
      headers: request.headers,
    });
  }

  // --- POST /v1/ws/ticket (Agent Bearer OR Phone Device Auth) ---
  if (method === "POST" && (path === "/v1/ws/ticket" || path === "/v1/ws-ticket")) {
    const rawBody = new Uint8Array(await request.arrayBuffer());
    const bodyText = new TextDecoder().decode(rawBody);

    let ticketReq: Record<string, unknown>;
    if (request.headers.has("x-postkey-device-id")) {
      const dev = await authenticateDeviceRequest(request, env, rawBody);
      ticketReq = {
        principal_type: "device",
        subject_id: dev.device_id,
        client_id: dev.device_id,
        scopes: [],
      };
    } else {
      const auth = await authenticateAgentRequest(request, env, "approval:read");
      if (auth.muted) {
        throw new PostkeyError(403, "AGENT_MUTED", "Muted agents cannot open WebSocket connections");
      }
      let body: Record<string, unknown> = {};
      if (bodyText.trim().length > 0) {
        try {
          const parsed = JSON.parse(bodyText);
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw new Error("Expected JSON object");
          }
          body = parsed as Record<string, unknown>;
        } catch {
          throw new PostkeyError(400, "INVALID_JSON", "Malformed JSON request body");
        }
      }
      ticketReq = {
        principal_type: "agent",
        subject_id: auth.subject_id,
        client_id: auth.client_id,
        token_id: auth.token_id,
        scopes: auth.scopes,
        ...(typeof body["approval_id"] === "string" ? { approval_id: body["approval_id"] } : {}),
      };
    }

    const stub = getCoordinatorStub(env);
    const resp = await stub.fetch("http://do/internal/ws/ticket", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(ticketReq),
    });
    if (!resp.ok) return resp;
    const issued = (await resp.json()) as { ticket: string; expires_at: number; expires_in: number };
    const wsOrigin = url.origin.replace(/^http/, "ws");
    return json(
      {
        ...issued,
        ws_url: `${wsOrigin}/v1/ws?ticket=${encodeURIComponent(issued.ticket)}`,
      },
      201
    );
  }

  // --- GET /v1/portfolio ---
  if (method === "GET" && path === "/v1/portfolio") {
    await authenticateAgentRequest(request, env, "portfolio:read");
    const chainParam = url.searchParams.get("chain") ?? undefined;
    const payload = await buildPortfolioPayload(env, chainParam);
    return json(payload);
  }

  // --- GET /v1/inspect/:chain/:target ---
  const inspectMatch = path.match(/^\/v1\/inspect\/([^/]+)\/([^/]+)$/);
  if (method === "GET" && inspectMatch) {
    await authenticateAgentRequest(request, env, "inspect:read");
    const chainParam = safeDecodePathParam(inspectMatch[1]!);
    const targetParam = safeDecodePathParam(inspectMatch[2]!);
    const state = await getCoordinatorLocalState(env);
    const result = await inspectTarget(env, chainParam, targetParam, {
      pocketAddress: state.pocket?.pocket_address,
      externalVaultAddress: state.external_vault_address ?? undefined,
      addressBook: state.address_book,
    });
    return json({ ...result, frozen: state.frozen });
  }

  // --- POST /v1/quotes ---
  if (method === "POST" && path === "/v1/quotes") {
    const auth = await authenticateAgentRequest(request, env, "quote:create");
    const idempotencyKey = (request.headers.get("idempotency-key") ?? "").trim();
    if (!idempotencyKey) {
      throw new PostkeyError(400, "IDEMPOTENCY_REQUIRED", "Idempotency-Key header is mandatory on POST /v1/quotes");
    }
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      throw new PostkeyError(400, "INVALID_JSON", "Malformed JSON body");
    }
    return buildQuoteAndPersist(env, {
      clientId: auth.client_id,
      idempotencyKey,
      body,
    });
  }

  // --- POST /v1/approvals ---
  if (method === "POST" && path === "/v1/approvals") {
    const auth = await authenticateAgentRequest(request, env, "approval:request");
    const idempotencyKey = (request.headers.get("idempotency-key") ?? "").trim();
    if (!idempotencyKey) {
      throw new PostkeyError(400, "IDEMPOTENCY_REQUIRED", "Idempotency-Key header is mandatory on POST /v1/approvals");
    }
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      throw new PostkeyError(400, "INVALID_JSON", "Malformed JSON body");
    }
    const requestHash = bytesToHex(sha256(utf8ToBytes(JSON.stringify(body))));
    const chainNonceHint = await fetchPendingNonceHintForQuote(env, String(body["quote_id"] ?? ""));
    const stub = getCoordinatorStub(env);
    return stub.fetch("http://do/internal/approvals", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_id: auth.client_id,
        client_name: auth.client_name,
        idempotency_key: idempotencyKey,
        request_hash: requestHash,
        quote_id: body["quote_id"],
        reason: body["reason"],
        chain_nonce_hint: chainNonceHint,
      }),
    });
  }

  // --- GET /v1/approvals/:id ---
  const approvalGetMatch = path.match(/^\/v1\/approvals\/([^/]+)$/);
  if (method === "GET" && approvalGetMatch) {
    const auth = await authenticateAgentRequest(request, env, "approval:read");
    const stub = getCoordinatorStub(env);
    return stub.fetch(
      `http://do/internal/approvals/get?approval_id=${encodeURIComponent(approvalGetMatch[1]!)}&client_id=${encodeURIComponent(auth.client_id)}`
    );
  }

  // --- POST /v1/approvals/:id/cancel ---
  const approvalCancelMatch = path.match(/^\/v1\/approvals\/([^/]+)\/cancel$/);
  if (method === "POST" && approvalCancelMatch) {
    const auth = await authenticateAgentRequest(request, env, "approval:cancel");
    requireScope(auth.scopes, "approval:cancel");
    const stub = getCoordinatorStub(env);
    return stub.fetch("http://do/internal/approvals/cancel", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        approval_id: approvalCancelMatch[1]!,
        client_id: auth.client_id,
      }),
    });
  }

  throw new PostkeyError(404, "NOT_FOUND", `Route not found: ${method} ${path}`);
}
