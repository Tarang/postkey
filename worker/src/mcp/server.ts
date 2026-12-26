import { authenticateAgentRequest } from "../auth/middleware.js";
import { requireScope } from "../auth/scopes.js";
import { bytesToHex, randomId, sha256, utf8ToBytes } from "../crypto/encoding.js";
import { getCoordinatorStub } from "../do/coordinator.js";
import { inspectTarget } from "../providers/inspect.js";
import {
  buildPortfolioPayload,
  buildQuoteAndPersist,
  fetchPendingNonceHintForQuote,
  getCoordinatorLocalState,
} from "../routes/agent.js";
import { formatApprovalPlainText, sanitizeAgentReason } from "../sanitize.js";
import { PostkeyError, type ApprovalSummary, type Env } from "../types.js";
import {
  WIDGET_HTML,
  WIDGET_META_CSP,
  WIDGET_MIME_TYPE,
  WIDGET_URI,
} from "./widget.js";

export const MCP_PROTOCOL_VERSION = "2026-07-28";

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  "2026-07-28",
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;

function negotiateProtocolVersion(requested?: string | null): string {
  if (
    typeof requested === "string" &&
    (SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
  ) {
    return requested;
  }
  return MCP_PROTOCOL_VERSION;
}

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

/**
 * Exact MCP tool registry per DESIGN.md §7.1:
 * - Exactly 5 model-facing tools (NO wallet_call!):
 *   1. wallet_portfolio
 *   2. wallet_inspect
 *   3. wallet_quote (transfer | swap ONLY)
 *   4. wallet_request_approval (declares `_meta.ui.resourceUri: "ui://postkey/approval"` on the tool definition!)
 *   5. wallet_status (immediate non-blocking response with `poll_after_ms`)
 * - Exactly 2 app-only widget tools (`_meta.ui.visibility: ["app"]`):
 *   6. ui_approval_status (`readOnlyHint: true`)
 *   7. ui_cancel_approval (`readOnlyHint: false`)
 */
export const MCP_TOOLS = [
  {
    name: "wallet_portfolio",
    description:
      "Check ETH and listed tokens on Base, Arbitrum and their Sepolia test networks by default. Request Polygon separately to read POL and Polygon USDT (USDT0). Missing balances cannot establish that a wallet is empty.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        chain: {
          type: "string",
          description: "Optional network (base, arbitrum, base-sepolia, arbitrum-sepolia). Use 'polygon' or '137' for read-only Polygon balances.",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "wallet_inspect",
    description:
      "Inspect a recipient address or contract on a chain and return bounded, sanitized risk flags and address-book status.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["chain", "target"],
      properties: {
        chain: { type: "string", description: "Chain slug or chain ID." },
        target: { type: "string", description: "0x-prefixed EVM address to inspect." },
      },
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "wallet_quote",
    description:
      "Create a bounded quote for a typed transfer or exact-input swap (arbitrary contract calls are not supported).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["action", "chain"],
      properties: {
        action: {
          type: "string",
          enum: ["transfer", "swap"],
          description: "Typed action kind: 'transfer' or 'swap' only.",
        },
        chain: { type: "string", description: "Chain slug (e.g. base-sepolia, arbitrum-sepolia, base, arbitrum)." },
        token: { type: "string", description: "Canonical token symbol or asset_id (for transfer)." },
        recipient: { type: "string", description: "0x EVM recipient address (for transfer)." },
        amount: { type: "string", description: "Decimal amount string (for transfer or swap)." },
        asset_in: { type: "string", description: "Input canonical token symbol or asset_id (for swap)." },
        asset_out: { type: "string", description: "Output canonical token symbol or asset_id (for swap)." },
        amount_in: { type: "string", description: "Decimal input amount string (for swap)." },
        slippage_bps: {
          type: "integer",
          minimum: 1,
          maximum: 500,
          description: "Optional max slippage in basis points (1..500, default 50).",
        },
        idempotency_key: { type: "string", description: "Optional caller idempotency key." },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "wallet_request_approval",
    description:
      "Submit a quoted transfer or swap to the owner's Postkey mobile app for hardware-backed biometric clear-signing approval. Returns immediately with approval_id and request_code.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["quote_id"],
      properties: {
        quote_id: { type: "string", description: "Quote ID returned by wallet_quote." },
        reason: {
          type: "string",
          maxLength: 160,
          description: "Optional short explanation displayed as untrusted context on the phone.",
        },
        idempotency_key: { type: "string", description: "Optional caller idempotency key." },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    _meta: {
      ui: {
        resourceUri: WIDGET_URI,
      },
    },
  },
  {
    name: "wallet_status",
    description:
      "Immediately check the current state of an approval request (non-blocking). Respect poll_after_ms before polling again.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["approval_id"],
      properties: {
        approval_id: { type: "string", description: "Approval ID returned by wallet_request_approval." },
      },
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  // --- App-Only SEP-1865 Widget Tools (hidden from LLM via _meta.ui.visibility: ["app"]) ---
  {
    name: "ui_approval_status",
    description: "App-only widget status poller for the Postkey approval status card.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["approval_id"],
      properties: {
        approval_id: { type: "string" },
      },
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    _meta: {
      ui: {
        visibility: ["app"],
      },
    },
  },
  {
    name: "ui_cancel_approval",
    description: "App-only widget action allowing the user to cancel a pending approval request.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["approval_id"],
      properties: {
        approval_id: { type: "string" },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    _meta: {
      ui: {
        visibility: ["app"],
      },
    },
  },
] as const;

export const MCP_RESOURCES = [
  {
    uri: WIDGET_URI,
    name: "Postkey Approval Status Card",
    description:
      "Minimal, read-only + cancel-only SEP-1865 approval status card (zero deposit QR, zero Approve button).",
    mimeType: WIDGET_MIME_TYPE,
    _meta: {
      ui: {
        csp: WIDGET_META_CSP,
      },
    },
  },
] as const;

function rpcResult(
  id: string | number | null | undefined,
  result: unknown,
  protocolVersion = MCP_PROTOCOL_VERSION
): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: id ?? null,
      result,
    }),
    {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "mcp-protocol-version": protocolVersion,
      },
    }
  );
}

function rpcError(
  id: string | number | null | undefined,
  code: number,
  message: string,
  data?: unknown,
  httpStatus = 200,
  protocolVersion = MCP_PROTOCOL_VERSION
): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: id ?? null,
      error: {
        code,
        message,
        ...(data !== undefined ? { data } : {}),
      },
    }),
    {
      status: httpStatus,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "mcp-protocol-version": protocolVersion,
      },
    }
  );
}

function toolErrorResult(code: string, message: string): Record<string, unknown> {
  return {
    isError: true,
    content: [{ type: "text", text: `Error [${code}]: ${message}` }],
    structuredContent: { error: { code, message } },
  };
}

/**
 * Stateless Streamable HTTP MCP 2026-07-28 endpoint (`POST /mcp`).
 * Never depends on MCP session lifetimes — every request authenticates synchronously against DO.
 */
export async function handleMcpRequest(request: Request, env: Env): Promise<Response> {
  if (request.method === "GET") {
    // Stateless Streamable HTTP server: SSE GET stream not required; return 405 cleanly per MCP spec
    return new Response(JSON.stringify({ error: "Use POST /mcp for stateless Streamable HTTP JSON-RPC" }), {
      status: 405,
      headers: {
        "content-type": "application/json; charset=utf-8",
        allow: "POST, DELETE, OPTIONS",
      },
    });
  }

  if (request.method === "DELETE") {
    // Stateless MCP server: acknowledge client session teardown cleanly
    return new Response(null, { status: 204 });
  }

  if (request.method !== "POST") {
    return new Response(null, { status: 405, headers: { allow: "POST, DELETE, OPTIONS" } });
  }

  // Authenticate Bearer synchronously against DO on EVERY MCP call!
  const auth = await authenticateAgentRequest(request, env);
  const headerProtocolVersion = negotiateProtocolVersion(
    request.headers.get("mcp-protocol-version")
  );

  let parsedBody: unknown;
  try {
    parsedBody = await request.json();
  } catch {
    return rpcError(null, -32700, "Parse error: invalid JSON", undefined, 200, headerProtocolVersion);
  }

  // Handle JSON-RPC 2.0 batch arrays (used by MCP 2025-03-26 Streamable HTTP clients)
  if (Array.isArray(parsedBody)) {
    if (parsedBody.length === 0 || parsedBody.length > 20) {
      return rpcError(
        null,
        -32600,
        "Invalid JSON-RPC 2.0 batch (must contain 1..20 items)",
        undefined,
        200,
        headerProtocolVersion
      );
    }
    const responses: Record<string, unknown>[] = [];
    let batchProtocolVersion = headerProtocolVersion;
    for (const item of parsedBody) {
      const outcome = await dispatchSingleMcpMessage(item, auth, headerProtocolVersion, request, env);
      if (outcome.kind === "response") {
        responses.push(outcome.payload);
        batchProtocolVersion = outcome.protocolVersion;
      }
    }
    if (responses.length === 0) {
      return new Response(null, {
        status: 202,
        headers: { "mcp-protocol-version": batchProtocolVersion },
      });
    }
    return new Response(JSON.stringify(responses), {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "mcp-protocol-version": batchProtocolVersion,
      },
    });
  }

  const outcome = await dispatchSingleMcpMessage(
    parsedBody,
    auth,
    headerProtocolVersion,
    request,
    env
  );
  if (outcome.kind === "notification") {
    return new Response(null, {
      status: 202,
      headers: { "mcp-protocol-version": outcome.protocolVersion },
    });
  }
  return new Response(JSON.stringify(outcome.payload), {
    status: 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "mcp-protocol-version": outcome.protocolVersion,
    },
  });
}

type McpDispatchOutcome =
  | { kind: "notification"; protocolVersion: string }
  | { kind: "response"; payload: Record<string, unknown>; protocolVersion: string };

async function dispatchSingleMcpMessage(
  raw: unknown,
  auth: Awaited<ReturnType<typeof authenticateAgentRequest>>,
  headerProtocolVersion: string,
  request: Request,
  env: Env
): Promise<McpDispatchOutcome> {
  const rpc = raw as Partial<JsonRpcRequest> | null;
  if (!rpc || typeof rpc !== "object" || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
    return {
      kind: "response",
      protocolVersion: headerProtocolVersion,
      payload: {
        jsonrpc: "2.0",
        id: rpc && typeof rpc === "object" && "id" in rpc ? (rpc.id ?? null) : null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(rpc, "id") && rpc.id !== undefined;
  // Any JSON-RPC 2.0 request omitting `id` (or notifications/* with null/omitted id) is a notification -> 202 empty body
  if (!hasId || (rpc.method.startsWith("notifications/") && rpc.id === null)) {
    return { kind: "notification", protocolVersion: headerProtocolVersion };
  }

  const params =
    rpc.params && typeof rpc.params === "object" && !Array.isArray(rpc.params)
      ? rpc.params
      : {};

  switch (rpc.method) {
    case "initialize": {
      const requestedVersion =
        typeof params["protocolVersion"] === "string"
          ? params["protocolVersion"]
          : request.headers.get("mcp-protocol-version");
      const negotiated = negotiateProtocolVersion(requestedVersion);
      return {
        kind: "response",
        protocolVersion: negotiated,
        payload: {
          jsonrpc: "2.0",
          id: rpc.id ?? null,
          result: {
            protocolVersion: negotiated,
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
            serverInfo: {
              name: "postkey-wallet-gateway",
              version: "0.1.0",
            },
          },
        },
      };
    }

    case "ping": {
      return {
        kind: "response",
        protocolVersion: headerProtocolVersion,
        payload: { jsonrpc: "2.0", id: rpc.id ?? null, result: {} },
      };
    }

    case "tools/list": {
      return {
        kind: "response",
        protocolVersion: headerProtocolVersion,
        payload: { jsonrpc: "2.0", id: rpc.id ?? null, result: { tools: MCP_TOOLS } },
      };
    }

    case "resources/list": {
      return {
        kind: "response",
        protocolVersion: headerProtocolVersion,
        payload: { jsonrpc: "2.0", id: rpc.id ?? null, result: { resources: MCP_RESOURCES } },
      };
    }

    case "resources/read": {
      const uri = String(params["uri"] ?? "");
      if (uri !== WIDGET_URI) {
        return {
          kind: "response",
          protocolVersion: headerProtocolVersion,
          payload: {
            jsonrpc: "2.0",
            id: rpc.id ?? null,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          },
        };
      }
      return {
        kind: "response",
        protocolVersion: headerProtocolVersion,
        payload: {
          jsonrpc: "2.0",
          id: rpc.id ?? null,
          result: {
            contents: [
              {
                uri: WIDGET_URI,
                mimeType: WIDGET_MIME_TYPE,
                text: WIDGET_HTML,
                _meta: {
                  ui: {
                    csp: WIDGET_META_CSP,
                  },
                },
              },
            ],
          },
        },
      };
    }

    case "tools/call": {
      const toolName = String(params["name"] ?? "");
      const rawArgs = params["arguments"];
      const args =
        rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)
          ? (rawArgs as Record<string, unknown>)
          : {};

      try {
        const result = await executeMcpTool(toolName, args, auth, env);
        return {
          kind: "response",
          protocolVersion: headerProtocolVersion,
          payload: { jsonrpc: "2.0", id: rpc.id ?? null, result },
        };
      } catch (err) {
        if (err instanceof PostkeyError) {
          return {
            kind: "response",
            protocolVersion: headerProtocolVersion,
            payload: {
              jsonrpc: "2.0",
              id: rpc.id ?? null,
              result: toolErrorResult(err.code, err.message),
            },
          };
        }
        const msg = err instanceof Error ? err.message : "Tool execution failed";
        return {
          kind: "response",
          protocolVersion: headerProtocolVersion,
          payload: {
            jsonrpc: "2.0",
            id: rpc.id ?? null,
            result: toolErrorResult("INTERNAL_ERROR", msg),
          },
        };
      }
    }

    default:
      return {
        kind: "response",
        protocolVersion: headerProtocolVersion,
        payload: {
          jsonrpc: "2.0",
          id: rpc.id ?? null,
          error: { code: -32601, message: `Method not found: ${rpc.method}` },
        },
      };
  }
}

async function executeMcpTool(
  toolName: string,
  args: Record<string, unknown>,
  auth: Awaited<ReturnType<typeof authenticateAgentRequest>>,
  env: Env
): Promise<Record<string, unknown>> {
  const stub = getCoordinatorStub(env);

  switch (toolName) {
    case "wallet_portfolio": {
      requireScope(auth.scopes, "portfolio:read");
      const chain = args["chain"];
      if (chain !== undefined && (typeof chain !== "string" || !chain.trim())) {
        throw new PostkeyError(400, "INVALID_REQUEST", "Choose a supported network or omit the chain filter.");
      }
      const portfolio = await buildPortfolioPayload(env, chain);
      const lines: string[] = [];
      if (!portfolio.pocket_address) {
        lines.push("No wallet is connected. Connect Postkey on your iPhone before checking balances.");
      } else {
        lines.push(`Wallet ${portfolio.pocket_address} (${portfolio.pocket_mode}) · Frozen: ${portfolio.frozen}`);
        if (portfolio.chains.some(c => c.warnings?.includes("NETWORK_UNVERIFIED"))) {
          lines.push("Couldn’t verify the Polygon network. No balances were read.");
        } else if (portfolio.status !== "available") {
          lines.push("Some balances are unavailable. Try again later.");
        }
        lines.push(portfolio.coverage_note);
        for (const c of portfolio.chains) {
          const amounts = [c.native, ...c.tokens, ...c.dust_tokens].map(t =>
            t.available ? `${t.balance} ${t.symbol}` : `${t.symbol} unavailable`
          );
          lines.push(`- ${c.chain}${c.is_testnet ? " (test network)" : ""}: ${amounts.join(", ")}`);
        }
      }
      return {
        content: [{ type: "text", text: lines.join("\n") }],
        structuredContent: portfolio,
      };
    }

    case "wallet_inspect": {
      requireScope(auth.scopes, "inspect:read");
      const chain = String(args["chain"] ?? "");
      const target = String(args["target"] ?? "");
      const state = await getCoordinatorLocalState(env);
      const res = await inspectTarget(env, chain, target, {
        pocketAddress: state.pocket?.pocket_address,
        externalVaultAddress: state.external_vault_address ?? undefined,
        addressBook: state.address_book,
      });
      const text = [
        `Inspect ${res.target} on ${res.chain}:`,
        `Type: ${res.recipient_type} | Status: ${res.recipient_status} | Contract verified: ${res.contract_verified}`,
        `In address book: ${res.in_address_book} | Own vault: ${res.is_external_vault}`,
        `Warnings: ${res.warnings.length > 0 ? res.warnings.join(", ") : "none"}`,
      ].join("\n");
      return {
        content: [{ type: "text", text }],
        structuredContent: { ...res, frozen: state.frozen },
      };
    }

    case "wallet_quote": {
      requireScope(auth.scopes, "quote:create");
      const idem =
        typeof args["idempotency_key"] === "string" && args["idempotency_key"].trim()
          ? args["idempotency_key"].trim()
          : randomId("mcpq");
      const resp = await buildQuoteAndPersist(env, {
        clientId: auth.client_id,
        idempotencyKey: idem,
        body: args,
      });
      const data = (await resp.json()) as Record<string, unknown>;
      if (!resp.ok) {
        const err = (data["error"] ?? {}) as { code?: string; message?: string };
        return toolErrorResult(err.code || "QUOTE_FAILED", err.message || "Quote failed");
      }
      const text =
        data["action"] === "swap"
          ? `Quote ${data["quote_id"]} on ${data["chain"]}: Swap ${data["amount_in"]} -> est ${data["expected_out"]} (min ${data["minimum_out"]}), est fee ${data["estimated_fee_native"]} (~$${data["estimated_fee_usd"]}), expires in ${data["expires_in"]}s.`
          : `Quote ${data["quote_id"]} on ${data["chain"]}: Transfer ${data["amount_in"]}, est fee ${data["estimated_fee_native"]} (~$${data["estimated_fee_usd"]}), expires in ${data["expires_in"]}s.`;
      return {
        content: [{ type: "text", text }],
        structuredContent: data,
      };
    }

    case "wallet_request_approval": {
      requireScope(auth.scopes, "approval:request");
      const quoteId = String(args["quote_id"] ?? "").trim();
      const reason = sanitizeAgentReason(args["reason"]);
      const idem =
        typeof args["idempotency_key"] === "string" && args["idempotency_key"].trim()
          ? args["idempotency_key"].trim()
          : `mcp_approval_${quoteId}`;
      const payload = { quote_id: quoteId, ...(reason ? { reason } : {}) };
      const requestHash = bytesToHex(sha256(utf8ToBytes(JSON.stringify(payload))));
      const chainNonceHint = await fetchPendingNonceHintForQuote(env, quoteId);

      const resp = await stub.fetch("http://do/internal/approvals", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          client_id: auth.client_id,
          client_name: auth.client_name,
          idempotency_key: idem,
          request_hash: requestHash,
          quote_id: quoteId,
          reason,
          chain_nonce_hint: chainNonceHint,
        }),
      });
      const data = (await resp.json()) as Record<string, unknown>;
      if (!resp.ok) {
        const err = (data["error"] ?? {}) as { code?: string; message?: string };
        return toolErrorResult(err.code || "APPROVAL_FAILED", err.message || "Approval request failed");
      }

      const plainText = formatApprovalPlainText({
        approval_id: String(data["approval_id"]),
        request_code: String(data["request_code"]),
        state: String(data["state"]),
        summary: data["summary"] as ApprovalSummary,
        expires_in: Number(data["expires_in"] ?? 0),
        poll_after_ms: Number(data["poll_after_ms"] ?? 2500),
      });

      return {
        content: [{ type: "text", text: plainText }],
        structuredContent: data,
      };
    }

    case "wallet_status":
    case "ui_approval_status": {
      requireScope(auth.scopes, "approval:read");
      const approvalId = String(args["approval_id"] ?? "").trim();
      if (!approvalId) {
        throw new PostkeyError(400, "INVALID_REQUEST", "approval_id is required");
      }
      const resp = await stub.fetch(
        `http://do/internal/approvals/get?approval_id=${encodeURIComponent(approvalId)}&client_id=${encodeURIComponent(auth.client_id)}`
      );
      const data = (await resp.json()) as Record<string, unknown>;
      if (!resp.ok) {
        const err = (data["error"] ?? {}) as { code?: string; message?: string };
        return toolErrorResult(err.code || "APPROVAL_NOT_FOUND", err.message || "Approval not found");
      }
      const plainText = formatApprovalPlainText({
        approval_id: String(data["approval_id"]),
        request_code: String(data["request_code"]),
        state: String(data["state"]),
        summary: data["summary"] as ApprovalSummary,
        expires_in: Number(data["expires_in"] ?? 0),
        poll_after_ms: Number(data["poll_after_ms"] ?? 0),
        tx_hash: typeof data["tx_hash"] === "string" ? data["tx_hash"] : undefined,
        user_op_hash: typeof data["user_op_hash"] === "string" ? data["user_op_hash"] : undefined,
        explorer_url: typeof data["explorer_url"] === "string" ? data["explorer_url"] : undefined,
      });
      return {
        content: [{ type: "text", text: plainText }],
        structuredContent: data,
      };
    }

    case "ui_cancel_approval": {
      requireScope(auth.scopes, "approval:cancel");
      const approvalId = String(args["approval_id"] ?? "").trim();
      if (!approvalId) {
        throw new PostkeyError(400, "INVALID_REQUEST", "approval_id is required");
      }
      const resp = await stub.fetch("http://do/internal/approvals/cancel", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          approval_id: approvalId,
          client_id: auth.client_id,
        }),
      });
      const data = (await resp.json()) as Record<string, unknown>;
      if (!resp.ok) {
        const err = (data["error"] ?? {}) as { code?: string; message?: string };
        return toolErrorResult(err.code || "CANCEL_FAILED", err.message || "Cancel failed");
      }
      const plainText = formatApprovalPlainText({
        approval_id: String(data["approval_id"]),
        request_code: String(data["request_code"]),
        state: String(data["state"]),
        summary: data["summary"] as ApprovalSummary,
      });
      return {
        content: [{ type: "text", text: plainText }],
        structuredContent: data,
      };
    }

    default:
      throw new PostkeyError(
        400,
        "UNSUPPORTED_OPERATION",
        `Unknown or prohibited tool "${toolName}". Postkey exposes only 5 agent tools and 2 app-only widget tools (no wallet_call).`
      );
  }
}
