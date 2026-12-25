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
      "Read compact pocket balances across supported chains (Base, Arbitrum, Base Sepolia, Arbitrum Sepolia). Dust and unknown tokens are separated cleanly.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        chain: {
          type: "string",
          description: "Optional chain slug (base, arbitrum, base-sepolia, arbitrum-sepolia).",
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

function rpcResult(id: string | number | null | undefined, result: unknown): Response {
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
        "mcp-protocol-version": MCP_PROTOCOL_VERSION,
      },
    }
  );
}

function rpcError(
  id: string | number | null | undefined,
  code: number,
  message: string,
  data?: unknown,
  httpStatus = 200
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
        "mcp-protocol-version": MCP_PROTOCOL_VERSION,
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
        allow: "POST, OPTIONS",
      },
    });
  }

  if (request.method !== "POST") {
    return new Response(null, { status: 405, headers: { allow: "POST, OPTIONS" } });
  }

  // Authenticate Bearer synchronously against DO on EVERY MCP call!
  const auth = await authenticateAgentRequest(request, env);

  let rpc: JsonRpcRequest;
  try {
    rpc = (await request.json()) as JsonRpcRequest;
  } catch {
    return rpcError(null, -32700, "Parse error: invalid JSON");
  }

  if (!rpc || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
    return rpcError(rpc?.id ?? null, -32600, "Invalid JSON-RPC 2.0 request");
  }

  // Notifications have no id -> return 202 Accepted per MCP Streamable HTTP spec
  if (rpc.method.startsWith("notifications/") && rpc.id === undefined) {
    return new Response(null, {
      status: 202,
      headers: { "mcp-protocol-version": MCP_PROTOCOL_VERSION },
    });
  }

  switch (rpc.method) {
    case "initialize": {
      return rpcResult(rpc.id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
        },
        serverInfo: {
          name: "postkey-wallet-gateway",
          version: "0.1.0",
        },
      });
    }

    case "ping": {
      return rpcResult(rpc.id, {});
    }

    case "tools/list": {
      return rpcResult(rpc.id, { tools: MCP_TOOLS });
    }

    case "resources/list": {
      return rpcResult(rpc.id, { resources: MCP_RESOURCES });
    }

    case "resources/read": {
      const uri = String(rpc.params?.["uri"] ?? "");
      if (uri !== WIDGET_URI) {
        return rpcError(rpc.id, -32602, `Unknown resource URI: ${uri}`);
      }
      return rpcResult(rpc.id, {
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
      });
    }

    case "tools/call": {
      const toolName = String(rpc.params?.["name"] ?? "");
      const args = (rpc.params?.["arguments"] ?? {}) as Record<string, unknown>;

      try {
        const result = await executeMcpTool(toolName, args, auth, env);
        return rpcResult(rpc.id, result);
      } catch (err) {
        if (err instanceof PostkeyError) {
          return rpcResult(rpc.id, toolErrorResult(err.code, err.message));
        }
        const msg = err instanceof Error ? err.message : "Tool execution failed";
        return rpcResult(rpc.id, toolErrorResult("INTERNAL_ERROR", msg));
      }
    }

    default:
      return rpcError(rpc.id, -32601, `Method not found: ${rpc.method}`);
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
      const chain = typeof args["chain"] === "string" ? args["chain"] : undefined;
      const portfolio = await buildPortfolioPayload(env, chain);
      const chains = portfolio["chains"] as Array<{
        chain: string;
        native: { balance: string; symbol: string };
        tokens: Array<{ symbol: string; balance: string }>;
        dust_token_count: number;
      }>;
      const lines = [
        `Pocket: ${portfolio["pocket_address"] ?? "unpaired"} (${portfolio["pocket_mode"] ?? "none"}) | Frozen: ${portfolio["frozen"]}`,
        ...chains.map((c) => {
          const toks = c.tokens.map((t) => `${t.balance} ${t.symbol}`).join(", ");
          return `- ${c.chain}: ${c.native.balance} ${c.native.symbol}${toks ? `, ${toks}` : ""}${c.dust_token_count > 0 ? ` (+${c.dust_token_count} dust)` : ""}`;
        }),
      ];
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
