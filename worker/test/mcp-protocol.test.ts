import { describe, expect, it } from "vitest";
import { env as baseEnv } from "cloudflare:test";
import type { Env } from "../src/types.js";
import {
  createTestDevice,
  createTestWorkerEnv,
  mintStaticToken,
  pairTestDevice,
  workerFetch,
} from "./helpers.js";

async function mcpCall(
  env: Env,
  token: string,
  method: string,
  params?: Record<string, unknown>,
  id = 1
): Promise<{ status: number; body: Record<string, unknown> }> {
  const resp = await workerFetch(env, "/mcp", {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id,
      method,
      ...(params ? { params } : {}),
    }),
  });
  return { status: resp.status, body: (await resp.json()) as Record<string, unknown> };
}

describe("Stateless Streamable HTTP MCP 2026-07-28, Grok Bot Widget & OpenClaw Compatibility", () => {
  it("exposes EXACTLY 5 model-facing tools + 2 app-only SEP-1865 widget tools and NO wallet_call", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token } = await mintStaticToken(env, device);

    const init = await mcpCall(env, token, "initialize", {
      protocolVersion: "2026-07-28",
      clientInfo: { name: "grok-bot", version: "1.0" },
    });
    expect(init.status).toBe(200);
    expect((init.body["result"] as { protocolVersion: string }).protocolVersion).toBe("2026-07-28");

    const listed = await mcpCall(env, token, "tools/list");
    const tools = (listed.body["result"] as {
      tools: Array<{
        name: string;
        annotations?: { readOnlyHint?: boolean };
        _meta?: { ui?: { resourceUri?: string; visibility?: string[] } };
      }>;
    }).tools;

    const modelFacing = tools.filter((t) => !t._meta?.ui?.visibility?.includes("app"));
    const appOnly = tools.filter((t) => t._meta?.ui?.visibility?.includes("app"));

    expect(modelFacing.map((t) => t.name)).toEqual([
      "wallet_portfolio",
      "wallet_inspect",
      "wallet_quote",
      "wallet_request_approval",
      "wallet_status",
    ]);
    expect(appOnly.map((t) => t.name)).toEqual(["ui_approval_status", "ui_cancel_approval"]);
    expect(tools.some((t) => t.name === "wallet_call")).toBe(false);

    // wallet_request_approval MUST declare _meta.ui.resourceUri on tool definition!
    const reqTool = tools.find((t) => t.name === "wallet_request_approval")!;
    expect(reqTool._meta?.ui?.resourceUri).toBe("ui://postkey/approval");

    // App-only hints per brief
    const uiStatus = appOnly.find((t) => t.name === "ui_approval_status")!;
    const uiCancel = appOnly.find((t) => t.name === "ui_cancel_approval")!;
    expect(uiStatus.annotations?.readOnlyHint).toBe(true);
    expect(uiCancel.annotations?.readOnlyHint).toBe(false);
  });

  it("serves SEP-1865 widget resource ui://postkey/approval with strict CSP and zero deposit QR / Approve button", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token } = await mintStaticToken(env, device);

    const resList = await mcpCall(env, token, "resources/list");
    const resources = (resList.body["result"] as { resources: Array<{ uri: string; mimeType: string }> }).resources;
    expect(resources).toHaveLength(1);
    expect(resources[0]!.uri).toBe("ui://postkey/approval");
    expect(resources[0]!.mimeType).toBe("text/html;profile=mcp-app");

    const resRead = await mcpCall(env, token, "resources/read", { uri: "ui://postkey/approval" });
    const content = (resRead.body["result"] as {
      contents: Array<{
        uri: string;
        mimeType: string;
        text: string;
        _meta: { ui: { csp: { connectDomains: string[]; resourceDomains: string[] } } };
      }>;
    }).contents[0]!;

    expect(content.mimeType).toBe("text/html;profile=mcp-app");
    expect(content._meta.ui.csp).toEqual({ connectDomains: [], resourceDomains: [] });
    expect(content.text).toContain("connect-src 'none'");
    expect(content.text).not.toMatch(/deposit\s*qr/i);
    expect(content.text).not.toMatch(/approve\s*request/i);
  });

  it("completes full stateless MCP flow with immediate non-blocking wallet_status, OpenClaw plain-text fallback, and Grok Bot ui_cancel_approval", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token } = await mintStaticToken(env, device);

    // Prohibited wallet_call returns clean tool error
    const callBlocked = await mcpCall(env, token, "tools/call", {
      name: "wallet_call",
      arguments: { to: "0x1111111111111111111111111111111111111111", data: "0xdeadbeef" },
    });
    expect((callBlocked.body["result"] as { isError: boolean }).isError).toBe(true);

    // 1. wallet_quote (transfer)
    const quoteRes = await mcpCall(env, token, "tools/call", {
      name: "wallet_quote",
      arguments: {
        action: "transfer",
        chain: "base-sepolia",
        token: "USDC",
        recipient: "0x6666666666666666666666666666666666666666",
        amount: "25.00",
      },
    });
    const quoteResult = quoteRes.body["result"] as {
      content: Array<{ text: string }>;
      structuredContent: { quote_id: string };
    };
    expect(quoteResult.content[0]!.text).toContain("Quote q_");
    const quoteId = quoteResult.structuredContent.quote_id;

    // 2. wallet_request_approval (complete plain-text fallback for OpenClaw!)
    const reqRes = await mcpCall(env, token, "tools/call", {
      name: "wallet_request_approval",
      arguments: { quote_id: quoteId, reason: "Test payment" },
    });
    const reqResult = reqRes.body["result"] as {
      content: Array<{ text: string }>;
      structuredContent: { approval_id: string; request_code: string; state: string; poll_after_ms: number };
    };
    expect(reqResult.structuredContent.state).toBe("PENDING_APPROVAL");
    expect(reqResult.structuredContent.poll_after_ms).toBeGreaterThan(0);
    // OpenClaw plain-text fallback contains approval_id, request_code, action, and wallet_status hint!
    expect(reqResult.content[0]!.text).toContain(reqResult.structuredContent.approval_id);
    expect(reqResult.content[0]!.text).toContain(reqResult.structuredContent.request_code);
    expect(reqResult.content[0]!.text).toContain("wallet_status");

    // 3. wallet_status MUST return immediately (non-blocking — NO 25s hang!)
    const startMs = Date.now();
    const statusRes = await mcpCall(env, token, "tools/call", {
      name: "wallet_status",
      arguments: { approval_id: reqResult.structuredContent.approval_id },
    });
    const elapsedMs = Date.now() - startMs;
    expect(elapsedMs).toBeLessThan(1000);
    const statusResult = statusRes.body["result"] as {
      structuredContent: { state: string; poll_after_ms: number };
    };
    expect(statusResult.structuredContent.state).toBe("PENDING_APPROVAL");
    expect(statusResult.structuredContent.poll_after_ms).toBeGreaterThanOrEqual(2000);

    // 4. Grok Bot widget calls app-only ui_approval_status & ui_cancel_approval
    const widgetStatus = await mcpCall(env, token, "tools/call", {
      name: "ui_approval_status",
      arguments: { approval_id: reqResult.structuredContent.approval_id },
    });
    expect(
      (widgetStatus.body["result"] as { structuredContent: { state: string } }).structuredContent.state
    ).toBe("PENDING_APPROVAL");

    const widgetCancel = await mcpCall(env, token, "tools/call", {
      name: "ui_cancel_approval",
      arguments: { approval_id: reqResult.structuredContent.approval_id },
    });
    expect(
      (widgetCancel.body["result"] as { structuredContent: { state: string } }).structuredContent.state
    ).toBe("CANCELLED");
  });

  it("negotiates MCP protocolVersion across 2025-03-26/2025-06-18/2025-11-25/2026-07-28, handles notifications/initialized 202, DELETE 204, and exposes CORS + WWW-Authenticate headers", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token } = await mintStaticToken(env, device);

    // Unauthenticated /mcp exposes WWW-Authenticate via CORS Access-Control-Expose-Headers
    const unauth = await workerFetch(env, "/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("access-control-allow-origin")).toBe("*");
    expect(unauth.headers.get("access-control-expose-headers")).toContain("WWW-Authenticate");
    expect(unauth.headers.get("www-authenticate")).toContain("oauth-protected-resource");

    // Negotiate older MCP protocol versions cleanly for Grok Bot / Claude / OpenClaw
    for (const ver of ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"]) {
      const resp = await workerFetch(env, "/mcp", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "mcp-protocol-version": ver,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: ver },
        }),
      });
      expect(resp.status).toBe(200);
      expect(resp.headers.get("mcp-protocol-version")).toBe(ver);
      expect(resp.headers.get("access-control-allow-origin")).toBe("*");
      const body = (await resp.json()) as { result: { protocolVersion: string } };
      expect(body.result.protocolVersion).toBe(ver);
    }

    // notifications/initialized MUST return 202 Accepted with empty body (even with id: null or omitted id)
    const notifResp = await workerFetch(env, "/mcp", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    expect(notifResp.status).toBe(202);
    expect(await notifResp.text()).toBe("");
    expect(notifResp.headers.get("mcp-protocol-version")).toBe("2025-06-18");

    // ping succeeds
    const ping = await mcpCall(env, token, "ping");
    expect(ping.status).toBe(200);
    expect(ping.body["result"]).toEqual({});

    // Any JSON-RPC object omitting `id` is treated as a notification (202 empty body)
    const idlessNotif = await workerFetch(env, "/mcp", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
    });
    expect(idlessNotif.status).toBe(202);
    expect(await idlessNotif.text()).toBe("");

    // JSON-RPC 2.0 batch arrays (MCP 2025-03-26 Streamable HTTP clients) work cleanly
    const batchResp = await workerFetch(env, "/mcp", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "mcp-protocol-version": "2025-03-26",
      },
      body: JSON.stringify([
        { jsonrpc: "2.0", method: "notifications/initialized" },
        { jsonrpc: "2.0", id: 10, method: "ping" },
        { jsonrpc: "2.0", id: 11, method: "resources/list" },
      ]),
    });
    expect(batchResp.status).toBe(200);
    const batchBody = (await batchResp.json()) as Array<{ id: number; result: Record<string, unknown> }>;
    expect(batchBody).toHaveLength(2);
    expect(batchBody[0]!.id).toBe(10);
    expect(batchBody[1]!.id).toBe(11);

    // Notification-only batch returns 202 empty body
    const notifBatch = await workerFetch(env, "/mcp", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify([{ jsonrpc: "2.0", method: "notifications/initialized" }]),
    });
    expect(notifBatch.status).toBe(202);
    expect(await notifBatch.text()).toBe("");

    // DELETE /mcp returns 204 cleanly for Streamable HTTP client teardown
    const delResp = await workerFetch(env, "/mcp", { method: "DELETE" });
    expect(delResp.status).toBe(204);
  });
});
