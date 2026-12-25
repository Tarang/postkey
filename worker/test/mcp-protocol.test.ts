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
});
