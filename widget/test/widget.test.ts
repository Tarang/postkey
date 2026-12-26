import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { JSDOM } from "jsdom";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createHash } from "node:crypto";
import { McpAppBridge, isAllowedExplorerUrl } from "../src/mcp-app-bridge.js";
import { PostkeyApprovalCardController } from "../src/card.js";
import type { ApprovalCardData } from "../src/types.js";

const SAMPLE_TRANSFER: ApprovalCardData = {
  approval_id: "a_01JPOSTKEY0000000000000001",
  request_code: "74-FOX-BLUE",
  state: "PENDING_APPROVAL",
  chain: "base-sepolia",
  chain_id: 84532,
  action: "transfer",
  summary: {
    action: "transfer",
    chain: "base-sepolia",
    chain_label: "Base Sepolia",
    asset_in_symbol: "USDC",
    amount_in: "50.00",
    recipient_display: "0x1111...2222",
    recipient_status: "NEW_RECIPIENT",
    estimated_fee_native: "0.000042 ETH",
    estimated_fee_usd: "0.14",
    warnings: ["NEW_RECIPIENT"],
  },
  expires_at: Math.floor(Date.now() / 1000) + 120,
  expires_in: 120,
  poll_after_ms: 2000,
};

describe("SEP-1865 built HTML bundle security invariants", () => {
  const htmlPath = resolve(import.meta.dirname, "../dist/index.html");
  const html = readFileSync(htmlPath, "utf8");

  it("enforces strict CSP with connect-src 'none' and exact SHA-256 script/style hashes", () => {
    expect(html).toContain("connect-src 'none'");
    expect(html).toContain("default-src 'none'");
    expect(html).toContain("img-src 'none'");
    expect(html).toContain("font-src 'none'");
    expect(html).toContain("object-src 'none'");
    expect(html).toContain("base-uri 'none'");
    expect(html).toContain("form-action 'none'");
    expect(html).not.toContain("unsafe-inline");
    expect(html).not.toContain("unsafe-eval");

    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
    expect(scriptMatch).toBeTruthy();
    expect(styleMatch).toBeTruthy();

    const scriptHash = createHash("sha256").update(scriptMatch![1]!, "utf8").digest("base64");
    const styleHash = createHash("sha256").update(styleMatch![1]!, "utf8").digest("base64");
    expect(html).toContain(`script-src 'sha256-${scriptHash}'`);
    expect(html).toContain(`style-src 'sha256-${styleHash}'`);
  });

  it("contains zero external resources, zero deposit QR, zero Approve button, zero security shield", () => {
    expect(html).not.toMatch(/https?:\/\/(?!basescan|sepolia|arbiscan)/i);
    expect(html).not.toMatch(/<link\b/i);
    expect(html).not.toMatch(/<img\b/i);
    expect(html).not.toMatch(/<svg\b/i);
    expect(html).not.toMatch(/deposit\s*qr/i);
    expect(html).not.toMatch(/receive\s*qr/i);
    expect(html).not.toMatch(/qr\s*code/i);
    expect(html).not.toMatch(/approve\s*request/i);
    expect(html).not.toMatch(/sign\s*transaction/i);
    expect(html).not.toMatch(/bearer\s+/i);
    expect(html).not.toMatch(/security\s*shield/i);
  });

  it("validates explorer URLs strictly", () => {
    expect(
      isAllowedExplorerUrl(
        "https://sepolia.basescan.org/tx/0x" + "ab".repeat(32)
      )
    ).toBe(true);
    expect(
      isAllowedExplorerUrl(
        "https://arbiscan.io/tx/0x" + "12".repeat(32)
      )
    ).toBe(true);
    expect(isAllowedExplorerUrl("javascript:alert(1)")).toBe(false);
    expect(isAllowedExplorerUrl("https://evil.example/tx/0x" + "ab".repeat(32))).toBe(false);
    expect(isAllowedExplorerUrl("http://basescan.org/tx/0x" + "ab".repeat(32))).toBe(false);
    expect(isAllowedExplorerUrl("https://basescan.org/address/0x" + "ab".repeat(20))).toBe(false);
  });
});

describe("PostkeyApprovalCardController runtime & SEP-1865 bridge", () => {
  let dom: JSDOM;
  let postedMessages: unknown[];
  let fakeParent: Window;

  beforeEach(() => {
    vi.useFakeTimers();
    dom = new JSDOM("<!doctype html><html><body><main id='app'></main></body></html>", {
      url: "https://sandbox.mcp-app.local/",
    });
    vi.stubGlobal("window", dom.window);
    vi.stubGlobal("document", dom.window.document);
    postedMessages = [];
    fakeParent = {
      postMessage: (msg: unknown) => {
        postedMessages.push(msg);
      },
    } as unknown as Window;
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    dom.window.close();
  });

  function replyFromHost(msg: Record<string, unknown>): void {
    dom.window.dispatchEvent(
      new dom.window.MessageEvent("message", {
        data: msg,
        source: fakeParent,
      })
    );
  }

  it("completes SEP-1865 handshake, renders approval card without Approve button, polls ui_approval_status, cancels via ui_cancel_approval", async () => {
    const root = dom.window.document.getElementById("app")!;
    const bridge = new McpAppBridge(fakeParent);
    const ctrl = new PostkeyApprovalCardController(root, bridge);

    const startPromise = ctrl.start();
    expect(postedMessages.length).toBe(1);
    const initReq = postedMessages[0] as { id: number; method: string };
    expect(initReq.method).toBe("ui/initialize");

    replyFromHost({
      jsonrpc: "2.0",
      id: initReq.id,
      result: { hostContext: { theme: "dark" } },
    });
    await startPromise;
    expect(dom.window.document.documentElement.classList.contains("theme-dark")).toBe(true);

    // Host sends initial tool-result
    replyFromHost({
      jsonrpc: "2.0",
      method: "ui/notifications/tool-result",
      params: { structuredContent: SAMPLE_TRANSFER },
    });

    expect(root.textContent).toContain("Transfer");
    expect(root.textContent).toContain("50.00 USDC");
    expect(root.textContent).toContain("74-FOX-BLUE");
    expect(root.textContent).toContain("New recipient");
    expect(root.textContent).toContain("Cancel request");
    expect(root.textContent).not.toMatch(/\bApprove\b/);

    // Verify polling via ui_approval_status
    postedMessages.length = 0;
    await vi.advanceTimersByTimeAsync(2100);
    expect(postedMessages.length).toBe(1);
    const pollReq = postedMessages[0] as { id: number; method: string; params: { name: string; arguments: { approval_id: string } } };
    expect(pollReq.method).toBe("tools/call");
    expect(pollReq.params.name).toBe("ui_approval_status");
    expect(pollReq.params.arguments.approval_id).toBe(SAMPLE_TRANSFER.approval_id);

    // Reply still pending -> backoff increases on consecutive unchanged states
    replyFromHost({
      jsonrpc: "2.0",
      id: pollReq.id,
      result: { structuredContent: SAMPLE_TRANSFER },
    });
    await Promise.resolve();

    // User clicks [Cancel request] -> invokes app-only ui_cancel_approval
    postedMessages.length = 0;
    const cancelBtn = root.querySelector("button.btn-cancel") as HTMLButtonElement;
    expect(cancelBtn).toBeTruthy();
    cancelBtn.click();
    expect(postedMessages.length).toBe(1);
    const cancelReq = postedMessages[0] as { id: number; method: string; params: { name: string } };
    expect(cancelReq.method).toBe("tools/call");
    expect(cancelReq.params.name).toBe("ui_cancel_approval");

    replyFromHost({
      jsonrpc: "2.0",
      id: cancelReq.id,
      result: { structuredContent: { ...SAMPLE_TRANSFER, state: "CANCELLED" } },
    });
    await Promise.resolve();
    await Promise.resolve();

    expect(root.textContent).toContain("Cancelled");
    expect(root.querySelector("button.btn-cancel")).toBeNull();
    ctrl.destroy();
  });

  it("opens block explorer links strictly through app.openLink (ui/open-link) and neutralizes XSS", async () => {
    const root = dom.window.document.getElementById("app")!;
    const bridge = new McpAppBridge(fakeParent);
    const ctrl = new PostkeyApprovalCardController(root, bridge);
    const p = ctrl.start();
    const initReq = postedMessages[0] as { id: number };
    replyFromHost({ jsonrpc: "2.0", id: initReq.id, result: {} });
    await p;

    const txHash = "0x" + "cd".repeat(32);
    const explorerUrl = `https://sepolia.basescan.org/tx/${txHash}`;
    const tagSmuggled = "Alice\u202E\u00AD\u034F\uFE0F\u{E0049}\u{E0047}<img src=x onerror=alert(1)>";
    replyFromHost({
      jsonrpc: "2.0",
      method: "ui/notifications/tool-result",
      params: {
        structuredContent: {
          ...SAMPLE_TRANSFER,
          state: "CONFIRMED",
          tx_hash: txHash,
          explorer_url: explorerUrl,
          summary: {
            ...SAMPLE_TRANSFER.summary,
            recipient_display: tagSmuggled,
          },
        },
      },
    });

    // No injected <img> element — rendered strictly via textContent, and BiDi/Tag/invisible Unicode stripped!
    expect(root.querySelector("img")).toBeNull();
    expect(root.textContent).toContain("Alice<img src=x onerror=alert(1)>");
    expect(root.textContent).not.toMatch(/[\u202E\u00AD\u034F\uFE0F\u{E0000}-\u{E007F}]/u);

    postedMessages.length = 0;
    const linkBtn = root.querySelector("button.btn-link") as HTMLButtonElement;
    expect(linkBtn).toBeTruthy();
    linkBtn.click();
    expect(postedMessages.length).toBe(1);
    const openReq = postedMessages[0] as { method: string; params: { url: string } };
    expect(openReq.method).toBe("ui/open-link");
    expect(openReq.params.url).toBe(explorerUrl);

    ctrl.destroy();
  });

  it("renders graceful fallback when host lacks MCP Apps (e.g. OpenClaw / standalone)", async () => {
    const root = dom.window.document.getElementById("app")!;
    const bridge = new McpAppBridge(null);
    const ctrl = new PostkeyApprovalCardController(root, bridge);
    await ctrl.start();
    expect(root.textContent).toContain("Open Postkey on your phone");
    expect(root.textContent).toContain("wallet_status");
    ctrl.destroy();
  });

  it("shows both swap amounts, readable warnings and a clear uncertain-delivery message", () => {
    const root = dom.window.document.getElementById("app")!;
    const ctrl = new PostkeyApprovalCardController(root, new McpAppBridge(null));
    ctrl.applyData({
      ...SAMPLE_TRANSFER,
      action: "swap",
      state: "SUBMISSION_UNKNOWN",
      summary: {
        ...SAMPLE_TRANSFER.summary,
        action: "swap",
        minimum_out: "0.0132",
        expected_out: "0.0134",
        asset_out_symbol: "ETH",
        recipient_status: "SELF_POCKET",
        warnings: ["HIGH_SLIPPAGE"],
      },
    });
    expect(root.textContent).toContain("Minimum return0.0132 ETH");
    expect(root.textContent).toContain("Estimated return0.0134 ETH");
    expect(root.textContent).toContain("Your wallet");
    expect(root.textContent).toContain("The exchange rate could change significantly");
    expect(root.textContent).toContain("Don’t try again");
    expect(root.querySelector("button")).toBeNull();
    ctrl.destroy();
  });

  it("preserves focus and a stable status region during live updates", async () => {
    const root = dom.window.document.getElementById("app")!;
    const ctrl = new PostkeyApprovalCardController(root, new McpAppBridge(fakeParent));
    const init = ctrl.start();
    const { id } = postedMessages[0] as { id: number };
    replyFromHost({ jsonrpc: "2.0", id, result: { hostContext: { theme: "light" } } });
    await init;
    ctrl.applyData(SAMPLE_TRANSFER);
    const status = root.querySelector("[role=status]");
    expect(status?.textContent).toBe("Review on phone");
    root.querySelector<HTMLButtonElement>(".btn-cancel")!.focus();
    ctrl.applyData({ ...SAMPLE_TRANSFER, expires_in: 110 });
    expect(document.activeElement).toBe(root.querySelector(".btn-cancel"));
    ctrl.applyData({ ...SAMPLE_TRANSFER, state: "CANCELLED" });
    expect(root.querySelector("[role=status]")).toBe(status);
    expect(status?.textContent).toBe("Cancelled");
    expect(root.querySelector("button")).toBeNull();
    ctrl.destroy();
  });

  it("starts polling cleanly even if host sends tool-result BEFORE ui/initialize resolves", async () => {
    const root = dom.window.document.getElementById("app")!;
    const bridge = new McpAppBridge(fakeParent);
    const ctrl = new PostkeyApprovalCardController(root, bridge);
    const startPromise = ctrl.start();

    // Deliver tool-result BEFORE responding to ui/initialize!
    replyFromHost({
      jsonrpc: "2.0",
      method: "ui/notifications/tool-result",
      params: { structuredContent: SAMPLE_TRANSFER },
    });

    const initReq = postedMessages[0] as { id: number };
    replyFromHost({ jsonrpc: "2.0", id: initReq.id, result: {} });
    await startPromise;

    postedMessages.length = 0;
    await vi.advanceTimersByTimeAsync(2100);
    expect(postedMessages.length).toBe(1);
    const pollReq = postedMessages[0] as { method: string; params: { name: string } };
    expect(pollReq.method).toBe("tools/call");
    expect(pollReq.params.name).toBe("ui_approval_status");
    ctrl.destroy();
  });
});
