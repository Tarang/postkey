import type { JsonRpcNotification, JsonRpcRequest, JsonRpcResponse } from "./types.js";

const ALLOWED_EXPLORER_HOSTS = new Set<string>([
  "basescan.org",
  "sepolia.basescan.org",
  "arbiscan.io",
  "sepolia.arbiscan.io",
]);

export interface HostContext {
  theme?: "light" | "dark";
}

export interface ToolResultPayload {
  structuredContent?: Record<string, unknown>;
  content?: Array<{ type: string; text?: string }>;
  isError?: boolean;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export function isAllowedExplorerUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return false;
    if (!ALLOWED_EXPLORER_HOSTS.has(parsed.hostname.toLowerCase())) return false;
    if (!/^\/tx\/0x[0-9a-fA-F]{64}$/.test(parsed.pathname)) return false;
    return true;
  } catch {
    return false;
  }
}

export class McpAppBridge {
  private nextId = 1;
  private pending = new Map<number, PendingRpc>();
  private initialized = false;
  private standalone = false;
  private toolResultListeners: Array<(payload: ToolResultPayload) => void> = [];
  private contextListeners: Array<(ctx: HostContext) => void> = [];
  private readonly targetWindow: Window | null;
  private readonly boundOnMessage: (event: MessageEvent) => void;

  constructor(targetWindow?: Window | null) {
    this.targetWindow =
      targetWindow !== undefined
        ? targetWindow
        : typeof window !== "undefined" && window.parent && window.parent !== window
          ? window.parent
          : null;
    this.standalone = this.targetWindow === null;
    this.boundOnMessage = (event: MessageEvent) => this.handleMessage(event);
    if (typeof window !== "undefined") {
      window.addEventListener("message", this.boundOnMessage);
    }
  }

  public isStandalone(): boolean {
    return this.standalone || !this.initialized;
  }

  public destroy(): void {
    if (typeof window !== "undefined") {
      window.removeEventListener("message", this.boundOnMessage);
    }
    for (const [, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(new Error("Bridge destroyed"));
    }
    this.pending.clear();
  }

  public onToolResult(listener: (payload: ToolResultPayload) => void): void {
    this.toolResultListeners.push(listener);
  }

  public onHostContextChanged(listener: (ctx: HostContext) => void): void {
    this.contextListeners.push(listener);
  }

  public async initialize(timeoutMs = 2500): Promise<boolean> {
    if (!this.targetWindow) {
      this.standalone = true;
      return false;
    }
    try {
      const result = (await this.sendRequest(
        "ui/initialize",
        {
          protocolVersion: "2026-01-26",
          appInfo: { name: "postkey-approval-card", version: "0.1.0" },
          appCapabilities: {},
        },
        timeoutMs
      )) as { hostContext?: HostContext } | undefined;

      this.initialized = true;
      this.standalone = false;
      this.sendNotification("ui/notifications/initialized", {});
      if (result?.hostContext) {
        for (const fn of this.contextListeners) {
          fn(result.hostContext);
        }
      }
      return true;
    } catch {
      this.standalone = true;
      return false;
    }
  }

  public async callTool(
    name: "ui_approval_status" | "ui_cancel_approval",
    args: Record<string, unknown>,
    timeoutMs = 8000
  ): Promise<ToolResultPayload> {
    if (!this.targetWindow || !this.initialized) {
      throw new Error("MCP Apps host bridge unavailable");
    }
    const result = await this.sendRequest(
      "tools/call",
      {
        name,
        arguments: args,
      },
      timeoutMs
    );
    return (result ?? {}) as ToolResultPayload;
  }

  public async openLink(params: { url: string }): Promise<boolean> {
    if (!isAllowedExplorerUrl(params.url)) {
      throw new Error("Blocked disallowed explorer URL");
    }
    if (!this.targetWindow || !this.initialized) {
      return false;
    }
    await this.sendRequest("ui/open-link", { url: params.url }, 5000);
    return true;
  }

  private sendRequest(
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number
  ): Promise<unknown> {
    return new Promise((resolve, reject) => {
      if (!this.targetWindow) {
        reject(new Error("No parent host window"));
        return;
      }
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Host RPC timeout for ${method}`));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer });
      const msg: JsonRpcRequest = { jsonrpc: "2.0", id, method, params };
      this.targetWindow.postMessage(msg, "*");
    });
  }

  private sendNotification(method: string, params: Record<string, unknown>): void {
    if (!this.targetWindow) return;
    const msg: JsonRpcNotification = { jsonrpc: "2.0", method, params };
    this.targetWindow.postMessage(msg, "*");
  }

  private handleMessage(event: MessageEvent): void {
    if (this.targetWindow && event.source && event.source !== this.targetWindow) {
      return;
    }
    const data = event.data as Record<string, unknown> | null;
    if (!data || typeof data !== "object" || data["jsonrpc"] !== "2.0") {
      return;
    }

    if (
      !("method" in data) &&
      "id" in data &&
      (typeof data["id"] === "number" || typeof data["id"] === "string")
    ) {
      const resp = data as unknown as JsonRpcResponse;
      const numericId = typeof resp.id === "number" ? resp.id : Number(resp.id);
      const pending = this.pending.get(numericId);
      if (!pending) return;
      this.pending.delete(numericId);
      clearTimeout(pending.timer);
      if (resp.error) {
        pending.reject(new Error(resp.error.message || "Host RPC error"));
      } else {
        pending.resolve(resp.result);
      }
      return;
    }

    if (typeof data["method"] === "string") {
      const method = data["method"];
      const params = (data["params"] ?? {}) as Record<string, unknown>;
      // Acknowledge host-to-app JSON-RPC requests (e.g. ping / ui/resource-teardown) cleanly
      if ("id" in data && (typeof data["id"] === "number" || typeof data["id"] === "string")) {
        if (this.targetWindow) {
          this.targetWindow.postMessage({ jsonrpc: "2.0", id: data["id"], result: {} }, "*");
        }
        if (method === "ui/resource-teardown") {
          this.destroy();
        }
        return;
      }
      if (method === "ui/notifications/tool-result") {
        const inner =
          params["result"] && typeof params["result"] === "object"
            ? (params["result"] as ToolResultPayload)
            : (params as unknown as ToolResultPayload);
        for (const fn of this.toolResultListeners) {
          fn(inner);
        }
      } else if (method === "ui/notifications/host-context-changed") {
        const ctx = params as HostContext;
        for (const fn of this.contextListeners) {
          fn(ctx);
        }
      }
    }
  }
}
