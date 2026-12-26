import { isAllowedExplorerUrl, McpAppBridge, type HostContext, type ToolResultPayload } from "./mcp-app-bridge.js";
import type { ApprovalCardData, ApprovalState, RecipientStatus } from "./types.js";

const TERMINAL_STATES = new Set<ApprovalState>([
  "REJECTED",
  "CANCELLED",
  "EXPIRED_UNSIGNED",
  "REVERTED",
  "FINALIZED",
]);

const MAX_BACKOFF_MS = 15_000;
const MIN_POLL_MS = 2_000;
const CONFIRMED_POLL_MS = 10_000;

const DANGEROUS_UNICODE_RE =
  /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;

export function sanitizeText(value: unknown, maxLen = 96): string {
  if (typeof value !== "string") return "";
  const cleaned = value.replace(DANGEROUS_UNICODE_RE, "").trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

export function formatRecipientStatus(status: RecipientStatus | string): string {
  switch (status) {
    case "ADDRESS_BOOK":
      return "In address book";
    case "EXTERNAL_VAULT":
      return "Own external vault";
    case "SELF_POCKET":
      return "Own pocket";
    case "NEW_RECIPIENT":
      return "New recipient";
    case "UNVERIFIED_CONTRACT":
      return "Unverified contract";
    case "VERIFIED_CONTRACT":
      return "Verified contract";
    default:
      return "Unknown";
  }
}

export function formatStateLabel(state: ApprovalState): { label: string; tone: "pending" | "ok" | "warn" | "danger" } {
  switch (state) {
    case "QUOTED":
      return { label: "Quoted", tone: "pending" };
    case "PENDING_APPROVAL":
      return { label: "Awaiting phone", tone: "pending" };
    case "SIGNING":
      return { label: "Signing on phone", tone: "pending" };
    case "SIGNED":
      return { label: "Signed", tone: "pending" };
    case "SUBMITTED":
      return { label: "Broadcast", tone: "pending" };
    case "INCLUDED":
      return { label: "Included", tone: "ok" };
    case "CONFIRMED":
      return { label: "Confirmed", tone: "ok" };
    case "FINALIZED":
      return { label: "Finalized", tone: "ok" };
    case "SUBMISSION_UNKNOWN":
      return { label: "Broadcast unknown", tone: "warn" };
    case "EXPIRED_UNSIGNED":
      return { label: "Expired", tone: "warn" };
    case "CANCELLED":
      return { label: "Cancelled", tone: "warn" };
    case "REJECTED":
      return { label: "Rejected", tone: "danger" };
    case "REVERTED":
      return { label: "Reverted", tone: "danger" };
  }
}

export function computeStepIndex(state: ApprovalState): { index: number; failed: boolean } {
  switch (state) {
    case "QUOTED":
      return { index: 0, failed: false };
    case "PENDING_APPROVAL":
      return { index: 1, failed: false };
    case "SIGNING":
    case "SIGNED":
      return { index: 2, failed: false };
    case "SUBMITTED":
    case "INCLUDED":
      return { index: 3, failed: false };
    case "CONFIRMED":
    case "FINALIZED":
      return { index: 4, failed: false };
    case "SUBMISSION_UNKNOWN":
      return { index: 3, failed: true };
    case "REJECTED":
    case "CANCELLED":
    case "EXPIRED_UNSIGNED":
      return { index: 1, failed: true };
    case "REVERTED":
      return { index: 3, failed: true };
  }
}

export function extractApprovalData(payload: ToolResultPayload | Record<string, unknown>): ApprovalCardData | null {
  const candidate =
    payload && typeof payload === "object" && "structuredContent" in payload && payload.structuredContent
      ? (payload.structuredContent as Record<string, unknown>)
      : (payload as Record<string, unknown>);

  if (!candidate || typeof candidate !== "object") return null;
  if (typeof candidate["approval_id"] !== "string" || typeof candidate["state"] !== "string") {
    return null;
  }
  const summary = candidate["summary"] as Record<string, unknown> | undefined;
  if (!summary || typeof summary !== "object") return null;

  return {
    approval_id: sanitizeText(candidate["approval_id"], 64),
    request_code: sanitizeText(candidate["request_code"] ?? "", 32),
    state: candidate["state"] as ApprovalState,
    chain: sanitizeText(candidate["chain"] ?? "", 32),
    chain_id: typeof candidate["chain_id"] === "number" ? candidate["chain_id"] : 0,
    action: candidate["action"] === "swap" ? "swap" : "transfer",
    summary: {
      action: summary["action"] === "swap" ? "swap" : "transfer",
      chain: sanitizeText(summary["chain"] ?? candidate["chain"] ?? "", 32),
      chain_label: sanitizeText(summary["chain_label"] ?? candidate["chain"] ?? "", 32),
      asset_in_symbol: sanitizeText(summary["asset_in_symbol"] ?? "", 16),
      amount_in: sanitizeText(summary["amount_in"] ?? "", 40),
      asset_out_symbol:
        typeof summary["asset_out_symbol"] === "string"
          ? sanitizeText(summary["asset_out_symbol"], 16)
          : undefined,
      expected_out:
        typeof summary["expected_out"] === "string" ? sanitizeText(summary["expected_out"], 40) : undefined,
      minimum_out:
        typeof summary["minimum_out"] === "string" ? sanitizeText(summary["minimum_out"], 40) : undefined,
      recipient_display:
        typeof summary["recipient_display"] === "string"
          ? sanitizeText(summary["recipient_display"], 64)
          : undefined,
      recipient_status: sanitizeText(summary["recipient_status"] ?? "UNKNOWN", 32) as RecipientStatus,
      estimated_fee_native: sanitizeText(summary["estimated_fee_native"] ?? "", 40),
      estimated_fee_usd:
        typeof summary["estimated_fee_usd"] === "string"
          ? sanitizeText(summary["estimated_fee_usd"], 24)
          : undefined,
      warnings: Array.isArray(summary["warnings"])
        ? summary["warnings"].slice(0, 6).map((w) => sanitizeText(w, 40)).filter(Boolean)
        : [],
    },
    expires_at: typeof candidate["expires_at"] === "number" ? candidate["expires_at"] : 0,
    expires_in: typeof candidate["expires_in"] === "number" ? candidate["expires_in"] : 0,
    poll_after_ms: typeof candidate["poll_after_ms"] === "number" ? candidate["poll_after_ms"] : MIN_POLL_MS,
    tx_hash: typeof candidate["tx_hash"] === "string" ? sanitizeText(candidate["tx_hash"], 70) : undefined,
    explorer_url:
      typeof candidate["explorer_url"] === "string" ? sanitizeText(candidate["explorer_url"], 160) : undefined,
    confirmations: typeof candidate["confirmations"] === "number" ? candidate["confirmations"] : undefined,
    error_code: typeof candidate["error_code"] === "string" ? sanitizeText(candidate["error_code"], 48) : undefined,
    updated_at: typeof candidate["updated_at"] === "number" ? candidate["updated_at"] : undefined,
  };
}

export class PostkeyApprovalCardController {
  private readonly root: HTMLElement;
  private readonly bridge: McpAppBridge;
  private data: ApprovalCardData | null = null;
  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private consecutiveUnchanged = 0;
  private consecutiveErrors = 0;
  private cancelling = false;
  private statusMessage = "";
  private destroyed = false;

  constructor(root: HTMLElement, bridge: McpAppBridge) {
    this.root = root;
    this.bridge = bridge;

    this.bridge.onToolResult((payload) => {
      const parsed = extractApprovalData(payload);
      if (parsed) {
        this.applyData(parsed);
      }
    });

    this.bridge.onHostContextChanged((ctx: HostContext) => {
      this.applyTheme(ctx.theme);
    });

    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState !== "hidden" && this.data && !TERMINAL_STATES.has(this.data.state)) {
          this.schedulePoll(500);
        }
      });
    }
  }

  public async start(): Promise<void> {
    this.render();
    const ok = await this.bridge.initialize();
    if (!ok) {
      this.statusMessage =
        "MCP Apps host bridge unavailable. Check live status using the wallet_status tool output.";
      this.render();
      return;
    }
    this.render();
    // If host delivered tool-result BEFORE ui/initialize resolved, start polling now!
    if (this.data && !TERMINAL_STATES.has(this.data.state) && this.pollTimer === null) {
      this.schedulePoll(this.computeNextPollMs(this.data));
    }
  }

  public destroy(): void {
    this.destroyed = true;
    this.clearPoll();
    this.bridge.destroy();
  }

  public applyData(next: ApprovalCardData): void {
    const stateChanged = !this.data || this.data.state !== next.state;
    this.data = next;
    this.consecutiveErrors = 0;
    if (stateChanged) {
      this.consecutiveUnchanged = 0;
      this.statusMessage = "";
    } else {
      this.consecutiveUnchanged += 1;
    }
    this.render();

    if (TERMINAL_STATES.has(next.state)) {
      this.clearPoll();
    } else if (!this.bridge.isStandalone()) {
      const delay = this.computeNextPollMs(next);
      this.schedulePoll(delay);
    }
  }

  public computeNextPollMs(data: ApprovalCardData): number {
    if (data.state === "CONFIRMED" || data.state === "SUBMISSION_UNKNOWN") {
      return CONFIRMED_POLL_MS;
    }
    const base = Math.max(MIN_POLL_MS, data.poll_after_ms ?? MIN_POLL_MS);
    const exponent = Math.min(3, Math.floor((this.consecutiveUnchanged + this.consecutiveErrors) / 2));
    return Math.min(MAX_BACKOFF_MS, base * Math.pow(1.5, exponent));
  }

  private clearPoll(): void {
    if (this.pollTimer !== null) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
  }

  private schedulePoll(delayMs: number): void {
    this.clearPoll();
    if (this.destroyed || !this.data || TERMINAL_STATES.has(this.data.state)) return;
    this.pollTimer = setTimeout(() => {
      void this.pollOnce();
    }, delayMs);
  }

  public async pollOnce(): Promise<void> {
    if (this.destroyed || !this.data || TERMINAL_STATES.has(this.data.state)) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") {
      this.schedulePoll(MAX_BACKOFF_MS);
      return;
    }
    try {
      const res = await this.bridge.callTool("ui_approval_status", {
        approval_id: this.data.approval_id,
      });
      const parsed = extractApprovalData(res);
      if (parsed) {
        this.applyData(parsed);
        return;
      }
      this.consecutiveErrors += 1;
      this.schedulePoll(this.computeNextPollMs(this.data));
    } catch {
      this.consecutiveErrors += 1;
      this.schedulePoll(this.computeNextPollMs(this.data));
    }
  }

  public async cancelRequest(): Promise<void> {
    if (!this.data || this.data.state !== "PENDING_APPROVAL" || this.cancelling) return;
    this.cancelling = true;
    this.statusMessage = "Cancelling request…";
    this.render();
    try {
      const res = await this.bridge.callTool("ui_cancel_approval", {
        approval_id: this.data.approval_id,
      });
      const parsed = extractApprovalData(res);
      if (parsed) {
        this.cancelling = false;
        this.applyData(parsed);
        return;
      }
      this.statusMessage = "Cancel request submitted.";
    } catch {
      this.statusMessage = "Unable to cancel right now. Check your phone or call wallet_status.";
    } finally {
      this.cancelling = false;
      this.render();
    }
  }

  private applyTheme(theme?: "light" | "dark"): void {
    if (typeof document === "undefined") return;
    document.documentElement.classList.toggle("theme-dark", theme === "dark");
  }

  public render(): void {
    this.root.textContent = "";

    const card = document.createElement("section");
    card.className = "card";
    card.setAttribute("aria-label", "Postkey approval status");

    if (!this.data) {
      const header = document.createElement("div");
      header.className = "header";
      const title = document.createElement("span");
      title.className = "action-title";
      title.textContent = "Postkey Approval Status";
      header.appendChild(title);
      card.appendChild(header);

      const body = document.createElement("div");
      body.className = "body";
      const notice = document.createElement("p");
      notice.className = "fallback-text";
      notice.textContent =
        this.statusMessage || "Waiting for approval request details from host…";
      body.appendChild(notice);
      card.appendChild(body);
      this.root.appendChild(card);
      return;
    }

    const d = this.data;
    const stateInfo = formatStateLabel(d.state);

    // Header
    const header = document.createElement("div");
    header.className = "header";

    const headerLeft = document.createElement("div");
    headerLeft.className = "header-left";
    const actionTitle = document.createElement("span");
    actionTitle.className = "action-title";
    actionTitle.textContent = d.action === "swap" ? "Exact-Input Swap" : "Transfer";
    const chainBadge = document.createElement("span");
    chainBadge.className = "chain-badge";
    chainBadge.textContent = d.summary.chain_label || d.chain;
    headerLeft.append(actionTitle, chainBadge);

    const statusPill = document.createElement("span");
    statusPill.className = `status-pill status-${stateInfo.tone}`;
    statusPill.textContent = stateInfo.label;

    header.append(headerLeft, statusPill);
    card.appendChild(header);

    // Body
    const body = document.createElement("div");
    body.className = "body";

    // Asset Flow
    const flowBox = document.createElement("div");
    flowBox.className = "flow-box";
    const flowMain = document.createElement("div");
    flowMain.className = "flow-main";
    if (d.action === "swap") {
      const outPart = d.summary.minimum_out
        ? `min ${d.summary.minimum_out} ${d.summary.asset_out_symbol ?? ""}`.trim()
        : `${d.summary.expected_out ?? ""} ${d.summary.asset_out_symbol ?? ""}`.trim();
      flowMain.textContent = `${d.summary.amount_in} ${d.summary.asset_in_symbol} -> ${outPart}`;
    } else {
      flowMain.textContent = `${d.summary.amount_in} ${d.summary.asset_in_symbol}`;
    }
    flowBox.appendChild(flowMain);

    const flowSub = document.createElement("div");
    flowSub.className = "flow-sub mono";
    if (d.action === "swap") {
      flowSub.textContent = d.summary.expected_out
        ? `Est. output: ${d.summary.expected_out} ${d.summary.asset_out_symbol ?? ""} (recipient: own pocket)`
        : "Recipient: own pocket";
    } else {
      flowSub.textContent = `To: ${d.summary.recipient_display || "—"}`;
    }
    flowBox.appendChild(flowSub);
    body.appendChild(flowBox);

    // Metadata Grid (Fee, Recipient status)
    const metaGrid = document.createElement("div");
    metaGrid.className = "meta-grid";
    const addMetaRow = (label: string, value: string, mono = false): void => {
      const l = document.createElement("span");
      l.className = "meta-label";
      l.textContent = label;
      const v = document.createElement("span");
      v.className = mono ? "meta-value mono" : "meta-value";
      v.textContent = value;
      metaGrid.append(l, v);
    };

    const feeDisplay = d.summary.estimated_fee_usd
      ? `${d.summary.estimated_fee_native} (~$${d.summary.estimated_fee_usd})`
      : d.summary.estimated_fee_native || "—";
    addMetaRow("Estimated fee", feeDisplay);
    addMetaRow("Recipient status", formatRecipientStatus(d.summary.recipient_status));
    body.appendChild(metaGrid);

    // Plain Request Code (NO green shield, NO security claim)
    const codeBox = document.createElement("div");
    codeBox.className = "request-code-box";
    const codeLabel = document.createElement("span");
    codeLabel.className = "request-code-label";
    codeLabel.textContent = "Request code (compare with phone)";
    const codeValue = document.createElement("span");
    codeValue.className = "request-code-value";
    codeValue.textContent = d.request_code || "—";
    codeBox.append(codeLabel, codeValue);
    body.appendChild(codeBox);

    // Bounded warnings (sanitized flags)
    if (d.summary.warnings.length > 0) {
      const warningsEl = document.createElement("div");
      warningsEl.className = "warnings";
      for (const flag of d.summary.warnings) {
        const chip = document.createElement("span");
        chip.className = "warning-chip";
        chip.textContent = flag;
        warningsEl.appendChild(chip);
      }
      body.appendChild(warningsEl);
    }

    // Live Step Tracker
    const stepLabels = ["Quoted", "Phone", "Signing", "Broadcast", "Confirmed"];
    const stepState = computeStepIndex(d.state);
    const stepsEl = document.createElement("div");
    stepsEl.className = "steps";
    stepLabels.forEach((label, idx) => {
      const step = document.createElement("div");
      let cls = "step";
      if (idx < stepState.index) cls += " step-done";
      else if (idx === stepState.index) cls += stepState.failed ? " step-fail" : " step-active";
      step.className = cls;

      const bar = document.createElement("div");
      bar.className = "step-bar";
      const text = document.createElement("span");
      text.className = "step-label";
      text.textContent = label;
      step.append(bar, text);
      stepsEl.appendChild(step);
    });
    body.appendChild(stepsEl);

    // Contextual notice (never shows Approve button!)
    const notice = document.createElement("div");
    if (d.state === "PENDING_APPROVAL") {
      notice.className = "notice";
      notice.textContent = "Review and sign exclusively in the Postkey app on your phone.";
      body.appendChild(notice);
    } else if (d.state === "SUBMISSION_UNKNOWN") {
      notice.className = "notice notice-warn";
      notice.textContent =
        "Broadcast status is uncertain. Do NOT retry this payment; Postkey is reconciling on-chain.";
      body.appendChild(notice);
    } else if (d.state === "REVERTED" || d.state === "REJECTED") {
      notice.className = "notice notice-danger";
      notice.textContent =
        d.state === "REJECTED"
          ? "Request was rejected on your phone."
          : "Transaction reverted on-chain.";
      body.appendChild(notice);
    } else if (this.statusMessage) {
      notice.className = "notice";
      notice.textContent = this.statusMessage;
      body.appendChild(notice);
    }

    card.appendChild(body);

    // Footer actions: ONLY [Cancel request] (when pending) and [View on explorer] (when tx_hash + valid explorer_url)
    const canCancel = d.state === "PENDING_APPROVAL" && !this.bridge.isStandalone();
    const hasExplorer = typeof d.explorer_url === "string" && isAllowedExplorerUrl(d.explorer_url);

    if (canCancel || hasExplorer) {
      const footer = document.createElement("div");
      footer.className = "footer";

      if (canCancel) {
        const cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "btn btn-cancel";
        cancelBtn.disabled = this.cancelling;
        cancelBtn.textContent = this.cancelling ? "Cancelling…" : "Cancel request";
        cancelBtn.addEventListener("click", () => {
          void this.cancelRequest();
        });
        footer.appendChild(cancelBtn);
      }

      if (hasExplorer && d.explorer_url) {
        const url = d.explorer_url;
        const explorerBtn = document.createElement("button");
        explorerBtn.type = "button";
        explorerBtn.className = "btn btn-link";
        explorerBtn.textContent = "View on explorer";
        explorerBtn.addEventListener("click", () => {
          void this.bridge.openLink({ url }).catch(() => {
            this.statusMessage = `Explorer URL: ${url}`;
            this.render();
          });
        });
        footer.appendChild(explorerBtn);
      }

      card.appendChild(footer);
    }

    this.root.appendChild(card);
  }
}

export function mountApprovalWidget(rootId = "app", bridge?: McpAppBridge): PostkeyApprovalCardController | null {
  if (typeof document === "undefined") return null;
  const root = document.getElementById(rootId);
  if (!root) return null;
  const controller = new PostkeyApprovalCardController(root, bridge ?? new McpAppBridge());
  void controller.start();
  return controller;
}

if (typeof document !== "undefined" && document.getElementById("app")) {
  mountApprovalWidget("app");
}
