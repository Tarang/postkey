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
      return "In your contacts";
    case "EXTERNAL_VAULT":
      return "Your external vault";
    case "SELF_POCKET":
      return "Your wallet";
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
      return { label: "Review on phone", tone: "pending" };
    case "SIGNING":
      return { label: "Signing on phone", tone: "pending" };
    case "SIGNED":
      return { label: "Signed", tone: "pending" };
    case "SUBMITTED":
      return { label: "Sent to network", tone: "pending" };
    case "INCLUDED":
      return { label: "On network", tone: "ok" };
    case "CONFIRMED":
      return { label: "Confirmed", tone: "ok" };
    case "FINALIZED":
      return { label: "Finalized", tone: "ok" };
    case "SUBMISSION_UNKNOWN":
      return { label: "Delivery unknown", tone: "warn" };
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

const warningLabels = new Map<string, string>([
  ["NEW_RECIPIENT", "New recipient"],
  ["UNVERIFIED_CONTRACT", "Unverified contract"],
  ["UNKNOWN_TOKEN", "Unknown token"],
  ["HIGH_TAX_TOKEN", "High token transfer tax"],
  ["HONEYPOT_SUSPECTED", "You may not be able to sell this token"],
  ["INSPECT_PROVIDER_UNAVAILABLE", "Recipient checks unavailable"],
  ["PRICE_UNAVAILABLE", "Price unavailable"],
  ["HIGH_SLIPPAGE", "The exchange rate could change significantly"],
  ["SANCTIONED_OR_MALICIOUS", "Potentially sanctioned or malicious address"],
  ["LEGACY_USDT_PROFILE", "Older USDT contract"],
]);

// All values, including those from the host, enter the DOM as plain text.
function element<Tag extends keyof HTMLElementTagNameMap>(tag: Tag, className: string, text = "") {
  const node = document.createElement(tag);
  node.className = className;
  if (text) node.textContent = text;
  return node;
}

function summaryView(data: ApprovalCardData): HTMLElement {
  const { summary, action } = data;
  const section = element("div", "summary");
  const verb = action === "swap" ? "Swap" : "Transfer";
  const network = summary.chain_label || data.chain;
  section.append(
    element("p", "action", network ? `${verb} on ${network}` : verb),
    element("h1", "amount", `${summary.amount_in || "—"} ${summary.asset_in_symbol}`),
  );

  const details = element("dl", "details");
  const row = (label: string, value: string, mono = false) => {
    details.append(element("dt", "", label), element("dd", mono ? "mono" : "", value));
  };
  if (action === "swap") {
    const token = summary.asset_out_symbol ?? "";
    row("Minimum return", `${summary.minimum_out ?? "—"} ${token}`);
    if (summary.expected_out) row("Estimated return", `${summary.expected_out} ${token}`);
  } else {
    row("To", summary.recipient_display || "—", true);
  }

  const status = summary.recipient_status;
  const flags = summary.warnings;
  const fee = summary.estimated_fee_native || "—";
  row("Estimated fee", summary.estimated_fee_usd ? `${fee} (≈ $${summary.estimated_fee_usd})` : fee);
  if (!flags.includes(status) || warningLabels.get(status) !== formatRecipientStatus(status)) {
    row("Recipient", formatRecipientStatus(status));
  }
  section.append(details);
  if (flags.length) {
    const warnings = element("ul", "warnings");
    warnings.setAttribute("aria-label", "Warnings");
    for (const flag of flags) {
      const item = element("li", "", warningLabels.get(flag) ?? flag);
      item.title = flag;
      warnings.append(item);
    }
    section.append(warnings);
  }
  return section;
}

function statusView(data: ApprovalCardData): HTMLElement {
  const section = element("div", "review");
  const state = data.state;
  const code = element("div", "request-code");
  code.append(
    element("span", "", "Request code"),
    element("strong", "mono", data.request_code || "—"),
  );
  section.append(code);
  if (state === "PENDING_APPROVAL") {
    const check = data.action === "swap" ? "both amounts and the fee" : "the amount, recipient and fee";
    section.append(element("p", "notice",
      `Open Postkey on your phone. Match this code and check ${check} before you decide.`));
  } else if (state === "SUBMISSION_UNKNOWN") {
    section.append(element("p", "notice warn",
      "Don’t try again. Postkey is checking whether the network received this transaction."));
  } else if (state === "REVERTED" || state === "REJECTED") {
    section.append(element("p", "notice danger", state === "REJECTED"
      ? "You declined this request on your phone."
      : "This transaction failed on the network. You may still pay a fee."));
  }

  const steps = element("ol", "steps");
  steps.setAttribute("aria-label", "Request progress");
  const { index, failed } = computeStepIndex(state);
  ["Quote", "Review", "Sign", "Send", "Confirm"].forEach((label, i) => {
    const step = element("li", i < index ? "done" : "", label);
    if (i === index) {
      step.setAttribute("aria-current", "step");
      if (failed) step.className = "failed";
    }
    steps.append(step);
  });
  section.append(steps);
  return section;
}

export class PostkeyApprovalCardController {
  private readonly root: HTMLElement;
  private readonly announcement = element("span", "visually-hidden");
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
        "This app can’t show live updates. Open Postkey on your phone or ask for wallet_status.";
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
    const stateChanged = !this.data || this.data.state !== next.state || this.data.approval_id !== next.approval_id;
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
        this.statusMessage = "Cancel request submitted.";
        this.applyData(parsed);
        return;
      }
      this.statusMessage = "Cancel request submitted.";
    } catch {
      this.statusMessage = "Couldn’t cancel. Open Postkey on your phone to check this request.";
    } finally {
      this.cancelling = false;
      this.render();
    }
  }

  private applyTheme(theme?: "light" | "dark"): void {
    if (typeof document === "undefined") return;
    document.documentElement.classList.toggle("theme-dark", theme === "dark");
    document.documentElement.classList.toggle("theme-light", theme === "light");
  }

  public render(): void {
    // Preserve focus on controls as live results arrive. Keep the announcement
    // node mounted and change it only when there is something new to read.
    const active = document.activeElement;
    const focused = active && this.root.contains(active) ? active.getAttribute("data-control") : null;
    const card = element("section", "card");
    card.setAttribute("aria-label", "Postkey request");
    const header = element("header", "header");
    const brand = element("div", "brand");
    const mark = element("span", "mark");
    mark.setAttribute("aria-hidden", "true");
    brand.append(mark, "Postkey");
    header.append(brand);
    card.append(header);
    const data = this.data;
    let label = "Waiting for your request…";
    if (data) {
      const status = formatStateLabel(data.state);
      label = status.label;
      header.append(element("span", `status ${status.tone}`, label));
      card.append(summaryView(data), statusView(data));
    } else if (!this.statusMessage) {
      card.append(element("p", "notice", label));
    }
    if (this.statusMessage) card.append(element("p", "notice", this.statusMessage));

    if (data && !this.bridge.isStandalone()) {
      const footer = element("footer", "footer");
      if (data.state === "PENDING_APPROVAL") {
        const button = element("button", "btn btn-cancel", this.cancelling ? "Cancelling…" : "Cancel request");
        button.type = "button";
        button.dataset.control = "cancel";
        button.disabled = this.cancelling;
        button.addEventListener("click", () => void this.cancelRequest());
        footer.append(button);
      }
      const url = data.explorer_url;
      if (url && isAllowedExplorerUrl(url)) {
        const button = element("button", "btn btn-link", "View on explorer ↗");
        button.type = "button";
        button.dataset.control = "explorer";
        button.addEventListener("click", () => {
          void this.bridge.openLink({ url }).catch(() => {
            this.statusMessage = `Open this link in a browser to view the transaction. ${url}`;
            this.render();
          });
        });
        footer.append(button);
      }
      if (footer.childElementCount) card.append(footer);
    }

    if (!this.announcement.isConnected) {
      this.announcement.setAttribute("role", "status");
      this.root.replaceChildren(this.announcement);
    }
    this.root.querySelector(".card")?.remove();
    this.root.append(card);
    const message = this.statusMessage || label;
    if (message !== this.announcement.textContent) this.announcement.textContent = message;
    if (focused === "cancel" || focused === "explorer") {
      card.querySelector<HTMLButtonElement>(`[data-control="${focused}"]`)?.focus({ preventScroll: true });
    }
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
