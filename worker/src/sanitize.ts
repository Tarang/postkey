import { WARNING_FLAGS, type ApprovalSummary, type WarningFlag } from "./types.js";

const WARNING_SET = new Set<string>(WARNING_FLAGS);

// Strips ASCII control chars, DEL, C1 controls, soft hyphen, CGJ, zero-width chars,
// Unicode BiDi overrides/isolates, variation selectors, and Unicode Tag smuggling block (U+E0000..E007F).
const DANGEROUS_CHAR_RE =
  /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;

/**
 * Strict sanitizer for untrusted on-chain strings (token names, ENS names, contract labels,
 * agent reasons) to prevent indirect prompt injection into LLM tool outputs.
 */
export function sanitizeUntrustedString(
  raw: unknown,
  maxLength = 64,
  opts?: { asciiOnly?: boolean }
): string {
  if (typeof raw !== "string") return "";
  let s = raw.replace(DANGEROUS_CHAR_RE, " ");
  if (opts?.asciiOnly) {
    s = s.replace(/[^\x20-\x7E]/g, "");
  }
  // Collapse repeated whitespace and strip markdown/prompt fence characters
  s = s.replace(/[`<>]/g, "").replace(/\s+/g, " ").trim();
  if (s.length > maxLength) {
    s = s.slice(0, maxLength).trim();
  }
  return s;
}

/**
 * Strictly sanitizes untrusted agent `reason` text (stored as untrusted context, capped, never executable).
 */
export function sanitizeAgentReason(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  const cleaned = sanitizeUntrustedString(raw, 160, { asciiOnly: true });
  return cleaned.length > 0 ? cleaned : undefined;
}

/**
 * Normalizes warning flags strictly to the bounded enum set (drops any unknown/injected strings).
 */
export function normalizeWarnings(input: readonly string[]): WarningFlag[] {
  const out: WarningFlag[] = [];
  const seen = new Set<string>();
  for (const w of input) {
    if (WARNING_SET.has(w) && !seen.has(w)) {
      seen.add(w);
      out.push(w as WarningFlag);
      if (out.length >= 8) break;
    }
  }
  return out;
}

/**
 * Plain-text fallback formatter for hosts without SEP-1865 MCP Apps (e.g., OpenClaw, text-only clients).
 */
export function formatApprovalPlainText(params: {
  approval_id: string;
  request_code: string;
  state: string;
  summary: ApprovalSummary;
  expires_in?: number;
  poll_after_ms?: number;
  tx_hash?: string;
  user_op_hash?: string;
  explorer_url?: string;
}): string {
  const lines: string[] = [];
  lines.push(`Postkey Approval ${params.approval_id} [${params.state}]`);
  lines.push(`Request code (compare with phone): ${params.request_code}`);
  if (params.summary.action === "swap") {
    lines.push(
      `Action: Swap ${params.summary.amount_in} ${params.summary.asset_in_symbol} -> min ${params.summary.minimum_out ?? "?"} ${params.summary.asset_out_symbol ?? ""} on ${params.summary.chain_label}`
    );
  } else {
    lines.push(
      `Action: Transfer ${params.summary.amount_in} ${params.summary.asset_in_symbol} to ${params.summary.recipient_display ?? "?"} on ${params.summary.chain_label}`
    );
  }
  lines.push(
    `Estimated fee: ${params.summary.estimated_fee_native}${params.summary.estimated_fee_usd ? ` (~$${params.summary.estimated_fee_usd})` : ""} | Recipient status: ${params.summary.recipient_status}`
  );
  if (params.summary.warnings.length > 0) {
    lines.push(`Warnings: ${params.summary.warnings.join(", ")}`);
  }
  if (params.state === "PENDING_APPROVAL") {
    lines.push(
      `Review and sign in the Postkey mobile app. Poll with wallet_status(approval_id="${params.approval_id}") after ${params.poll_after_ms ?? 2500}ms (expires in ${params.expires_in ?? 0}s).`
    );
  } else if (params.state === "SUBMISSION_UNKNOWN") {
    lines.push(
      "WARNING: Broadcast status is unknown. Do NOT retry this payment; Postkey is reconciling on-chain."
    );
  }
  if (params.user_op_hash) {
    lines.push(`User operation hash: ${params.user_op_hash}`);
  } else if (params.tx_hash) {
    lines.push(`Tx hash: ${params.tx_hash}`);
  }
  if (params.explorer_url) {
    lines.push(`Explorer: ${params.explorer_url}`);
  }
  return lines.join("\n");
}
