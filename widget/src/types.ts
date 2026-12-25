export type ApprovalState =
  | "QUOTED"
  | "PENDING_APPROVAL"
  | "REJECTED"
  | "CANCELLED"
  | "EXPIRED_UNSIGNED"
  | "SIGNING"
  | "SIGNED"
  | "SUBMITTED"
  | "SUBMISSION_UNKNOWN"
  | "INCLUDED"
  | "REVERTED"
  | "CONFIRMED"
  | "FINALIZED";

export type RecipientStatus =
  | "ADDRESS_BOOK"
  | "EXTERNAL_VAULT"
  | "SELF_POCKET"
  | "NEW_RECIPIENT"
  | "UNVERIFIED_CONTRACT"
  | "VERIFIED_CONTRACT"
  | "UNKNOWN";

export interface ApprovalSummary {
  action: "transfer" | "swap";
  chain: string;
  chain_label: string;
  asset_in_symbol: string;
  amount_in: string;
  asset_out_symbol?: string;
  expected_out?: string;
  minimum_out?: string;
  recipient_display?: string;
  recipient_status: RecipientStatus;
  estimated_fee_native: string;
  estimated_fee_usd?: string;
  warnings: string[];
}

export interface ApprovalCardData {
  approval_id: string;
  request_code: string;
  state: ApprovalState;
  chain: string;
  chain_id: number;
  action: "transfer" | "swap";
  summary: ApprovalSummary;
  expires_at: number;
  expires_in: number;
  poll_after_ms?: number;
  tx_hash?: string;
  explorer_url?: string;
  confirmations?: number;
  error_code?: string;
  updated_at?: number;
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: number | string;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcNotification {
  jsonrpc: "2.0";
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: number | string;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}
