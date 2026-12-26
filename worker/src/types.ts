export interface Env {
  WALLET_COORDINATOR: DurableObjectNamespace;
  OAUTH_KV: KVNamespace;
  /** Per-request coordinator hint. Undefined selects the original coordinator. */
  walletRoute?: string;

  WORKER_ID: string;
  DCR_ENABLED?: string;
  APNS_USE_SANDBOX?: string;

  // Worker secrets (set via `wrangler secret put`, NEVER stored in DO SQLite!)
  // Accepts both SELF_HOSTING.md canonical names (`WORKER_SIGNING_KEY_*`) and legacy aliases
  WORKER_SIGNING_KEY_ED25519?: string; // base64url 32B seed
  WORKER_SIGNING_KEY_MLDSA65?: string; // base64url ML-DSA-65 secret key (4032B) or 32B seed
  WORKER_ED25519_PRIVATE_KEY?: string;
  WORKER_MLDSA65_PRIVATE_KEY?: string;
  WORKER_ED25519_PUBLIC_KEY?: string;  // base64url 32B pub
  WORKER_MLDSA65_PUBLIC_KEY?: string;  // base64url 1952B pub
  BOOTSTRAP_SECRET?: string;           // base64url 32B one-time bootstrap secret

  // RPC & Provider URLs / optional keys (supports both RPC_URL_* and *_RPC_URL)
  RPC_URL_BASE?: string;
  RPC_URL_ARBITRUM?: string;
  RPC_URL_BASE_SEPOLIA?: string;
  RPC_URL_ARBITRUM_SEPOLIA?: string;
  BASE_SEPOLIA_RPC_URL?: string;
  ARBITRUM_SEPOLIA_RPC_URL?: string;
  BASE_MAINNET_RPC_URL?: string;
  ARBITRUM_MAINNET_RPC_URL?: string;
  ZEROX_API_BASE_URL?: string;
  ZEROX_API_KEY?: string;
  GOPLUS_API_BASE_URL?: string;
  GOPLUS_API_KEY?: string;

  // Optional Push secrets (no-op when absent)
  APNS_KEY_ID?: string;
  APNS_TEAM_ID?: string;
  APNS_BUNDLE_ID?: string;
  APNS_PRIVATE_KEY_P8?: string;
  APNS_PRIVATE_KEY_PEM?: string;
  FCM_PROJECT_ID?: string;
  FCM_CLIENT_EMAIL?: string;
  FCM_PRIVATE_KEY?: string;
  FCM_PRIVATE_KEY_PEM?: string;

  // Policy limits & pinned Stage 2 Smart Pocket contract addresses
  MAX_DAILY_USD_MICROS?: string;
  FINALITY_CONFIRMATIONS?: string;
  POSTKEY_ACCOUNT_FACTORY_ADDRESS?: string;
  POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS?: string;
  POSTKEY_LEDGER_CHAIN_ID?: string;
  SWAP_GUARD_ADDRESS?: string;
}

export const PROTOCOL_VERSION = "postkey/v1" as const;

export const ALLOWED_AGENT_SCOPES = [
  "portfolio:read",
  "inspect:read",
  "quote:create",
  "approval:request",
  "approval:read",
  "approval:cancel",
] as const;

export type AgentScope = (typeof ALLOWED_AGENT_SCOPES)[number];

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

export const TERMINAL_APPROVAL_STATES: ReadonlySet<ApprovalState> = new Set([
  "REJECTED",
  "CANCELLED",
  "EXPIRED_UNSIGNED",
  "REVERTED",
  "FINALIZED",
]);

export type PocketMode = "eoa" | "smart_account";

export type RecipientStatus =
  | "ADDRESS_BOOK"
  | "EXTERNAL_VAULT"
  | "SELF_POCKET"
  | "NEW_RECIPIENT"
  | "UNVERIFIED_CONTRACT"
  | "VERIFIED_CONTRACT"
  | "UNKNOWN";

export const WARNING_FLAGS = [
  "NEW_RECIPIENT",
  "UNVERIFIED_CONTRACT",
  "UNKNOWN_TOKEN",
  "HIGH_TAX_TOKEN",
  "HONEYPOT_SUSPECTED",
  "INSPECT_PROVIDER_UNAVAILABLE",
  "PRICE_UNAVAILABLE",
  "HIGH_SLIPPAGE",
  "SANCTIONED_OR_MALICIOUS",
  "LEGACY_USDT_PROFILE",
] as const;

export type WarningFlag = (typeof WARNING_FLAGS)[number];

export interface ApprovedSwapAdapter {
  adapter_id: string;
  protocol: "zero_ex_v2";
  router_address: string;
  allowance_target: string;
  swap_guard: string | null;
}

export type SupportedIntent =
  | {
      kind: "native_transfer";
      chain_id: number;
      recipient: string;
      amount_atomic: string;
      max_total_fee_native_atomic: string;
    }
  | {
      kind: "erc20_transfer";
      chain_id: number;
      asset_id: string;
      recipient: string;
      amount_atomic: string;
      max_total_fee_native_atomic: string;
    }
  | {
      kind: "exact_input_swap";
      chain_id: number;
      asset_in: string;
      asset_out: string;
      amount_in_atomic: string;
      minimum_out_atomic: string;
      recipient: string;
      deadline: number;
      adapter: ApprovedSwapAdapter;
      max_total_fee_native_atomic: string;
    };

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
  warnings: WarningFlag[];
}

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    retryable?: boolean;
    details?: Record<string, unknown>;
  };
}

export class PostkeyError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly retryable: boolean;
  public readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    opts?: { retryable?: boolean; details?: Record<string, unknown> }
  ) {
    super(message);
    this.name = "PostkeyError";
    this.status = status;
    this.code = code;
    this.retryable = opts?.retryable ?? false;
    this.details = opts?.details;
  }

  public toResponse(extraHeaders?: Record<string, string>): Response {
    const body: ApiErrorBody = {
      error: {
        code: this.code,
        message: this.message,
        retryable: this.retryable,
        ...(this.details ? { details: this.details } : {}),
      },
    };
    return new Response(JSON.stringify(body), {
      status: this.status,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        ...(extraHeaders ?? {}),
      },
    });
  }
}

export interface AuthenticatedPrincipal {
  principal_type: "agent" | "device";
  subject_id: string;
  client_id: string;
  client_name: string;
  token_id?: string;
  scopes: AgentScope[];
}

export interface SealedApprovalEnvelope {
  suite: "xwing-hpke-sha256-aes256gcm-v1";
  version: typeof PROTOCOL_VERSION;
  worker_id: string;
  device_id: string;
  approval_id: string;
  chain_id: number;
  sequence: number;
  expires_at: number;
  kem_key_version: number;
  envelope_salt: string; // base64url 16B
  enc_ct: string; // base64url 1120B (mlkem768_ct 1088B || x25519_eph_pk 32B)
  ciphertext: string; // base64url AES-256-GCM ct || tag
  worker_signature: string; // base64url 3373B composite Ed25519 || ML-DSA-65 (Encrypt-then-Sign)
}

export interface DecryptedApprovalPayload {
  approval_id: string;
  quote_id: string;
  request_code: string;
  chain_id: number;
  tx_kind: "eip1559" | "erc4337_v07";
  unsigned_tx_bytes_hex: string;
  proposed_intent: SupportedIntent;
  estimated_l1_data_fee_wei: string;
  agent_id: string;
  agent_name: string;
  stated_reason: string | null;
  sequence: number;
  expires_at: number;
}
