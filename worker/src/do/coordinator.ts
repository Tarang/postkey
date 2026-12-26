import { createLink, lookupLink, boundLink, claimLink, readyLink, previewLink } from "./links.js";
import { DurableObject } from "cloudflare:workers";
import { encodeDeterministicCbor, type CborValue } from "../crypto/cbor.js";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  constantTimeEqual,
  generateRequestCode,
  hexToBytes,
  randomBytes,
  randomId,
  sha256,
  utf8ToBytes,
} from "../crypto/encoding.js";
import {
  buildUnsignedUserOpFromCallData,
  computeCanonicalSmartAccountAddress,
  encodeSmartAccountExecute,
  encodeSmartAccountExecuteGuardedSwap,
  encodeSwapGuardExecuteGuardedSwap,
  encodeUnsignedEip1559Tx,
  EOA_MIN_SWAP_GAS,
  ENTRYPOINT_V07_ADDRESS,
  MAX_RECOVERY_DELAY_SEC,
  NATIVE_ETH_SENTINEL,
  requirePinnedSwapGuardAddress,
  resolveIntentExecutionCall,
  SMART_ACCOUNT_MIN_SWAP_CALL_GAS,
  SMART_ACCOUNT_PRE_VERIFICATION_GAS,
  SMART_ACCOUNT_VERIFICATION_GAS_LIMIT,
} from "../crypto/evm-tx.js";
import {
  buildWalletPopTranscript,
  computePairingBootstrapMac,
  computePairingCommitmentCode,
  derivePairingMacKey,
  ED25519_PUB_LEN,
  hasWorkerIdentitySecrets,
  loadWorkerIdentityFromEnv,
  MLDSA65_PUB_LEN,
  MLKEM768_PUB_LEN,
  sealApprovalEnvelope,
  signCompositeTranscript,
  verifyCompositeTranscript,
  verifyP256Pop,
  verifyPairingBootstrapMac,
  verifySecp256k1Eip191Pop,
  X25519_PUB_LEN,
} from "../crypto/pq.js";
import { EvmRpcClient, getRpcUrlForChain } from "../providers/rpc.js";
import {
  checkLedgerTransfer,
  ledgerForTransfer,
  smartFactoryVersion,
  type LedgerPreflight,
} from "../providers/ledger.js";
import { fetchZeroXExactInputQuote } from "../providers/zerox.js";
import { dispatchGenericApprovalPush } from "../push/dispatcher.js";
import {
  abbreviateAddress,
  buildExplorerUrl,
  estimateUsdMicros,
  formatAtomicToDecimal,
  formatUsdMicros,
  getChainById,
  normalizeEvmAddress,
  resolveCanonicalToken,
} from "../registry.js";
import { sanitizeAgentReason, sanitizeUntrustedString } from "../sanitize.js";
import { validateAndNormalizeScopes } from "../auth/scopes.js";
import { appIdentity } from "../auth/authorization-page.js";
import {
  PostkeyError,
  PROTOCOL_VERSION,
  type AgentScope,
  type ApprovalState,
  type ApprovalSummary,
  type Env,
  type PocketMode,
  type SealedApprovalEnvelope,
  type SupportedIntent,
} from "../types.js";
import { applyMigrations } from "./migrations.js";
import {
  appendHashChainedEvent,
  assertValidApprovalTransition,
  computePollAfterMs,
  GENESIS_EVENT_HASH,
  shouldReleaseReservationsOnState,
  type EventLogRow,
} from "./state-machine.js";

const QUOTE_TTL_SEC = 60;
const APPROVAL_TTL_SEC = 180;
const OAUTH_CONSENT_TTL_SEC = 300;
const WS_TICKET_TTL_SEC = 30;
const IDEMPOTENCY_TTL_SEC = 24 * 3600;
const DEVICE_NONCE_TTL_SEC = 180; // >= 2 * 60s clock skew
const MAX_CONSECUTIVE_REJECTIONS_BEFORE_SUSPEND = 5;

interface WsAttachment {
  principal_type: "agent" | "device";
  subject_id: string;
  client_id: string;
  token_id?: string;
  approval_id?: string;
}

type ApprovalRow = {
  approval_id: string;
  quote_id: string;
  pocket_id: string;
  chain: string;
  chain_id: number;
  action: "transfer" | "swap";
  client_id: string;
  client_name: string;
  request_code: string;
  state: ApprovalState;
  sequence: number;
  intent_json: string;
  intent_hash: string;
  summary_json: string;
  execution_json: string;
  stated_reason: string | null;
  sealed_envelope_json: string | null;
  reserved_nonce: number | null;
  reserved_usd_micros: string;
  reservation_released: number;
  tx_hash: string | null;
  block_number: number | null;
  confirmations: number;
  error_code: string | null;
  created_at: number;
  expires_at: number;
  updated_at: number;
}

type DeviceRow = {
  device_id: string;
  device_name: string;
  platform: "ios" | "android";
  status: string;
  device_auth_pub_ed25519: string;
  device_auth_pub_mldsa65: string;
  device_kem_pub_x25519: string;
  device_kem_pub_mlkem768: string;
  kem_key_version: number;
  push_platform: "apns" | "fcm" | null;
  push_token: string | null;
  push_sandbox: number | null;
  created_at: number;
  revoked_at: number | null;
}

type PocketRow = {
  pocket_id: string;
  pocket_address: string;
  pocket_mode: PocketMode;
  pocket_pub_key: string;
  factory_address: string | null;
  backup_owner: string | null;
  recovery_delay: number;
  account_salt: string | null;
  status: string;
  created_at: number;
}

interface QuoteExecutionDetails {
  ledger?: LedgerPreflight;
  to: string;
  data: string;
  value: string;
  gas_limit: string;
  max_fee_per_gas: string;
  max_priority_fee_per_gas: string;
  estimated_l1_data_fee_wei: string;
  allowance_target?: string;
  expected_out_atomic?: string;
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function currentUtcDayBucket(tsSec: number): number {
  return Math.floor(tsSec / 86400);
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function parseJsonBody<T>(raw: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    throw new PostkeyError(400, "INVALID_JSON", "Malformed JSON request body");
  }
}

function decodeBase64UrlStrict(raw: string, fieldName: string): Uint8Array {
  if (!raw || !/^[A-Za-z0-9_-]+$/.test(raw)) {
    throw new PostkeyError(400, "INVALID_ENCODING", `Malformed base64url in ${fieldName}`);
  }
  try {
    return base64UrlToBytes(raw);
  } catch {
    throw new PostkeyError(400, "INVALID_ENCODING", `Malformed base64url in ${fieldName}`);
  }
}

export class WalletCoordinatorDO extends DurableObject<Env> {
  private readonly sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.transactionSync(() => {
        applyMigrations(this.sql);
      });
    });
  }

  public override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    // WebSocket Hibernation upgrade path
    if (path === "/internal/ws") {
      return this.handleWsUpgrade(request);
    }

    try {
      const bodyText = request.method === "GET" ? "" : await request.text();
      const body = bodyText ? parseJsonBody<Record<string, unknown>>(bodyText) : {};

      switch (`${request.method} ${path}`) {
        // --- Coordinator state & local context ---
        case "GET /internal/state":
          return jsonResponse(this.getCoordinatorSummary());
        case "POST /internal/address-book":
          return jsonResponse(this.updateAddressBook(body));

        case "POST /internal/links/create": {
          const link = createLink(this.sql, body);
          await this.scheduleNextAlarm();
          return jsonResponse(link, 201);
        }
        case "POST /internal/links/lookup": return jsonResponse(lookupLink(this.sql, body));
        case "POST /internal/links/preview": return jsonResponse(previewLink(this.sql, body));
        case "POST /internal/links/bound": return jsonResponse(boundLink(this.sql, body));
        case "POST /internal/links/claim": return jsonResponse(claimLink(this.sql, body));
        case "POST /internal/links/ready": return jsonResponse(readyLink(this.sql, body));

        // --- Pairing ---
        case "POST /internal/pair/challenge":
          return jsonResponse(await this.handlePairChallenge(body));
        case "POST /internal/pair/confirm":
          return jsonResponse(await this.handlePairConfirm(body));

        // --- Auth verification (SYNCHRONOUS — bypasses KV eventual consistency!) ---
        case "POST /internal/auth/verify-token":
          return jsonResponse(this.verifyAgentTokenSync(body));
        case "POST /internal/auth/verify-device":
          return jsonResponse(await this.verifyDeviceRequestSync(body));

        // --- OAuth 2.1 + Consents + DCR ---
        case "POST /internal/oauth/dcr-register":
          return jsonResponse(this.handleDcrRegister(body), 201);
        case "POST /internal/oauth/client-upsert":
          return jsonResponse(this.upsertOAuthClient(body));
        case "GET /internal/oauth/client":
          return jsonResponse(this.getOAuthClient(url.searchParams.get("client_id") ?? ""));
        case "POST /internal/oauth/consents":
          return jsonResponse(await this.createOAuthConsent(body), 201);
        case "POST /internal/oauth/consents/claim":
          return jsonResponse(this.claimOAuthConsent(body));
        case "GET /internal/oauth/consents/status":
          return jsonResponse(this.getOAuthConsentStatus(url.searchParams.get("consent_id") ?? ""));
        case "GET /internal/oauth/consents":
          return jsonResponse(this.listPendingOAuthConsents());
        case "POST /internal/oauth/consents/decide":
          return jsonResponse(await this.decideOAuthConsent(body));
        case "POST /internal/oauth/token/exchange-code":
          return jsonResponse(this.exchangeAuthCode(body));
        case "POST /internal/oauth/token/refresh":
          return jsonResponse(this.refreshOAuthToken(body));
        case "POST /internal/oauth/token/revoke":
          return jsonResponse(await this.revokeTokenByHashOrId(body));

        // --- Static Scoped Agent Tokens ---
        case "POST /internal/tokens":
          return jsonResponse(await this.mintStaticAgentToken(body), 201);
        case "GET /internal/tokens":
          return jsonResponse(this.listAgentTokens());
        case "DELETE /internal/tokens":
          return jsonResponse(await this.revokeTokenByHashOrId(body));

        // --- Quotes & Approvals ---
        case "GET /internal/quotes/meta":
          return jsonResponse(this.getQuoteMeta(url.searchParams.get("quote_id") ?? ""));
        case "POST /internal/quotes":
          return this.createQuote(body);
        case "POST /internal/approvals":
          return await this.createApproval(body);
        case "GET /internal/approvals/get":
          return jsonResponse(this.getApprovalStatus(url.searchParams.get("approval_id") ?? "", url.searchParams.get("client_id") ?? undefined));
        case "POST /internal/approvals/cancel":
          return jsonResponse(await this.cancelApprovalByAgent(body));

        // --- Device Inbox, Decision, Requote, Reconcile, Freeze, Mute, Push, KEM, Revoke, Events ---
        case "GET /internal/device/inbox":
          return jsonResponse(await this.getDeviceInbox(url.searchParams.get("device_id") ?? ""));
        case "GET /internal/device/approval":
          return jsonResponse(
            await this.getDeviceApprovalDetail(
              url.searchParams.get("approval_id") ?? "",
              url.searchParams.get("device_id") ?? ""
            )
          );
        case "POST /internal/device/requote":
          return jsonResponse(await this.requoteApproval(body));
        case "POST /internal/device/decision":
          return jsonResponse(await this.applyDeviceDecision(body));
        case "POST /internal/device/reconcile":
          return jsonResponse(await this.reconcileApprovalFromDevice(body));
        case "POST /internal/device/freeze":
          return jsonResponse(await this.setCoordinatorFreeze(body));
        case "POST /internal/device/mute":
          return jsonResponse(await this.setAgentMute(body));
        case "POST /internal/device/push-token":
          return jsonResponse(this.updateDevicePushToken(body));
        case "POST /internal/device/rotate-kem":
          return jsonResponse(await this.rotateDeviceKem(body));
        case "POST /internal/device/revoke":
          return jsonResponse(await this.revokeDevice(body));
        case "GET /internal/device/events":
          return jsonResponse(
            await this.getEventLog(
              Number(url.searchParams.get("since_seq") ?? "0"),
              Number(url.searchParams.get("limit") ?? "100")
            )
          );

        // --- WS Tickets ---
        case "POST /internal/ws/ticket":
          return jsonResponse(this.issueWsTicket(body), 201);

        // --- Explicit alarm trigger hook (for tests/admin) ---
        case "POST /internal/alarm/run":
          await this.alarm();
          return jsonResponse({ ok: true });

        default:
          return new PostkeyError(404, "NOT_FOUND", `Unknown DO internal route: ${path}`).toResponse();
      }
    } catch (err) {
      if (err instanceof PostkeyError) {
        return err.toResponse();
      }
      const msg = err instanceof Error ? err.message : "Internal coordinator error";
      return new PostkeyError(500, "INTERNAL_ERROR", msg).toResponse();
    }
  }

  // ============================================================================
  // Earliest-Due-Job Alarm Scheduler + Transactional Outbox + Reconciliation
  // ============================================================================

  public override async alarm(): Promise<void> {
    const now = nowSec();
    const nowMs = Date.now();
    const expiredNotifications: ApprovalRow[] = [];

    this.ctx.storage.transactionSync(() => {
      // 1. Expire overdue PENDING_APPROVAL approvals and release spend + nonce reservations
      const overdue = this.sql
        .exec<ApprovalRow>(
          `SELECT * FROM approvals
           WHERE state = 'PENDING_APPROVAL' AND expires_at <= ?`,
          now
        )
        .toArray();

      for (const row of overdue) {
        assertValidApprovalTransition(row.state, "EXPIRED_UNSIGNED");
        this.sql.exec(
          `UPDATE approvals
           SET state = 'EXPIRED_UNSIGNED', reservation_released = 1, updated_at = ?
           WHERE approval_id = ?`,
          now,
          row.approval_id
        );
        this.releaseReservationsSync(row.approval_id);
        appendHashChainedEvent(this.sql, {
          event_type: "APPROVAL_EXPIRED_UNSIGNED",
          actor: "coordinator:alarm",
          payload: { approval_id: row.approval_id, quote_id: row.quote_id },
          nowSec: now,
        });
        expiredNotifications.push({ ...row, state: "EXPIRED_UNSIGNED", updated_at: now });
      }

      // 2. Expire unused quotes & pending/unclaimed OAuth consents (scrub plaintext auth_code_pickup!)
      this.sql.exec(
        `UPDATE quotes SET state = 'EXPIRED_UNSIGNED'
         WHERE state = 'QUOTED' AND expires_at <= ?`,
        now
      );
      this.sql.exec(
        `UPDATE oauth_consents SET status = 'EXPIRED', auth_code_pickup = NULL
         WHERE status IN ('PENDING', 'APPROVED') AND expires_at <= ?`,
        now
      );

      this.sql.exec("DELETE FROM wallet_links WHERE expires_at <= ?", now);
      // 3. Clean up expired replay nonces, WS tickets, idempotency keys, pairing challenges
      this.sql.exec("DELETE FROM device_request_nonces WHERE expires_at <= ?", now);
      this.sql.exec("DELETE FROM ws_tickets WHERE expires_at <= ? OR used = 1", now);
      this.sql.exec("DELETE FROM idempotency_keys WHERE expires_at <= ?", now);
      this.sql.exec(
        "DELETE FROM pairing_challenges WHERE expires_at <= ? AND consumed = 0",
        now - 300
      );
    });

    for (const row of expiredNotifications) {
      this.broadcastApprovalUpdate(row);
    }

    // 4. Process due transactional outbox jobs (push notifications + chain reconciliation)
    await this.drainOutbox(nowMs);

    // 5. Schedule next earliest due alarm
    await this.scheduleNextAlarm();
  }

  private async scheduleNextAlarm(): Promise<void> {
    const candidates: number[] = [];

    const nextLink = this.sql.exec<{ t: number | null }>(
      "SELECT MIN(expires_at) AS t FROM wallet_links"
    ).toArray()[0]?.t;
    if (nextLink) candidates.push(nextLink * 1000);

    const nextApproval = this.sql
      .exec<{ t: number | null }>(
        "SELECT MIN(expires_at) AS t FROM approvals WHERE state = 'PENDING_APPROVAL'"
      )
      .toArray()[0]?.t;
    if (nextApproval) candidates.push(nextApproval * 1000);

    const nextConsent = this.sql
      .exec<{ t: number | null }>(
        "SELECT MIN(expires_at) AS t FROM oauth_consents WHERE status IN ('PENDING', 'APPROVED')"
      )
      .toArray()[0]?.t;
    if (nextConsent) candidates.push(nextConsent * 1000);

    const nextOutbox = this.sql
      .exec<{ t: number | null }>(
        "SELECT MIN(run_after) AS t FROM outbox_jobs WHERE status = 'PENDING'"
      )
      .toArray()[0]?.t;
    if (nextOutbox) candidates.push(nextOutbox);

    const nextNonceCleanup = this.sql
      .exec<{ t: number | null }>("SELECT MIN(expires_at) AS t FROM device_request_nonces")
      .toArray()[0]?.t;
    if (nextNonceCleanup) candidates.push(nextNonceCleanup * 1000);

    if (candidates.length > 0) {
      const earliest = Math.max(Date.now() + 250, Math.min(...candidates));
      await this.ctx.storage.setAlarm(earliest);
    }
  }

  private async drainOutbox(nowMs = Date.now()): Promise<void> {
    const dueJobs = this.sql
      .exec<{
        job_id: string;
        job_type: string;
        payload_json: string;
        attempts: number;
      }>(
        `SELECT job_id, job_type, payload_json, attempts
         FROM outbox_jobs
         WHERE status = 'PENDING' AND run_after <= ?
         ORDER BY run_after ASC
         LIMIT 10`,
        nowMs
      )
      .toArray();

    for (const job of dueJobs) {
      try {
        if (job.job_type === "PUSH_APPROVAL" || job.job_type === "PUSH_CONSENT") {
          const activeDevices = this.sql
            .exec<DeviceRow>(
              "SELECT * FROM devices WHERE status = 'active' AND push_token IS NOT NULL"
            )
            .toArray();
          for (const dev of activeDevices) {
            if (!dev.push_platform || !dev.push_token) continue;
            await dispatchGenericApprovalPush(this.env, {
              platform: dev.push_platform,
              push_token: dev.push_token,
              sandbox: dev.push_sandbox === null ? undefined : dev.push_sandbox === 1,
            });
          }
          this.sql.exec("UPDATE outbox_jobs SET status = 'DONE' WHERE job_id = ?", job.job_id);
        } else if (job.job_type === "RECONCILE_TX") {
          const payload = JSON.parse(job.payload_json) as { approval_id: string };
          const finished = await this.reconcileTxOnChain(payload.approval_id);
          if (finished || job.attempts >= 20) {
            this.sql.exec("UPDATE outbox_jobs SET status = 'DONE' WHERE job_id = ?", job.job_id);
          } else {
            const backoffMs = Math.min(60_000, 5_000 * Math.pow(1.5, job.attempts));
            this.sql.exec(
              "UPDATE outbox_jobs SET attempts = attempts + 1, run_after = ? WHERE job_id = ?",
              Date.now() + Math.floor(backoffMs),
              job.job_id
            );
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : "outbox error";
        if (job.attempts >= 5) {
          this.sql.exec(
            "UPDATE outbox_jobs SET status = 'FAILED', last_error = ? WHERE job_id = ?",
            msg.slice(0, 200),
            job.job_id
          );
        } else {
          this.sql.exec(
            "UPDATE outbox_jobs SET attempts = attempts + 1, run_after = ?, last_error = ? WHERE job_id = ?",
            Date.now() + 5_000 * (job.attempts + 1),
            msg.slice(0, 200),
            job.job_id
          );
        }
      }
    }
  }

  private async reconcileTxOnChain(approvalId: string): Promise<boolean> {
    const row = this.sql
      .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
      .toArray()[0];
    if (!row || !row.tx_hash || this.isSmartPocket(row.pocket_id)) return true;
    if (
      row.state === "FINALIZED" ||
      row.state === "REVERTED" ||
      row.state === "REJECTED" ||
      row.state === "CANCELLED" ||
      row.state === "EXPIRED_UNSIGNED"
    ) {
      return true;
    }

    const rpc = new EvmRpcClient();
    const receipt = await rpc.getTransactionReceiptWithConfirmations(
      this.env,
      row.chain_id,
      row.tx_hash
    );
    if (!receipt) return false;

    const finalityTarget = Math.max(1, Number(this.env.FINALITY_CONFIRMATIONS || "5"));
    const now = nowSec();
    let updatedRow: ApprovalRow | null = null;

    this.ctx.storage.transactionSync(() => {
      const fresh = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0];
      if (!fresh) return;

      let state = fresh.state;
      if (state === "SUBMITTED" || state === "SUBMISSION_UNKNOWN") {
        assertValidApprovalTransition(state, "INCLUDED");
        state = "INCLUDED";
      }
      if (state === "INCLUDED") {
        if (receipt.status === "0x0") {
          assertValidApprovalTransition(state, "REVERTED");
          state = "REVERTED";
          this.releaseReservationsSync(approvalId);
        } else {
          assertValidApprovalTransition(state, "CONFIRMED");
          state = "CONFIRMED";
        }
      }
      if (state === "CONFIRMED" && receipt.confirmations >= finalityTarget) {
        assertValidApprovalTransition(state, "FINALIZED");
        state = "FINALIZED";
        this.sql.exec("DELETE FROM nonce_reservations WHERE approval_id = ?", approvalId);
      }

      this.sql.exec(
        `UPDATE approvals
         SET state = ?, block_number = ?, confirmations = ?, updated_at = ?
         WHERE approval_id = ?`,
        state,
        receipt.blockNumber,
        receipt.confirmations,
        now,
        approvalId
      );
      if (state !== fresh.state) {
        appendHashChainedEvent(this.sql, {
          event_type: "APPROVAL_RECONCILED",
          actor: "coordinator:rpc",
          payload: {
            approval_id: approvalId,
            from: fresh.state,
            to: state,
            tx_hash: row.tx_hash,
            block_number: receipt.blockNumber,
            confirmations: receipt.confirmations,
          },
          nowSec: now,
        });
      }
      updatedRow = {
        ...fresh,
        state,
        block_number: receipt.blockNumber,
        confirmations: receipt.confirmations,
        updated_at: now,
      };
    });

    if (updatedRow) {
      this.broadcastApprovalUpdate(updatedRow);
      return (updatedRow as ApprovalRow).state === "FINALIZED" || (updatedRow as ApprovalRow).state === "REVERTED";
    }
    return false;
  }

  private expireOverdueApprovalsLazySync(now: number): void {
    const overdue = this.sql
      .exec<ApprovalRow>(
        "SELECT * FROM approvals WHERE state = 'PENDING_APPROVAL' AND expires_at <= ?",
        now
      )
      .toArray();
    for (const row of overdue) {
      this.sql.exec(
        "UPDATE approvals SET state = 'EXPIRED_UNSIGNED', reservation_released = 1, updated_at = ? WHERE approval_id = ?",
        now,
        row.approval_id
      );
      this.releaseReservationsSync(row.approval_id);
      appendHashChainedEvent(this.sql, {
        event_type: "APPROVAL_EXPIRED_UNSIGNED",
        actor: "coordinator:lazy-expiry",
        payload: { approval_id: row.approval_id },
        nowSec: now,
      });
    }
  }

  private releaseReservationsSync(approvalId: string): void {
    this.sql.exec(
      "UPDATE spend_reservations SET released = 1 WHERE approval_id = ?",
      approvalId
    );
    this.sql.exec("DELETE FROM nonce_reservations WHERE approval_id = ?", approvalId);
  }

  // ============================================================================
  // Coordinator State & Address Book
  // ============================================================================

  private getCoordinatorStateRow(): {
    frozen: number;
    freeze_reason: string | null;
    freeze_updated_at: number;
    external_vault_address: string | null;
    address_book_json: string;
  } {
    return this.sql
      .exec<{
        frozen: number;
        freeze_reason: string | null;
        freeze_updated_at: number;
        external_vault_address: string | null;
        address_book_json: string;
      }>("SELECT * FROM coordinator_state WHERE id = 1")
      .toArray()[0]!;
  }

  private getPrimaryPocket(): PocketRow | undefined {
    return this.sql
      .exec<PocketRow>(
        "SELECT * FROM pockets WHERE status = 'active' ORDER BY created_at DESC, rowid DESC LIMIT 1"
      )
      .toArray()[0];
  }

  private getCoordinatorSummary(): Record<string, unknown> {
    const st = this.getCoordinatorStateRow();
    const pocket = this.getPrimaryPocket();
    const activeDeviceRow = this.sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM devices WHERE status = 'active'")
      .toArray()[0];
    const activeDeviceCount = activeDeviceRow?.cnt ?? 0;
    return {
      worker_id: this.env.WORKER_ID,
      paired: activeDeviceCount > 0,
      active_device_count: activeDeviceCount,
      frozen: st.frozen === 1,
      freeze_reason: st.freeze_reason,
      freeze_updated_at: st.freeze_updated_at,
      external_vault_address: st.external_vault_address,
      address_book: JSON.parse(st.address_book_json) as Record<string, string>,
      pocket: pocket
        ? {
            pocket_id: pocket.pocket_id,
            pocket_address: pocket.pocket_address,
            pocket_mode: pocket.pocket_mode,
            factory_address: pocket.factory_address,
            pocket_pub_key: pocket.pocket_pub_key,
            backup_owner: pocket.backup_owner,
          }
        : null,
    };
  }

  private updateAddressBook(body: Record<string, unknown>): Record<string, unknown> {
    const externalVault =
      typeof body["external_vault_address"] === "string" && body["external_vault_address"]
        ? normalizeEvmAddress(body["external_vault_address"])
        : null;
    const rawBook = (body["address_book"] ?? {}) as Record<string, unknown>;
    const sanitizedBook: Record<string, string> = {};
    for (const [addr, label] of Object.entries(rawBook)) {
      const norm = normalizeEvmAddress(addr);
      sanitizedBook[norm] = sanitizeUntrustedString(label, 40, { asciiOnly: true });
    }
    this.sql.exec(
      "UPDATE coordinator_state SET external_vault_address = ?, address_book_json = ? WHERE id = 1",
      externalVault,
      JSON.stringify(sanitizedBook)
    );
    return { ok: true, external_vault_address: externalVault, address_book: sanitizedBook };
  }

  // ============================================================================
  // Mutually Authenticated Pairing (Zero TOFU, Bootstrap MAC + Worker Sig + PoP)
  // ============================================================================

  private async handlePairChallenge(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!this.env.BOOTSTRAP_SECRET) {
      throw new PostkeyError(
        503,
        "BOOTSTRAP_NOT_CONFIGURED",
        "Worker BOOTSTRAP_SECRET is not configured. Run `postkey-admin init`."
      );
    }

    const pairingNonce = String(body["pairing_nonce"] ?? "").trim();
    const expiresAt = Number(body["expires_at"] ?? 0);
    const bootstrapMacB64 = String(body["bootstrap_mac"] ?? "").trim();
    const deviceId = sanitizeUntrustedString(body["device_id"], 64, { asciiOnly: true });
    const deviceName = sanitizeUntrustedString(body["device_name"] ?? "Postkey Mobile", 64, {
      asciiOnly: true,
    });
    const platform = body["platform"] === "android" ? "android" : body["platform"] === "ios" ? "ios" : null;
    const pocketMode: PocketMode | null =
      body["pocket_mode"] === "eoa"
        ? "eoa"
        : body["pocket_mode"] === "smart_account"
          ? "smart_account"
          : null;

    if (!pairingNonce || pairingNonce.length < 16 || !Number.isInteger(expiresAt) || !deviceId || !platform || !pocketMode) {
      throw new PostkeyError(400, "INVALID_PAIRING_REQUEST", "Missing or invalid pairing fields");
    }

    const now = nowSec();
    if (expiresAt <= now) {
      throw new PostkeyError(401, "PAIRING_EXPIRED", "Pairing QR has expired");
    }
    if (expiresAt > now + 3600) {
      throw new PostkeyError(400, "INVALID_PAIRING_TTL", "Pairing expires_at exceeds max TTL");
    }

    const pocketAddress = normalizeEvmAddress(String(body["pocket_address"] ?? ""));
    const edPub = decodeBase64UrlStrict(String(body["device_auth_pub_ed25519"] ?? ""), "device_auth_pub_ed25519");
    const dsaPub = decodeBase64UrlStrict(String(body["device_auth_pub_mldsa65"] ?? ""), "device_auth_pub_mldsa65");
    const xPub = decodeBase64UrlStrict(String(body["device_kem_pub_x25519"] ?? ""), "device_kem_pub_x25519");
    const kemPub = decodeBase64UrlStrict(String(body["device_kem_pub_mlkem768"] ?? ""), "device_kem_pub_mlkem768");
    const rawPocketPub = String(body["pocket_pub_key"] ?? "");
    const pocketPubKey = rawPocketPub
      ? decodeBase64UrlStrict(rawPocketPub, "pocket_pub_key")
      : new Uint8Array(0);

    if (
      edPub.length !== ED25519_PUB_LEN ||
      dsaPub.length !== MLDSA65_PUB_LEN ||
      xPub.length !== X25519_PUB_LEN ||
      kemPub.length !== MLKEM768_PUB_LEN
    ) {
      throw new PostkeyError(400, "INVALID_KEY_LENGTH", "Device public key length mismatch");
    }

    const factoryAddress =
      typeof body["factory_address"] === "string" && body["factory_address"]
        ? normalizeEvmAddress(body["factory_address"])
        : undefined;
    const backupOwner =
      typeof body["backup_owner"] === "string" && body["backup_owner"]
        ? normalizeEvmAddress(body["backup_owner"])
        : undefined;
    const accountSalt =
      typeof body["account_salt"] === "string" && body["account_salt"]
        ? body["account_salt"].toLowerCase()
        : undefined;

    let recoveryDelay: number | undefined;
    if (body["recovery_delay"] !== undefined && body["recovery_delay"] !== null) {
      const rd = Number(body["recovery_delay"]);
      if (!Number.isInteger(rd) || rd < 0 || rd > MAX_RECOVERY_DELAY_SEC) {
        throw new PostkeyError(
          400,
          "INVALID_RECOVERY_DELAY",
          `recovery_delay must be an integer between 0 and ${MAX_RECOVERY_DELAY_SEC} seconds (30 days)`
        );
      }
      recoveryDelay = rd;
    }

    // Never accept caller-supplied untrusted init_code_hash — always derived server-side from pinned creationCode!
    if (pocketMode === "smart_account") {
      const version = smartFactoryVersion(this.env, factoryAddress);
      if (version === 2 && (backupOwner === "0x" + "0".repeat(40) || backupOwner === ENTRYPOINT_V07_ADDRESS ||
          backupOwner === pocketAddress || !/^0x[0-9a-f]{64}$/.test(accountSalt ?? ""))) {
        throw new PostkeyError(400, "INVALID_SMART_ACCOUNT_BINDING", "Check the Ledger recovery address and wallet salt.");
      }
      if (!backupOwner || !accountSalt) {
        throw new PostkeyError(
          400,
          "MISSING_SMART_ACCOUNT_BINDING",
          "Smart Account pairing requires factory_address, backup_owner, and account_salt"
        );
      }
    }

    // Prevent reusing or resurrecting any previously registered/revoked device_id!
    const existingDevice = this.sql
      .exec<{ status: string }>("SELECT status FROM devices WHERE device_id = ?", deviceId)
      .toArray()[0];
    if (existingDevice) {
      throw new PostkeyError(
        409,
        "DEVICE_ID_ALREADY_EXISTS",
        `device_id "${deviceId}" already exists (status=${existingDevice.status}); replacement devices must generate a fresh device_id`
      );
    }

    // 1. Verify bootstrap MAC using HKDF-derived mac_key bound to (worker_id, pairing_nonce, expires_at)
    const bootstrapSecret = base64UrlToBytes(this.env.BOOTSTRAP_SECRET);
    const browserLink = /^lnk_[a-f0-9]{32}$/.test(pairingNonce);
    if (browserLink) {
      const expected = coordinatorId(this.env, pairingNonce.slice(4));
      if (!this.ctx.id.equals(expected) || this.sql.exec("SELECT 1 FROM devices LIMIT 1").toArray().length) {
        throw new PostkeyError(409, "LINK_CLAIMED", "This wallet is already linked");
      }
    }
    const macKey = derivePairingMacKey(bootstrapSecret, {
      worker_id: browserLink ? "postkey/link/v1:" + this.env.WORKER_ID : this.env.WORKER_ID,
      pairing_nonce: pairingNonce,
      expires_at: expiresAt,
    });
    const macOk = verifyPairingBootstrapMac(
      macKey,
      {
        worker_id: this.env.WORKER_ID,
        pairing_nonce: pairingNonce,
        expires_at: expiresAt,
        device_id: deviceId,
        device_auth_pub_ed25519: edPub,
        device_auth_pub_mldsa65: dsaPub,
        device_kem_pub_x25519: xPub,
        device_kem_pub_mlkem768: kemPub,
        pocket_address: pocketAddress,
        pocket_mode: pocketMode,
        pocket_pub_key: pocketPubKey,
        factory_address: factoryAddress,
        backup_owner: backupOwner,
        recovery_delay: recoveryDelay,
        account_salt: accountSalt,
      },
      decodeBase64UrlStrict(bootstrapMacB64, "bootstrap_mac")
    );
    if (!macOk) {
      throw new PostkeyError(401, "INVALID_BOOTSTRAP_MAC", "Pairing bootstrap MAC verification failed");
    }

    // 2. Enforce single-use pairing_nonce (cannot reuse consumed or already-challenged nonce)
    const existing = this.sql
      .exec<{ consumed: number }>(
        "SELECT consumed FROM pairing_challenges WHERE pairing_nonce = ?",
        pairingNonce
      )
      .toArray()[0];
    if (existing) {
      throw new PostkeyError(409, "PAIRING_NONCE_REUSED", "Pairing nonce has already been used");
    }

    // 3. Generate Worker challenge nonce + Worker composite signature
    const workerKeys = loadWorkerIdentityFromEnv(this.env);
    const workerChallengeNonce = bytesToBase64Url(randomBytes(24));
    const commitmentCode = computePairingCommitmentCode({
      worker_id: this.env.WORKER_ID,
      pairing_nonce: pairingNonce,
      worker_challenge_nonce: workerChallengeNonce,
      device_id: deviceId,
      pocket_address: pocketAddress,
    });

    const pubBundleSha256 = sha256(
      encodeDeterministicCbor({
        device_auth_pub_ed25519: edPub,
        device_auth_pub_mldsa65: dsaPub,
        device_kem_pub_mlkem768: kemPub,
        device_kem_pub_x25519: xPub,
        pocket_address: pocketAddress,
        pocket_mode: pocketMode,
        pocket_pub_key: pocketPubKey,
      })
    );

    const workerSig = await signCompositeTranscript(
      {
        device_id: deviceId,
        device_pub_bundle_sha256: pubBundleSha256,
        domain: "postkey/v1/pair-worker-challenge",
        expires_at: expiresAt,
        pairing_nonce: pairingNonce,
        version: PROTOCOL_VERSION,
        worker_challenge_nonce: workerChallengeNonce,
        worker_id: this.env.WORKER_ID,
      },
      workerKeys
    );

    this.sql.exec(
      `INSERT INTO pairing_challenges (
        pairing_nonce, expires_at, worker_challenge_nonce, device_id, device_name, platform,
        device_auth_pub_ed25519, device_auth_pub_mldsa65, device_kem_pub_x25519, device_kem_pub_mlkem768,
        pocket_address, pocket_mode, pocket_pub_key, factory_address, backup_owner, recovery_delay,
        account_salt, commitment_code, consumed, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      pairingNonce,
      expiresAt,
      workerChallengeNonce,
      deviceId,
      deviceName,
      platform,
      String(body["device_auth_pub_ed25519"]),
      String(body["device_auth_pub_mldsa65"]),
      String(body["device_kem_pub_x25519"]),
      String(body["device_kem_pub_mlkem768"]),
      pocketAddress,
      pocketMode,
      String(body["pocket_pub_key"]),
      factoryAddress ?? null,
      backupOwner ?? null,
      recoveryDelay ?? null,
      accountSalt ?? null,
      commitmentCode,
      now
    );

    return {
      worker_id: this.env.WORKER_ID,
      worker_pub_ed25519: bytesToBase64Url(workerKeys.ed25519PublicKey),
      worker_pub_mldsa65: bytesToBase64Url(workerKeys.mldsa65PublicKey),
      worker_challenge_nonce: workerChallengeNonce,
      worker_signature: bytesToBase64Url(workerSig),
      pairing_commitment_code: commitmentCode,
      expires_at: expiresAt,
    };
  }

  private async handlePairConfirm(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const pairingNonce = String(body["pairing_nonce"] ?? "").trim();
    const deviceId = String(body["device_id"] ?? "").trim();
    const deviceAuthSigB64 = String(body["device_auth_signature"] ?? "").trim();
    const walletPopSigB64 = String(body["wallet_pop_signature"] ?? "").trim();
    const walletPopScheme = String(body["wallet_pop_scheme"] ?? "").trim();

    if (!pairingNonce || !deviceId || !deviceAuthSigB64 || !walletPopSigB64) {
      throw new PostkeyError(400, "INVALID_PAIRING_CONFIRM", "Missing pairing confirm fields");
    }

    const challenge = this.sql
      .exec<{
        pairing_nonce: string;
        expires_at: number;
        worker_challenge_nonce: string;
        device_id: string;
        device_name: string;
        platform: string;
        device_auth_pub_ed25519: string;
        device_auth_pub_mldsa65: string;
        device_kem_pub_x25519: string;
        device_kem_pub_mlkem768: string;
        pocket_address: string;
        pocket_mode: PocketMode;
        pocket_pub_key: string;
        factory_address: string | null;
        backup_owner: string | null;
        recovery_delay: number | null;
        account_salt: string | null;
        consumed: number;
      }>("SELECT * FROM pairing_challenges WHERE pairing_nonce = ?", pairingNonce)
      .toArray()[0];

    const now = nowSec();
    if (!challenge || challenge.device_id !== deviceId) {
      throw new PostkeyError(404, "PAIRING_CHALLENGE_NOT_FOUND", "Unknown pairing challenge");
    }
    if (challenge.consumed === 1) {
      throw new PostkeyError(409, "PAIRING_NONCE_REUSED", "Pairing challenge already consumed");
    }
    if (challenge.expires_at <= now) {
      throw new PostkeyError(401, "PAIRING_EXPIRED", "Pairing challenge expired");
    }

    // 1. Verify composite Ed25519 + ML-DSA-65 device-auth signature
    const deviceAuthOk = await verifyCompositeTranscript(
      {
        device_id: challenge.device_id,
        domain: "postkey/v1/pair-device-confirm",
        pairing_nonce: challenge.pairing_nonce,
        pocket_address: challenge.pocket_address,
        pocket_mode: challenge.pocket_mode,
        version: PROTOCOL_VERSION,
        worker_challenge_nonce: challenge.worker_challenge_nonce,
        worker_id: this.env.WORKER_ID,
      },
      decodeBase64UrlStrict(deviceAuthSigB64, "device_auth_signature"),
      {
        ed25519PublicKey: base64UrlToBytes(challenge.device_auth_pub_ed25519),
        mldsa65PublicKey: base64UrlToBytes(challenge.device_auth_pub_mldsa65),
      }
    );
    if (!deviceAuthOk) {
      throw new PostkeyError(401, "INVALID_DEVICE_SIGNATURE", "Device composite signature invalid");
    }

    // 2. Verify wallet-key Proof-of-Possession (prevents self-asserted rogue pocket addresses!)
    const popTranscript = buildWalletPopTranscript({
      worker_id: this.env.WORKER_ID,
      pairing_nonce: challenge.pairing_nonce,
      worker_challenge_nonce: challenge.worker_challenge_nonce,
      device_id: challenge.device_id,
      pocket_address: challenge.pocket_address,
      pocket_mode: challenge.pocket_mode,
      factory_address: challenge.factory_address ?? undefined,
      backup_owner: challenge.backup_owner ?? undefined,
      recovery_delay:
        challenge.pocket_mode === "smart_account" && challenge.recovery_delay !== null
          ? challenge.recovery_delay
          : undefined,
      account_salt: challenge.account_salt ?? undefined,
    });
    const popSigBytes = decodeBase64UrlStrict(walletPopSigB64, "wallet_pop_signature");

    if (challenge.pocket_mode === "eoa") {
      if (walletPopScheme !== "secp256k1_eip191") {
        throw new PostkeyError(400, "INVALID_POP_SCHEME", "EOA pocket requires secp256k1_eip191 PoP");
      }
      const popOk = verifySecp256k1Eip191Pop(popTranscript, popSigBytes, challenge.pocket_address);
      if (!popOk) {
        throw new PostkeyError(401, "INVALID_WALLET_POP", "EOA wallet proof-of-possession failed");
      }
    } else {
      // Smart Account P-256 PoP MUST verify BOTH P-256 signature AND server-derived canonical CREATE2 address!
      if (walletPopScheme !== "p256_sha256") {
        throw new PostkeyError(400, "INVALID_POP_SCHEME", "Smart Account pocket requires p256_sha256 PoP");
      }
      const pocketPubBytes = base64UrlToBytes(challenge.pocket_pub_key);
      const sigOk = verifyP256Pop(popTranscript, popSigBytes, pocketPubBytes);
      if (!sigOk) {
        throw new PostkeyError(401, "INVALID_WALLET_POP", "P-256 wallet proof-of-possession signature invalid");
      }

      const accountVersion = smartFactoryVersion(this.env, challenge.factory_address);
      if (
        !challenge.factory_address ||
        !challenge.backup_owner ||
        !challenge.account_salt
      ) {
        throw new PostkeyError(
          400,
          "MISSING_SMART_ACCOUNT_BINDING",
          "Smart Account pairing requires pinned factory_address, backup_owner, and account_salt"
        );
      }

      const raw64 =
        pocketPubBytes.length === 65 && pocketPubBytes[0] === 0x04
          ? pocketPubBytes.subarray(1, 65)
          : pocketPubBytes;
      if (raw64.length !== 64) {
        throw new PostkeyError(400, "INVALID_POCKET_PUBKEY", "P-256 public key must be 64 or 65 bytes");
      }

      // Derive initCodeHash strictly SERVER-SIDE from canonical PostkeySmartAccount.creationCode!
      const derived = computeCanonicalSmartAccountAddress({
        factoryAddress: challenge.factory_address,
        accountVersion,
        pocketPubKey64: raw64,
        backupOwner: challenge.backup_owner,
        recoveryDelay: BigInt(challenge.recovery_delay ?? 0),
        userSaltHex: challenge.account_salt,
      });
      if (derived.address.toLowerCase() !== challenge.pocket_address.toLowerCase()) {
        throw new PostkeyError(
          401,
          "SMART_ACCOUNT_ADDRESS_MISMATCH",
          "Pocket address does not match canonical server-derived PostkeyAccountFactory CREATE2 address"
        );
      }
    }

    // 3. Atomically consume pairing nonce and activate device + pocket (NEVER resurrect revoked device_id!)
    let pocketId = "";
    this.ctx.storage.transactionSync(() => {
      const check = this.sql
        .exec<{ consumed: number }>(
          "SELECT consumed FROM pairing_challenges WHERE pairing_nonce = ?",
          pairingNonce
        )
        .toArray()[0];
      if (!check || check.consumed === 1) {
        throw new PostkeyError(409, "PAIRING_NONCE_REUSED", "Pairing challenge already consumed");
      }
      if (pairingNonce.startsWith("lnk_")) {
        if (this.sql.exec("SELECT 1 FROM devices LIMIT 1").toArray().length) {
          throw new PostkeyError(409, "LINK_CLAIMED", "This wallet is already linked");
        }
        this.sql.exec("INSERT INTO schema_meta (key,value) VALUES ('wallet_route', ?)", pairingNonce.slice(4));
      }
      const existingDev = this.sql
        .exec<{ status: string }>("SELECT status FROM devices WHERE device_id = ?", challenge.device_id)
        .toArray()[0];
      if (existingDev) {
        throw new PostkeyError(
          409,
          "DEVICE_ID_ALREADY_EXISTS",
          "Cannot reuse or resurrect an existing/revoked device_id"
        );
      }

      this.sql.exec(
        "UPDATE pairing_challenges SET consumed = 1 WHERE pairing_nonce = ?",
        pairingNonce
      );

      this.sql.exec(
        `INSERT INTO devices (
          device_id, device_name, platform, status,
          device_auth_pub_ed25519, device_auth_pub_mldsa65,
          device_kem_pub_x25519, device_kem_pub_mlkem768,
          kem_key_version, created_at, revoked_at
        ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, 1, ?, NULL)`,
        challenge.device_id,
        challenge.device_name,
        challenge.platform,
        challenge.device_auth_pub_ed25519,
        challenge.device_auth_pub_mldsa65,
        challenge.device_kem_pub_x25519,
        challenge.device_kem_pub_mlkem768,
        now
      );

      const existingPocket = this.sql
        .exec<{ pocket_id: string }>(
          "SELECT pocket_id FROM pockets WHERE pocket_address = ?",
          challenge.pocket_address
        )
        .toArray()[0];
      pocketId = existingPocket?.pocket_id ?? randomId("pkt");

      this.sql.exec(
        `INSERT OR REPLACE INTO pockets (
          pocket_id, pocket_address, pocket_mode, pocket_pub_key,
          factory_address, backup_owner, recovery_delay, account_salt, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)`,
        pocketId,
        challenge.pocket_address,
        challenge.pocket_mode,
        challenge.pocket_pub_key,
        challenge.factory_address,
        challenge.backup_owner,
        challenge.recovery_delay ?? 0,
        challenge.account_salt,
        now
      );

      appendHashChainedEvent(this.sql, {
        event_type: "DEVICE_PAIRED",
        actor: `device:${challenge.device_id}`,
        payload: {
          device_id: challenge.device_id,
          pocket_id: pocketId,
          pocket_address: challenge.pocket_address,
          pocket_mode: challenge.pocket_mode,
        },
        nowSec: now,
      });
    });

    const eventHead = await this.getSignedEventHead();
    return {
      device_id: challenge.device_id,
      pocket_id: pocketId,
      pocket_address: challenge.pocket_address,
      pocket_mode: challenge.pocket_mode,
      status: "active",
      event_head: eventHead,
    };
  }

  // ============================================================================
  // Synchronous Auth Verification (Agent Tokens + Composite Device Signatures)
  // ============================================================================

  private verifyAgentTokenSync(body: Record<string, unknown>): Record<string, unknown> {
    const tokenHash = String(body["token_hash"] ?? "");
    if (!tokenHash) {
      return { valid: false, code: "AUTH_REQUIRED" };
    }
    const now = nowSec();
    const row = this.sql
      .exec<{
        token_id: string;
        token_type: string;
        client_id: string;
        client_name: string;
        scopes_json: string;
        revoked: number;
        expires_at: number | null;
      }>(
        "SELECT token_id, token_type, client_id, client_name, scopes_json, revoked, expires_at FROM agent_tokens WHERE token_hash = ?",
        tokenHash
      )
      .toArray()[0];

    if (!row || row.token_type === "oauth_refresh") {
      return { valid: false, code: "AUTH_REQUIRED" };
    }
    if (row.revoked === 1) {
      return { valid: false, code: "TOKEN_REVOKED" };
    }
    if (row.expires_at !== null && row.expires_at <= now) {
      return { valid: false, code: "TOKEN_EXPIRED" };
    }

    const st = this.getCoordinatorStateRow();
    const ctrl = this.sql
      .exec<{ muted: number; cooldown_until: number }>(
        "SELECT muted, cooldown_until FROM agent_controls WHERE client_id = ?",
        row.client_id
      )
      .toArray()[0];

    return {
      valid: true,
      token_id: row.token_id,
      client_id: row.client_id,
      client_name: row.client_name,
      scopes: JSON.parse(row.scopes_json) as AgentScope[],
      frozen: st.frozen === 1,
      freeze_reason: st.freeze_reason,
      muted: ctrl ? ctrl.muted === 1 : false,
      cooldown_until: ctrl?.cooldown_until ?? 0,
    };
  }

  private async verifyDeviceRequestSync(
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    const deviceId = String(body["device_id"] ?? "").trim();
    const ts = Number(body["ts"] ?? 0);
    const nonce = String(body["nonce"] ?? "").trim();
    const sigB64 = String(body["signature"] ?? "").trim();
    const method = String(body["method"] ?? "").toUpperCase();
    const pathAndQuery = String(body["path_and_query"] ?? "");
    const bodySha256Hex = String(body["body_sha256_hex"] ?? "");

    if (!deviceId || !Number.isInteger(ts) || !nonce || nonce.length < 16 || !sigB64) {
      return { valid: false, code: "AUTH_REQUIRED", message: "Missing device auth headers" };
    }

    const now = nowSec();
    if (Math.abs(now - ts) > 60) {
      return { valid: false, code: "TIMESTAMP_SKEW", message: "Device auth timestamp outside ±60s window" };
    }

    const dev = this.sql
      .exec<DeviceRow>("SELECT * FROM devices WHERE device_id = ?", deviceId)
      .toArray()[0];
    if (!dev || dev.status !== "active") {
      return { valid: false, code: "DEVICE_REVOKED", message: "Device unknown or revoked" };
    }

    // Check single-use (device_id, nonce) replay cache BEFORE expensive signature check?
    // Checking replay first avoids replay work; inserting AFTER valid signature avoids unauth DoS filling nonce cache!
    const seen = this.sql
      .exec<{ nonce: string }>(
        "SELECT nonce FROM device_request_nonces WHERE device_id = ? AND nonce = ? AND expires_at > ?",
        deviceId,
        nonce,
        now
      )
      .toArray()[0];
    if (seen) {
      return { valid: false, code: "REPLAY_DETECTED", message: "Device request nonce already used" };
    }

    const bodyShaBytes = new Uint8Array(
      (bodySha256Hex.match(/.{2}/g) ?? []).map((h) => parseInt(h, 16))
    );
    if (bodyShaBytes.length !== 32) {
      return { valid: false, code: "INVALID_DIGEST", message: "Invalid body SHA-256 digest" };
    }

    let sigBytes: Uint8Array;
    try {
      sigBytes = base64UrlToBytes(sigB64);
    } catch {
      return { valid: false, code: "INVALID_SIGNATURE", message: "Malformed base64url signature" };
    }

    // Bind a signature to this wallet even after the same phone restores another wallet.
    const route = this.walletRoute();
    const valid = await verifyCompositeTranscript(
      {
        body_sha256: bodyShaBytes,
        device_id: deviceId,
        domain: "postkey/v1/device-http",
        method,
        nonce,
        path_and_query: pathAndQuery,
        ts,
        version: PROTOCOL_VERSION,
        worker_id: this.env.WORKER_ID + (route ? "/" + route : ""),
      },
      sigBytes,
      {
        ed25519PublicKey: base64UrlToBytes(dev.device_auth_pub_ed25519),
        mldsa65PublicKey: base64UrlToBytes(dev.device_auth_pub_mldsa65),
      }
    );

    if (!valid) {
      return { valid: false, code: "INVALID_DEVICE_SIGNATURE", message: "Composite Ed25519+ML-DSA-65 signature invalid" };
    }

    // Record (device_id, nonce) atomically to prevent concurrent replay race!
    const inserted = this.ctx.storage.transactionSync(() => {
      const dup = this.sql
        .exec<{ nonce: string }>(
          "SELECT nonce FROM device_request_nonces WHERE device_id = ? AND nonce = ?",
          deviceId,
          nonce
        )
        .toArray()[0];
      if (dup) return false;
      this.sql.exec(
        "INSERT INTO device_request_nonces (device_id, nonce, expires_at) VALUES (?, ?, ?)",
        deviceId,
        nonce,
        now + DEVICE_NONCE_TTL_SEC
      );
      return true;
    });

    if (!inserted) {
      return { valid: false, code: "REPLAY_DETECTED", message: "Concurrent nonce replay blocked" };
    }

    await this.scheduleNextAlarm();
    return {
      valid: true,
      device_id: dev.device_id,
      device_name: dev.device_name,
      platform: dev.platform,
    };
  }

  // ============================================================================
  // OAuth 2.1, DCR Rate Limiting, Phone-Approved /authorize Consents & Tokens
  // ============================================================================

  private handleDcrRegister(body: Record<string, unknown>): Record<string, unknown> {
    const rateKey = String(body["rate_key"] ?? "global");
    const clientName = sanitizeUntrustedString(body["client_name"] ?? "MCP Client", 64, {
      asciiOnly: true,
    });
    const redirectUris = body["redirect_uris"] as string[];
    const now = nowSec();

    const clientId = this.ctx.storage.transactionSync(() => {
      // Rate limit: max 5 DCR registrations per hour per bucket
      const bucket = this.sql
        .exec<{ count: number; window_reset_at: number }>(
          "SELECT count, window_reset_at FROM dcr_rate_limits WHERE bucket_key = ?",
          rateKey
        )
        .toArray()[0];
      if (bucket && bucket.window_reset_at > now) {
        if (bucket.count >= 5) {
          throw new PostkeyError(429, "RATE_LIMITED", "DCR registration rate limit exceeded");
        }
        this.sql.exec(
          "UPDATE dcr_rate_limits SET count = count + 1 WHERE bucket_key = ?",
          rateKey
        );
      } else {
        this.sql.exec(
          "INSERT OR REPLACE INTO dcr_rate_limits (bucket_key, count, window_reset_at) VALUES (?, 1, ?)",
          rateKey,
          now + 3600
        );
      }

      const id = randomId("cli");
      this.sql.exec(
        `INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, source, created_at)
         VALUES (?, ?, ?, 'dcr', ?)`,
        id,
        clientName,
        JSON.stringify(redirectUris),
        now
      );
      return id;
    });

    return {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    };
  }

  private upsertOAuthClient(body: Record<string, unknown>): Record<string, unknown> {
    const clientId = String(body["client_id"] ?? "");
    const clientName = sanitizeUntrustedString(body["client_name"] ?? clientId, 64, {
      asciiOnly: true,
    });
    const redirectUris = body["redirect_uris"] as string[];
    const source = String(body["source"] ?? "cimd");
    this.sql.exec(
      `INSERT OR REPLACE INTO oauth_clients (client_id, client_name, redirect_uris_json, source, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      clientId,
      clientName,
      JSON.stringify(redirectUris),
      source,
      nowSec()
    );
    return { client_id: clientId, client_name: clientName, redirect_uris: redirectUris };
  }

  private getOAuthClient(clientId: string): Record<string, unknown> {
    const row = this.sql
      .exec<{
        client_id: string;
        client_name: string;
        redirect_uris_json: string;
        source: string;
        created_at: number;
      }>(
        "SELECT client_id, client_name, redirect_uris_json, source, created_at FROM oauth_clients WHERE client_id = ?",
        clientId
      )
      .toArray()[0];
    if (!row) return { found: false };
    return {
      found: true,
      client_id: row.client_id,
      client_name: row.client_name,
      redirect_uris: JSON.parse(row.redirect_uris_json) as string[],
      source: row.source,
      created_at: row.created_at,
    };
  }

  private walletRoute(): string | undefined {
    return this.sql.exec<{ value: string }>("SELECT value FROM schema_meta WHERE key = 'wallet_route'").toArray()[0]?.value;
  }

  // The public routing prefix is part of the credential hash verified by its coordinator.
  private credential(prefix: string, size = 32): string {
    const route = this.walletRoute();
    return prefix + "_" + (route ? route + "." : "") + bytesToBase64Url(randomBytes(size));
  }

  private async createOAuthConsent(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const st = this.getCoordinatorStateRow();
    if (st.frozen === 1) {
      throw new PostkeyError(403, "WALLET_FROZEN", "Coordinator is frozen; new OAuth authorizations are blocked");
    }

    const clientId = String(body["client_id"] ?? "");
    const clientName = sanitizeUntrustedString(body["client_name"] ?? clientId, 64, { asciiOnly: true });
    const redirectUri = String(body["redirect_uri"] ?? "");
    const scopes = validateAndNormalizeScopes(body["scopes"] as string[]);
    const codeChallenge = String(body["code_challenge"] ?? "");
    const codeChallengeMethod = String(body["code_challenge_method"] ?? "");
    const stateParam = typeof body["state"] === "string" ? body["state"] : null;

    if (codeChallengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
      throw new PostkeyError(400, "INVALID_PKCE", "PKCE S256 code_challenge must be 43..128 base64url characters");
    }

    const now = nowSec();
    const expiresAt = Number(body["expires_at"]);
    const consentId = String(body["consent_id"] ?? "");
    const verificationCode = String(body["verification_code"] ?? "");
    const pollSecretHash = String(body["poll_secret_hash"] ?? "");
    if (!/^lnk_[a-f0-9]{32}$/.test(consentId) || !/^[0-9]{6}$/.test(verificationCode) ||
        !/^[a-f0-9]{64}$/.test(pollSecretHash) || !Number.isInteger(expiresAt) || expiresAt <= now ||
        expiresAt > now + OAUTH_CONSENT_TTL_SEC || body["wallet_route"] !== (this.walletRoute() ?? "legacy")) {
      throw new PostkeyError(400, "INVALID_LINK", "Invalid or expired wallet link");
    }

    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        `INSERT INTO oauth_consents (
          consent_id, client_id, client_name, redirect_uri, scopes_json,
          code_challenge, code_challenge_method, state_param, verification_code,
          poll_secret_hash, status, created_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'S256', ?, ?, ?, 'PENDING', ?, ?)`,
        consentId,
        clientId,
        clientName,
        redirectUri,
        JSON.stringify(scopes),
        codeChallenge,
        stateParam,
        verificationCode,
        pollSecretHash,
        now,
        expiresAt
      );

      this.sql.exec(
        `INSERT INTO outbox_jobs (job_id, job_type, payload_json, run_after, status, created_at)
         VALUES (?, 'PUSH_CONSENT', ?, ?, 'PENDING', ?)`,
        randomId("job"),
        JSON.stringify({ consent_id: consentId }),
        Date.now(),
        now
      );
    });

    this.broadcastToDevices({
      type: "consent_pending",
      consent_id: consentId,
      client_id: clientId,
      client_name: clientName,
      redirect_uri: redirectUri,
      scopes,
      verification_code: verificationCode,
      expires_at: expiresAt,
    });

    await this.drainOutbox();
    await this.scheduleNextAlarm();

    return {
      consent_id: consentId,
      verification_code: verificationCode,
      status: "PENDING",
      expires_at: expiresAt,
      expires_in: expiresAt - now,
    };
  }

  /**
   * Atomically verifies poll session secret and claims single-use OAuth authorization code
   * strictly inside DO SQLite (NEVER stores or reads plaintext auth codes in eventually-consistent KV!).
   */
  private claimOAuthConsent(body: Record<string, unknown>): Record<string, unknown> {
    const consentId = String(body["consent_id"] ?? "");
    const providedHash = String(body["poll_secret_hash"] ?? "");
    if (!consentId || providedHash.length !== 64) {
      throw new PostkeyError(401, "POLL_AUTH_REQUIRED", "Invalid poll credentials");
    }

    const now = nowSec();
    return this.ctx.storage.transactionSync(() => {
      const row = this.sql
        .exec<{
          consent_id: string;
          client_id: string;
          client_name: string;
          scopes_json: string;
          verification_code: string;
          status: string;
          redirect_uri: string;
          state_param: string | null;
          poll_secret_hash: string;
          auth_code_pickup: string | null;
          code_picked_up: number;
          expires_at: number;
        }>(
          `SELECT consent_id, client_id, client_name, scopes_json, verification_code, status, redirect_uri,
                  state_param, poll_secret_hash, auth_code_pickup, code_picked_up, expires_at
           FROM oauth_consents WHERE consent_id = ?`,
          consentId
        )
        .toArray()[0];

      if (!row) {
        throw new PostkeyError(404, "CONSENT_NOT_FOUND", "Unknown OAuth consent request");
      }
      if (!constantTimeEqual(utf8ToBytes(row.poll_secret_hash), utf8ToBytes(providedHash))) {
        throw new PostkeyError(401, "INVALID_POLL_SECRET", "Poll session secret mismatch");
      }

      if (row.status === "PENDING") {
        if (row.expires_at <= now) {
          this.sql.exec("UPDATE oauth_consents SET status = 'EXPIRED' WHERE consent_id = ?", consentId);
          return {
            consent_id: row.consent_id,
            status: "EXPIRED",
            redirect_uri: row.redirect_uri,
            state: row.state_param,
          };
        }
        return {
          consent_id: row.consent_id,
          status: "PENDING",
          client_id: row.client_id,
          client_name: row.client_name,
          scopes: JSON.parse(row.scopes_json) as AgentScope[],
          verification_code: row.verification_code,
          redirect_uri: row.redirect_uri,
          state: row.state_param,
        };
      }

      if (row.status === "DENIED" || row.status === "EXPIRED") {
        return {
          consent_id: row.consent_id,
          status: row.status,
          redirect_uri: row.redirect_uri,
          state: row.state_param,
        };
      }

      if (row.status === "APPROVED") {
        if (row.code_picked_up === 1 || !row.auth_code_pickup || row.expires_at <= now) {
          throw new PostkeyError(410, "CODE_EXPIRED", "Authorization code already claimed or expired");
        }
        // Single-use atomic claim: clear plaintext pickup immediately in SQLite!
        this.sql.exec(
          "UPDATE oauth_consents SET code_picked_up = 1, auth_code_pickup = NULL WHERE consent_id = ?",
          consentId
        );
        return {
          consent_id: row.consent_id,
          status: "APPROVED",
          code: row.auth_code_pickup,
          redirect_uri: row.redirect_uri,
          state: row.state_param,
        };
      }

      return {
        consent_id: row.consent_id,
        status: row.status,
        redirect_uri: row.redirect_uri,
        state: row.state_param,
      };
    });
  }

  private getOAuthConsentStatus(consentId: string): Record<string, unknown> {
    const now = nowSec();
    const row = this.sql
      .exec<{
        consent_id: string;
        status: string;
        redirect_uri: string;
        state_param: string | null;
        expires_at: number;
      }>("SELECT consent_id, status, redirect_uri, state_param, expires_at FROM oauth_consents WHERE consent_id = ?", consentId)
      .toArray()[0];

    if (!row) {
      throw new PostkeyError(404, "CONSENT_NOT_FOUND", "Unknown OAuth consent request");
    }
    const status = row.status === "PENDING" && row.expires_at <= now ? "EXPIRED" : row.status;
    return {
      consent_id: row.consent_id,
      status,
      redirect_uri: row.redirect_uri,
      state: row.state_param,
      expires_at: row.expires_at,
    };
  }

  private listPendingOAuthConsents(): Record<string, unknown> {
    const now = nowSec();
    const rows = this.sql
      .exec<{
        consent_id: string;
        client_id: string;
        client_name: string;
        redirect_uri: string;
        scopes_json: string;
        verification_code: string;
        created_at: number;
        expires_at: number;
      }>(
        `SELECT consent_id, client_id, client_name, redirect_uri, scopes_json, verification_code, created_at, expires_at
         FROM oauth_consents
         WHERE status = 'PENDING' AND expires_at > ?
         ORDER BY created_at DESC, rowid DESC`,
        now
      )
      .toArray();

    return {
      consents: rows.map((r) => ({
        consent_id: r.consent_id,
        client_id: r.client_id,
        client_name: r.client_name,
        redirect_uri: r.redirect_uri,
        scopes: JSON.parse(r.scopes_json) as AgentScope[],
        verification_code: r.verification_code,
        created_at: r.created_at,
        expires_at: r.expires_at,
      })),
    };
  }

  private async decideOAuthConsent(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const consentId = String(body["consent_id"] ?? "");
    const decision = String(body["decision"] ?? "");
    const deviceId = String(body["device_id"] ?? "");
    if (decision !== "approve" && decision !== "deny") {
      throw new PostkeyError(400, "INVALID_DECISION", "decision must be 'approve' or 'deny'");
    }

    const now = nowSec();
    let rawCode: string | null = null;
    let redirectUri = "";
    let stateParam: string | null = null;

    this.ctx.storage.transactionSync(() => {
      const row = this.sql
        .exec<{
          consent_id: string;
          client_id: string;
          redirect_uri: string;
          scopes_json: string;
          state_param: string | null;
          status: string;
          expires_at: number;
        }>("SELECT * FROM oauth_consents WHERE consent_id = ?", consentId)
        .toArray()[0];
      if (!row) throw new PostkeyError(404, "CONSENT_NOT_FOUND", "Unknown OAuth consent");
      if (row.status !== "PENDING") {
        throw new PostkeyError(409, "CONSENT_ALREADY_DECIDED", `Consent already in state ${row.status}`);
      }
      if (row.expires_at <= now) {
        this.sql.exec("UPDATE oauth_consents SET status = 'EXPIRED' WHERE consent_id = ?", consentId);
        throw new PostkeyError(410, "CONSENT_EXPIRED", "OAuth consent request expired");
      }

      redirectUri = row.redirect_uri;
      stateParam = row.state_param;

      if (decision === "deny") {
        this.sql.exec(
          "UPDATE oauth_consents SET status = 'DENIED', decided_at = ? WHERE consent_id = ?",
          now,
          consentId
        );
        appendHashChainedEvent(this.sql, {
          event_type: "OAUTH_CONSENT_DENIED",
          actor: `device:${deviceId}`,
          payload: { consent_id: consentId, client_id: row.client_id },
          nowSec: now,
        });
      } else {
        rawCode = this.credential("pkc", 32);
        const codeHash = bytesToHex(sha256(utf8ToBytes(rawCode)));
        // Store single-use pickup atomically in DO SQLite (NEVER in eventually-consistent KV!)
        this.sql.exec(
          `UPDATE oauth_consents
           SET status = 'APPROVED', auth_code_hash = ?, auth_code_pickup = ?, code_picked_up = 0,
               decided_at = ?, expires_at = ?
           WHERE consent_id = ?`,
          codeHash,
          rawCode,
          now,
          now + 120, // short-lived 120s auth code!
          consentId
        );
        appendHashChainedEvent(this.sql, {
          event_type: "OAUTH_CONSENT_APPROVED",
          actor: `device:${deviceId}`,
          payload: {
            consent_id: consentId,
            client_id: row.client_id,
            scopes: JSON.parse(row.scopes_json),
          },
          nowSec: now,
        });
      }
    });

    if (decision === "approve") {
      await this.scheduleNextAlarm();
    }

    return {
      consent_id: consentId,
      status: decision === "approve" ? "APPROVED" : "DENIED",
    };
  }

  private exchangeAuthCode(body: Record<string, unknown>): Record<string, unknown> {
    const code = String(body["code"] ?? "");
    const codeVerifier = String(body["code_verifier"] ?? "");
    const clientId = String(body["client_id"] ?? "");
    const redirectUri = String(body["redirect_uri"] ?? "");

    if (!code || !codeVerifier || !clientId || !redirectUri) {
      throw new PostkeyError(400, "INVALID_REQUEST", "Missing code, code_verifier, client_id, or redirect_uri");
    }

    const st = this.getCoordinatorStateRow();
    if (st.frozen === 1) {
      throw new PostkeyError(403, "WALLET_FROZEN", "Coordinator is frozen");
    }

    const codeHash = bytesToHex(sha256(utf8ToBytes(code)));
    const expectedChallenge = bytesToBase64Url(sha256(utf8ToBytes(codeVerifier)));
    const now = nowSec();

    return this.ctx.storage.transactionSync(() => {
      const row = this.sql
        .exec<{
          consent_id: string;
          client_id: string;
          client_name: string;
          redirect_uri: string;
          scopes_json: string;
          code_challenge: string;
          status: string;
          expires_at: number;
        }>("SELECT * FROM oauth_consents WHERE auth_code_hash = ?", codeHash)
        .toArray()[0];

      if (!row || row.status !== "APPROVED") {
        throw new PostkeyError(400, "INVALID_GRANT", "Authorization code invalid or already consumed");
      }
      if (row.expires_at <= now) {
        throw new PostkeyError(400, "INVALID_GRANT", "Authorization code expired");
      }
      if (row.client_id !== clientId || row.redirect_uri !== redirectUri) {
        throw new PostkeyError(400, "INVALID_GRANT", "client_id or redirect_uri mismatch");
      }
      if (row.code_challenge !== expectedChallenge) {
        throw new PostkeyError(400, "INVALID_GRANT", "PKCE S256 code_verifier mismatch");
      }

      // Single-use consume & scrub plaintext pickup immediately
      this.sql.exec(
        "UPDATE oauth_consents SET status = 'CONSUMED', auth_code_pickup = NULL, code_picked_up = 1 WHERE consent_id = ?",
        row.consent_id
      );

      const app = appIdentity(row.client_id, row.client_name, row.redirect_uri);
      return this.issueOAuthTokens(row.client_id, app.isGrokBot ? "Grok Bot (Cursor)" : row.client_name, row.scopes_json, now);
    });
  }

  // Always called within the code exchange or refresh transaction. The first
  // access ID remains the connection's handle across rotations. Null denotes
  // a legacy grant for which we have no reliable grouping information.
  private issueOAuthTokens(
    clientId: string, name: string, scopesJson: string, now: number, grantId?: string | null
  ): Record<string, unknown> {
    const scopes = validateAndNormalizeScopes(JSON.parse(scopesJson) as string[]);
    const accessToken = this.credential("pka");
    const refreshToken = this.credential("pkr");
    const accessId = randomId("tok");
    const accessTtl = 3600;

    for (const [id, token, type, ttl] of [
      [accessId, accessToken, "oauth_access", accessTtl],
      [randomId("tok"), refreshToken, "oauth_refresh", 30 * 86400],
    ] as const) {
      this.sql.exec(
        `INSERT INTO agent_tokens
           (token_id, grant_id, token_hash, token_type, client_id, client_name, scopes_json, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id,
        grantId === undefined ? accessId : grantId,
        bytesToHex(sha256(utf8ToBytes(token))),
        type,
        clientId,
        name,
        JSON.stringify(scopes),
        now + ttl,
        now
      );
    }

    return {
      access_token: accessToken,
      refresh_token: refreshToken,
      token_type: "Bearer",
      expires_in: accessTtl,
      scope: scopes.join(" "),
    };
  }

  private refreshOAuthToken(body: Record<string, unknown>): Record<string, unknown> {
    const refreshToken = String(body["refresh_token"] ?? "");
    const clientId = String(body["client_id"] ?? "");
    if (!refreshToken) {
      throw new PostkeyError(400, "INVALID_REQUEST", "Missing refresh_token");
    }

    const st = this.getCoordinatorStateRow();
    if (st.frozen === 1) {
      throw new PostkeyError(403, "WALLET_FROZEN", "Coordinator is frozen");
    }

    const tokenHash = bytesToHex(sha256(utf8ToBytes(refreshToken)));
    const now = nowSec();

    return this.ctx.storage.transactionSync(() => {
      const row = this.sql
        .exec<{
          token_id: string;
          grant_id: string | null;
          client_id: string;
          client_name: string;
          scopes_json: string;
          revoked: number;
          expires_at: number | null;
        }>(
          "SELECT token_id, grant_id, client_id, client_name, scopes_json, revoked, expires_at FROM agent_tokens WHERE token_hash = ? AND token_type = 'oauth_refresh'",
          tokenHash
        )
        .toArray()[0];

      if (!row || row.revoked === 1 || (row.expires_at !== null && row.expires_at <= now)) {
        throw new PostkeyError(401, "INVALID_GRANT", "Refresh token invalid, expired, or revoked");
      }
      if (clientId && row.client_id !== clientId) {
        throw new PostkeyError(401, "INVALID_GRANT", "Refresh token client_id mismatch");
      }

      // Rotate refresh token (revoke old refresh token immediately!)
      this.sql.exec(
        "UPDATE agent_tokens SET revoked = 1, revoked_at = ? WHERE token_id = ?",
        now,
        row.token_id
      );

      return this.issueOAuthTokens(row.client_id, row.client_name, row.scopes_json, now, row.grant_id);
    });
  }

  private async mintStaticAgentToken(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const name = sanitizeUntrustedString(body["name"] ?? "CLI / Headless Agent", 64, {
      asciiOnly: true,
    });
    const deviceId = String(body["device_id"] ?? "device");
    const scopes = validateAndNormalizeScopes(body["scopes"] as string | string[]);
    const expiresInSec =
      typeof body["expires_in_seconds"] === "number" && body["expires_in_seconds"] > 0
        ? Math.min(365 * 86400, Math.floor(body["expires_in_seconds"]))
        : null;

    const now = nowSec();
    const expiresAt = expiresInSec ? now + expiresInSec : null;
    const tokenId = randomId("tok");
    const clientId = sanitizeUntrustedString(body["client_id"] ?? `static_${tokenId}`, 64, {
      asciiOnly: true,
    });
    const rawToken = this.credential("pks", 32);
    const tokenHash = bytesToHex(sha256(utf8ToBytes(rawToken)));

    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        `INSERT INTO agent_tokens (token_id, token_hash, token_type, client_id, client_name, scopes_json, revoked, expires_at, created_at)
         VALUES (?, ?, 'static', ?, ?, ?, 0, ?, ?)`,
        tokenId,
        tokenHash,
        clientId,
        name,
        JSON.stringify(scopes),
        expiresAt,
        now
      );
      appendHashChainedEvent(this.sql, {
        event_type: "TOKEN_MINTED",
        actor: `device:${deviceId}`,
        payload: { token_id: tokenId, client_id: clientId, name, scopes, expires_at: expiresAt },
        nowSec: now,
      });
    });

    return {
      token_id: tokenId,
      client_id: clientId,
      token: rawToken, // Shown ONCE! Only SHA-256 hash is persisted in DO SQLite.
      name,
      scopes,
      expires_at: expiresAt,
      created_at: now,
    };
  }

  private listAgentTokens(): Record<string, unknown> {
    const rows = this.sql
      .exec<{
        token_id: string;
        token_type: string;
        client_id: string;
        client_name: string;
        scopes_json: string;
        revoked: number;
        expires_at: number | null;
        created_at: number;
        revoked_at: number | null;
      }>(
        // Show a single connection until all access and renewal rights expire
        // or are revoked. Never extend the expiry of any actual credential.
        `WITH grants AS (
           SELECT grant_id, MIN(revoked) AS revoked,
                  MAX(CASE WHEN revoked = 0 THEN expires_at END) AS expires_at,
                  MAX(revoked_at) AS revoked_at
             FROM agent_tokens WHERE grant_id IS NOT NULL GROUP BY grant_id
         )
         SELECT t.token_id, t.token_type, t.client_id, t.client_name, t.scopes_json, t.created_at,
                COALESCE(g.revoked, t.revoked) AS revoked,
                COALESCE(g.expires_at, t.expires_at) AS expires_at,
                CASE WHEN g.revoked = 0 THEN NULL ELSE COALESCE(g.revoked_at, t.revoked_at) END AS revoked_at
           FROM agent_tokens t LEFT JOIN grants g ON g.grant_id = t.token_id
          WHERE t.grant_id IS NULL OR t.token_id = t.grant_id
          ORDER BY t.created_at DESC, t.rowid DESC`
      )
      .toArray();

    return {
      tokens: rows.map((r) => ({
        token_id: r.token_id,
        token_type: r.token_type,
        client_id: r.client_id,
        name: r.client_name,
        scopes: JSON.parse(r.scopes_json) as AgentScope[],
        revoked: r.revoked === 1,
        expires_at: r.expires_at,
        created_at: r.created_at,
        revoked_at: r.revoked_at,
      })),
    };
  }

  private async revokeTokenByHashOrId(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const tokenId = typeof body["token_id"] === "string" ? body["token_id"] : undefined;
    const tokenHash = typeof body["token_hash"] === "string" ? body["token_hash"] : undefined;
    const actor = String(body["actor"] ?? "device");
    const now = nowSec();

    const result = this.ctx.storage.transactionSync(() => {
      if (!tokenId && !tokenHash) return;
      const row = this.sql.exec<{ token_id: string; token_hash: string; grant_id: string | null }>(
        `SELECT token_id, token_hash, grant_id FROM agent_tokens WHERE ${tokenId ? "token_id" : "token_hash"} = ?`,
        tokenId || tokenHash!
      ).toArray()[0];
      if (!row) return;

      // The signed device DELETE disconnects one grant, never every login
      // for a client. OAuth revocation by credential hash stays token-specific.
      const grant = tokenId ? row.grant_id : null;
      const changed = this.sql.exec<{ token_id: string }>(
        `UPDATE agent_tokens SET revoked = 1, revoked_at = ?
          WHERE ${grant ? "grant_id" : "token_id"} = ? AND revoked = 0 RETURNING token_id`,
        now, grant ?? row.token_id
      ).toArray();
      if (changed.length) {
        appendHashChainedEvent(this.sql, {
          event_type: "TOKEN_REVOKED",
          actor,
          payload: { token_id: row.token_id, ...(grant ? { grant_id: grant } : {}) },
          nowSec: now,
        });
      }
      return { row, changed };
    });

    if (!result) return { revoked: false, token_id: null };
    for (const token of result.changed) {
      for (const ws of this.ctx.getWebSockets(`token:${token.token_id}`)) {
        try {
          ws.close(4001, "Token revoked");
        } catch {
          // ignore already closed sockets
        }
      }
    }

    // Only legacy tokens could have an entry in the old KV cache.
    if (!result.row.grant_id) {
      await this.env.OAUTH_KV.delete(`token:${result.row.token_hash}`);
    }
    return { revoked: true, token_id: result.row.token_id };
  }

  private getQuoteMeta(quoteId: string): Record<string, unknown> {
    const row = this.sql
      .exec<{ chain_id: number; pocket_id: string }>(
        "SELECT chain_id, pocket_id FROM quotes WHERE quote_id = ?",
        quoteId
      )
      .toArray()[0];
    if (!row) return { found: false };
    const pocket = this.sql
      .exec<Pick<PocketRow, "pocket_address" | "pocket_mode" | "factory_address">>(
        "SELECT pocket_address, pocket_mode, factory_address FROM pockets WHERE pocket_id = ?",
        row.pocket_id
      )
      .toArray()[0];
    if (!pocket) return { found: false };
    return {
      found: true,
      chain_id: row.chain_id,
      pocket_address: pocket.pocket_address,
      pocket_mode: pocket.pocket_mode,
      factory_address: pocket.factory_address,
    };
  }

  // ============================================================================
  // Quotes & Approvals State Machine + Atomic Spend & Nonce Reservations
  // ============================================================================

  private createQuote(body: Record<string, unknown>): Response {
    const clientId = String(body["client_id"] ?? "");
    const idempotencyKey = String(body["idempotency_key"] ?? "").trim();
    if (!idempotencyKey) {
      throw new PostkeyError(400, "IDEMPOTENCY_REQUIRED", "Idempotency-Key header is mandatory");
    }

    const requestHash = String(body["request_hash"] ?? "");
    const now = nowSec();

    const result = this.ctx.storage.transactionSync(() => {
      const idemScope = `quotes:${clientId}:${idempotencyKey}`;
      const cached = this.sql
        .exec<{ request_hash: string; status_code: number; response_json: string }>(
          "SELECT request_hash, status_code, response_json FROM idempotency_keys WHERE scope_key = ? AND expires_at > ?",
          idemScope,
          now
        )
        .toArray()[0];

      if (cached) {
        if (cached.request_hash !== requestHash) {
          throw new PostkeyError(
            409,
            "IDEMPOTENCY_CONFLICT",
            "Idempotency-Key was previously used with a different request payload"
          );
        }
        return { status: cached.status_code, body: JSON.parse(cached.response_json) };
      }

      this.assertCoordinatorWritableForAgentSync(clientId, now);

      const pocket = this.getPrimaryPocket();
      if (!pocket) {
        throw new PostkeyError(
          412,
          "NO_PAIRED_POCKET",
          "No active paired pocket wallet found. Pair your mobile device first."
        );
      }

      const quoteId = randomId("q");
      const intent = body["intent"] as SupportedIntent;
      const summary = body["summary"] as ApprovalSummary;
      const execution = body["execution"] as QuoteExecutionDetails;
      if (body["pocket_id"] !== undefined && body["pocket_id"] !== pocket.pocket_id) {
        throw new PostkeyError(409, "WALLET_CHANGED", "The connected wallet changed. Request a fresh quote.");
      }
      const ledger = ledgerForTransfer(this.env, pocket, intent.chain_id, summary.action);
      if (ledger && (!execution.ledger || intent.kind !== "erc20_transfer" || execution.to !== ledger.usdc)) {
        throw new PostkeyError(403, "LEDGER_USDC_ONLY", "Ledger payments require a verified USDC transfer.");
      }
      const expiresAt = Math.min(now + QUOTE_TTL_SEC, execution.ledger?.validUntil ?? Infinity);
      if (expiresAt <= now) throw new PostkeyError(409, "LEDGER_POLICY_EXPIRED", "Renew the policy with your Ledger.");
      const intentJson = JSON.stringify(intent);
      const intentHash = bytesToHex(sha256(encodeDeterministicCbor(intent as unknown as CborValue)));
      const executionJson = JSON.stringify(execution);
      const executionPayloadHash = bytesToHex(sha256(utf8ToBytes(executionJson)));
      const usdMicros = String(body["usd_micros"] ?? "0");

      this.sql.exec(
        `INSERT INTO quotes (
          quote_id, pocket_id, chain, chain_id, action, client_id,
          intent_json, intent_hash, summary_json, execution_json, execution_payload_hash,
          usd_micros, state, created_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUOTED', ?, ?)`,
        quoteId,
        pocket.pocket_id,
        summary.chain,
        intent.chain_id,
        summary.action,
        clientId,
        intentJson,
        intentHash,
        JSON.stringify(summary),
        executionJson,
        executionPayloadHash,
        usdMicros,
        now,
        expiresAt
      );

      const responsePayload = {
        quote_id: quoteId,
        action: summary.action,
        chain: summary.chain,
        chain_id: intent.chain_id,
        pocket_address: pocket.pocket_address,
        intent,
        amount_in: summary.amount_in,
        amount_in_atomic:
          intent.kind === "exact_input_swap" ? intent.amount_in_atomic : intent.amount_atomic,
        ...(summary.expected_out ? { expected_out: summary.expected_out } : {}),
        ...(execution.expected_out_atomic ? { expected_out_atomic: execution.expected_out_atomic } : {}),
        ...(summary.minimum_out ? { minimum_out: summary.minimum_out } : {}),
        ...(intent.kind === "exact_input_swap"
          ? {
              minimum_out_atomic: intent.minimum_out_atomic,
              swap_adapter: intent.adapter.adapter_id,
              deadline: intent.deadline,
            }
          : {}),
        estimated_fee_native: summary.estimated_fee_native,
        estimated_fee_native_atomic: String(body["estimated_fee_native_atomic"] ?? "0"),
        estimated_fee_usd: summary.estimated_fee_usd,
        max_total_fee_native_atomic: intent.max_total_fee_native_atomic,
        expires_at: expiresAt,
        expires_in: expiresAt - now,
        warnings: summary.warnings,
        execution_payload_hash: executionPayloadHash,
      };

      this.sql.exec(
        `INSERT INTO idempotency_keys (scope_key, request_hash, status_code, response_json, created_at, expires_at)
         VALUES (?, ?, 201, ?, ?, ?)`,
        idemScope,
        requestHash,
        JSON.stringify(responsePayload),
        now,
        now + IDEMPOTENCY_TTL_SEC
      );

      return { status: 201, body: responsePayload };
    });

    return jsonResponse(result.body, result.status);
  }

  private async createApproval(body: Record<string, unknown>): Promise<Response> {
    const clientId = String(body["client_id"] ?? "");
    const clientName = sanitizeUntrustedString(body["client_name"] ?? clientId, 64, { asciiOnly: true });
    const idempotencyKey = String(body["idempotency_key"] ?? "").trim();
    if (!idempotencyKey) {
      throw new PostkeyError(400, "IDEMPOTENCY_REQUIRED", "Idempotency-Key header is mandatory");
    }

    const quoteId = String(body["quote_id"] ?? "").trim();
    if (!quoteId) {
      throw new PostkeyError(400, "INVALID_REQUEST", "quote_id is required");
    }
    const statedReason = sanitizeAgentReason(body["reason"]);
    const requestHash = String(body["request_hash"] ?? "");
    const chainNonceHint =
      typeof body["chain_nonce_hint"] === "number" && Number.isInteger(body["chain_nonce_hint"])
        ? body["chain_nonce_hint"]
        : 0;
    const now = nowSec();

    let createdNewApproval: ApprovalRow | null = null;
    let responseResult: { status: number; body: Record<string, unknown> } | null = null;

    this.ctx.storage.transactionSync(() => {
      // Lazy expiry ensures overdue approvals never block new requests
      this.expireOverdueApprovalsLazySync(now);

      const idemScope = `approvals:${clientId}:${idempotencyKey}`;
      const cached = this.sql
        .exec<{ request_hash: string; status_code: number; response_json: string }>(
          "SELECT request_hash, status_code, response_json FROM idempotency_keys WHERE scope_key = ? AND expires_at > ?",
          idemScope,
          now
        )
        .toArray()[0];

      if (cached) {
        if (cached.request_hash !== requestHash) {
          throw new PostkeyError(
            409,
            "IDEMPOTENCY_CONFLICT",
            "Idempotency-Key was previously used with a different approval payload"
          );
        }
        responseResult = { status: cached.status_code, body: JSON.parse(cached.response_json) };
        return;
      }

      this.assertCoordinatorWritableForAgentSync(clientId, now);

      const quote = this.sql
        .exec<{
          quote_id: string;
          pocket_id: string;
          chain: string;
          chain_id: number;
          action: "transfer" | "swap";
          client_id: string;
          intent_json: string;
          intent_hash: string;
          summary_json: string;
          execution_json: string;
          usd_micros: string;
          state: string;
          expires_at: number;
        }>("SELECT * FROM quotes WHERE quote_id = ?", quoteId)
        .toArray()[0];

      if (!quote) {
        throw new PostkeyError(404, "QUOTE_NOT_FOUND", `Quote ${quoteId} not found`);
      }
      // Enforce quote ownership: prevent cross-client quote hijacking!
      if (quote.client_id !== clientId) {
        throw new PostkeyError(
          403,
          "QUOTE_OWNERSHIP_MISMATCH",
          "Cannot create an approval for a quote owned by a different client"
        );
      }
      if (quote.expires_at <= now) {
        this.sql.exec("UPDATE quotes SET state = 'EXPIRED_UNSIGNED' WHERE quote_id = ?", quoteId);
        throw new PostkeyError(410, "QUOTE_EXPIRED", "Quote has expired; request a fresh quote");
      }

      // Enforce UNIQUE(quote_id)
      const existingForQuote = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE quote_id = ?", quoteId)
        .toArray()[0];
      if (existingForQuote) {
        throw new PostkeyError(
          409,
          "QUOTE_ALREADY_USED",
          `Quote ${quoteId} already has approval ${existingForQuote.approval_id}`
        );
      }

      // Enforce max 1 pending spending approval per pocket per chain (coalesce identical pending intent!)
      const activeOnChain = this.sql
        .exec<ApprovalRow>(
          `SELECT * FROM approvals
           WHERE pocket_id = ? AND chain_id = ? AND state IN ('PENDING_APPROVAL', 'SIGNING')
           LIMIT 1`,
          quote.pocket_id,
          quote.chain_id
        )
        .toArray()[0];

      if (activeOnChain) {
        if (
          activeOnChain.state === "PENDING_APPROVAL" &&
          activeOnChain.intent_hash === quote.intent_hash &&
          activeOnChain.client_id === clientId &&
          activeOnChain.expires_at > now
        ) {
          const coalescedBody = {
            ...this.formatPublicApproval(activeOnChain, now),
            coalesced: true,
          };
          this.sql.exec(
            `INSERT INTO idempotency_keys (scope_key, request_hash, status_code, response_json, created_at, expires_at)
             VALUES (?, ?, 200, ?, ?, ?)`,
            idemScope,
            requestHash,
            JSON.stringify(coalescedBody),
            now,
            now + IDEMPOTENCY_TTL_SEC
          );
          responseResult = { status: 200, body: coalescedBody };
          return;
        }
        throw new PostkeyError(
          409,
          "PENDING_APPROVAL_EXISTS",
          `Pocket already has an active pending approval (${activeOnChain.approval_id}) on chain ${quote.chain}`,
          {
            details: {
              active_approval_id: activeOnChain.approval_id,
              active_state: activeOnChain.state,
            },
          }
        );
      }

      // Atomic daily rolling spend budget reservation
      const dayBucket = currentUtcDayBucket(now);
      const maxDailyUsdMicros = BigInt(this.env.MAX_DAILY_USD_MICROS || "1000000000"); // $1,000 default
      const existingSpendRows = this.sql
        .exec<{ usd_micros: string }>(
          `SELECT usd_micros FROM spend_reservations
           WHERE pocket_id = ? AND day_bucket = ? AND released = 0`,
          quote.pocket_id,
          dayBucket
        )
        .toArray();
      let usedToday = 0n;
      for (const r of existingSpendRows) usedToday += BigInt(r.usd_micros);
      const requestedUsd = BigInt(quote.usd_micros);
      if (usedToday + requestedUsd > maxDailyUsdMicros) {
        throw new PostkeyError(
          403,
          "POLICY_BLOCKED",
          "Coordinator daily spend reservation cap exceeded",
          {
            details: {
              used_today_usd: formatUsdMicros(usedToday),
              requested_usd: formatUsdMicros(requestedUsd),
              cap_usd: formatUsdMicros(maxDailyUsdMicros),
            },
          }
        );
      }

      // Atomic nonce reservation
      const highestReserved = this.sql
        .exec<{ max_n: number | null }>(
          "SELECT MAX(nonce) AS max_n FROM nonce_reservations WHERE pocket_id = ? AND chain_id = ?",
          quote.pocket_id,
          quote.chain_id
        )
        .toArray()[0]?.max_n;
      const reservedNonce =
        highestReserved !== null && highestReserved !== undefined
          ? Math.max(chainNonceHint, highestReserved + 1)
          : chainNonceHint;

      const snapshot = (JSON.parse(quote.execution_json) as QuoteExecutionDetails).ledger;
      if (snapshot && (snapshot.nonce !== chainNonceHint || reservedNonce !== snapshot.nonce)) {
        throw new PostkeyError(409, "LEDGER_NONCE_CHANGED",
          "The Ledger wallet has changed or a payment is pending. Wait for confirmation and request a new quote.");
      }
      const approvalId = randomId("a");
      const requestCode = generateRequestCode();
      const approvalExpiresAt = Math.min(now + APPROVAL_TTL_SEC, snapshot?.validUntil ?? Infinity);
      const intent = JSON.parse(quote.intent_json) as SupportedIntent;
      const assetId =
        intent.kind === "native_transfer"
          ? `eip155:${intent.chain_id}/slip44:60`
          : intent.kind === "erc20_transfer"
            ? intent.asset_id
            : intent.asset_in;
      const amountAtomic =
        intent.kind === "exact_input_swap" ? intent.amount_in_atomic : intent.amount_atomic;

      assertValidApprovalTransition("QUOTED", "PENDING_APPROVAL");

      this.sql.exec(
        `INSERT INTO approvals (
          approval_id, quote_id, pocket_id, chain, chain_id, action, client_id, client_name,
          request_code, state, sequence, intent_json, intent_hash, summary_json, execution_json,
          stated_reason, reserved_nonce, reserved_usd_micros, reservation_released,
          created_at, expires_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL', 1, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
        approvalId,
        quote.quote_id,
        quote.pocket_id,
        quote.chain,
        quote.chain_id,
        quote.action,
        clientId,
        clientName,
        requestCode,
        quote.intent_json,
        quote.intent_hash,
        quote.summary_json,
        quote.execution_json,
        statedReason ?? null,
        reservedNonce,
        quote.usd_micros,
        now,
        approvalExpiresAt,
        now
      );

      this.sql.exec("UPDATE quotes SET state = 'PENDING_APPROVAL' WHERE quote_id = ?", quote.quote_id);

      this.sql.exec(
        `INSERT INTO spend_reservations (
          approval_id, pocket_id, chain_id, asset_id, amount_atomic, usd_micros, day_bucket, released, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`,
        approvalId,
        quote.pocket_id,
        quote.chain_id,
        assetId,
        amountAtomic,
        quote.usd_micros,
        dayBucket,
        now
      );

      this.sql.exec(
        `INSERT INTO nonce_reservations (pocket_id, chain_id, approval_id, nonce, status, updated_at)
         VALUES (?, ?, ?, ?, 'RESERVED', ?)`,
        quote.pocket_id,
        quote.chain_id,
        approvalId,
        reservedNonce,
        now
      );

      const ev = appendHashChainedEvent(this.sql, {
        event_type: "APPROVAL_CREATED",
        actor: `agent:${clientId}`,
        payload: {
          approval_id: approvalId,
          quote_id: quote.quote_id,
          chain_id: quote.chain_id,
          action: quote.action,
          reserved_nonce: reservedNonce,
        },
        nowSec: now,
      });

      this.sql.exec(
        `INSERT INTO outbox_jobs (job_id, job_type, payload_json, run_after, status, created_at)
         VALUES (?, 'PUSH_APPROVAL', ?, ?, 'PENDING', ?)`,
        randomId("job"),
        JSON.stringify({ approval_id: approvalId }),
        Date.now(),
        now
      );

      createdNewApproval = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0]!;

      const pubBody = {
        ...this.formatPublicApproval(createdNewApproval, now),
        event_seq: ev.seq,
      };

      this.sql.exec(
        `INSERT INTO idempotency_keys (scope_key, request_hash, status_code, response_json, created_at, expires_at)
         VALUES (?, ?, 201, ?, ?, ?)`,
        idemScope,
        requestHash,
        JSON.stringify(pubBody),
        now,
        now + IDEMPOTENCY_TTL_SEC
      );

      responseResult = { status: 201, body: pubBody };
    });

    if (createdNewApproval) {
      // Seal HPKE/X-Wing approval envelope containing exact unsigned EIP-1559 tx / ERC-4337 UserOp bytes + Worker composite sig
      await this.sealAndPersistApprovalEnvelope(createdNewApproval);
      this.broadcastApprovalUpdate(createdNewApproval);
      await this.drainOutbox();
      await this.scheduleNextAlarm();
    }

    return jsonResponse(responseResult!.body, responseResult!.status);
  }

  private async sealAndPersistApprovalEnvelope(
    row: ApprovalRow,
    targetDevice?: DeviceRow
  ): Promise<SealedApprovalEnvelope | null> {
    const device =
      targetDevice ??
      this.sql
        .exec<DeviceRow>(
          "SELECT * FROM devices WHERE status = 'active' ORDER BY created_at DESC, rowid DESC LIMIT 1"
        )
        .toArray()[0];
    const pocket = this.sql
      .exec<PocketRow>("SELECT * FROM pockets WHERE pocket_id = ?", row.pocket_id)
      .toArray()[0];

    if (!device || !pocket || !hasWorkerIdentitySecrets(this.env)) {
      return null;
    }

    const workerKeys = loadWorkerIdentityFromEnv(this.env);
    const intent = JSON.parse(row.intent_json) as SupportedIntent;
    const exec = JSON.parse(row.execution_json) as QuoteExecutionDetails;
    const tokenContract =
      intent.kind === "erc20_transfer"
        ? resolveCanonicalToken(intent.chain_id, intent.asset_id).contract
        : null;
    const call = resolveIntentExecutionCall(intent, tokenContract, {
      to: exec.to,
      data: exec.data,
      value: exec.value,
    });

    const nonce = BigInt(row.reserved_nonce ?? 0);
    let unsignedTxBytes: Uint8Array;
    let txKind: "eip1559" | "erc4337_v07";

    if (pocket.pocket_mode === "smart_account") {
      txKind = "erc4337_v07";
      let accountCallData: Uint8Array;
      if (intent.kind === "exact_input_swap") {
        // Smart Account swaps MUST go through SwapGuard via PostkeySmartAccount.executeGuardedSwap (0xd9ef606a)!
        // Fail closed with 503 CONTRACTS_NOT_CONFIGURED if SWAP_GUARD_ADDRESS is unset!
        const swapGuard = requirePinnedSwapGuardAddress(this.env);
        const tokenIn = resolveCanonicalToken(intent.chain_id, intent.asset_in);
        const tokenOut = resolveCanonicalToken(intent.chain_id, intent.asset_out);
        // SwapGuard.sol & PostkeySmartAccount.sol require allowanceTarget == address(0) when tokenIn == address(0)!
        const allowanceTarget =
          tokenIn.contract === null
            ? NATIVE_ETH_SENTINEL
            : (exec.allowance_target ?? exec.to).toLowerCase();
        accountCallData = encodeSmartAccountExecuteGuardedSwap(swapGuard, {
          deadline: BigInt(intent.deadline),
          tokenIn: tokenIn.contract?.toLowerCase() ?? NATIVE_ETH_SENTINEL,
          tokenOut: tokenOut.contract?.toLowerCase() ?? NATIVE_ETH_SENTINEL,
          amountIn: BigInt(intent.amount_in_atomic),
          maxSpend: BigInt(intent.amount_in_atomic),
          minGain: BigInt(intent.minimum_out_atomic),
          router: exec.to.toLowerCase(),
          allowanceTarget,
          routerCalldata: hexToBytes(exec.data),
        });
      } else {
        accountCallData = encodeSmartAccountExecute(call.to, call.value, call.data);
      }

      const userOp = buildUnsignedUserOpFromCallData({
        sender: pocket.pocket_address,
        nonce,
        chainId: row.chain_id,
        maxPriorityFeePerGas: BigInt(exec.max_priority_fee_per_gas),
        maxFeePerGas: BigInt(exec.max_fee_per_gas),
        callGasLimit: BigInt(exec.gas_limit),
        verificationGasLimit: SMART_ACCOUNT_VERIFICATION_GAS_LIMIT,
        preVerificationGas: SMART_ACCOUNT_PRE_VERIFICATION_GAS,
        callData: accountCallData,
      });
      unsignedTxBytes = utf8ToBytes(JSON.stringify(userOp));
    } else {
      txKind = "eip1559";
      if (intent.kind === "exact_input_swap") {
        // EOA swaps MUST route through SwapGuard.executeGuardedSwap(GuardedSwapParams) (0x8eab9146)
        // so EoaDriver::decode_strict enforces all bounds on-chain (opaque router calldata is rejected!).
        const swapGuard = requirePinnedSwapGuardAddress(this.env);
        const tokenIn = resolveCanonicalToken(intent.chain_id, intent.asset_in);
        const tokenOut = resolveCanonicalToken(intent.chain_id, intent.asset_out);
        const allowanceTarget =
          tokenIn.contract === null
            ? NATIVE_ETH_SENTINEL
            : (exec.allowance_target ?? exec.to).toLowerCase();
        const guardedCallData = encodeSwapGuardExecuteGuardedSwap({
          deadline: BigInt(intent.deadline),
          tokenIn: tokenIn.contract?.toLowerCase() ?? NATIVE_ETH_SENTINEL,
          tokenOut: tokenOut.contract?.toLowerCase() ?? NATIVE_ETH_SENTINEL,
          amountIn: BigInt(intent.amount_in_atomic),
          maxSpend: BigInt(intent.amount_in_atomic),
          minGain: BigInt(intent.minimum_out_atomic),
          router: exec.to.toLowerCase(),
          allowanceTarget,
          routerCalldata: hexToBytes(exec.data),
        });
        unsignedTxBytes = encodeUnsignedEip1559Tx({
          chainId: row.chain_id,
          nonce,
          maxPriorityFeePerGas: BigInt(exec.max_priority_fee_per_gas),
          maxFeePerGas: BigInt(exec.max_fee_per_gas),
          gasLimit: BigInt(exec.gas_limit),
          to: swapGuard,
          value: tokenIn.contract === null ? BigInt(intent.amount_in_atomic) : 0n,
          data: guardedCallData,
        });
      } else {
        unsignedTxBytes = encodeUnsignedEip1559Tx({
          chainId: row.chain_id,
          nonce,
          maxPriorityFeePerGas: BigInt(exec.max_priority_fee_per_gas),
          maxFeePerGas: BigInt(exec.max_fee_per_gas),
          gasLimit: BigInt(exec.gas_limit),
          to: call.to,
          value: call.value,
          data: call.data,
        });
      }
    }

    // Matches `DecryptedApprovalPayload` in `crates/postkey-types/src/wire.rs` byte-for-byte!
    const envelope = await sealApprovalEnvelope({
      worker_id: this.env.WORKER_ID,
      device_id: device.device_id,
      approval_id: row.approval_id,
      chain_id: row.chain_id,
      sequence: row.sequence,
      expires_at: row.expires_at,
      kem_key_version: device.kem_key_version,
      recipientX25519Pub: base64UrlToBytes(device.device_kem_pub_x25519),
      recipientMlkem768Pub: base64UrlToBytes(device.device_kem_pub_mlkem768),
      workerKeys,
      plaintextPayload: {
        agent_id: row.client_id,
        agent_name: row.client_name,
        approval_id: row.approval_id,
        chain_id: row.chain_id,
        estimated_l1_data_fee_wei: exec.estimated_l1_data_fee_wei,
        expires_at: row.expires_at,
        proposed_intent: intent as unknown as CborValue,
        quote_id: row.quote_id,
        request_code: row.request_code,
        sequence: row.sequence,
        stated_reason: row.stated_reason,
        tx_kind: txKind,
        unsigned_tx_bytes_hex: `0x${bytesToHex(unsignedTxBytes)}`,
      },
    });

    this.sql.exec(
      "UPDATE approvals SET sealed_envelope_json = ? WHERE approval_id = ?",
      JSON.stringify(envelope),
      row.approval_id
    );
    return envelope;
  }

  private async ensureEnvelopeFreshForDevice(
    row: ApprovalRow,
    device: DeviceRow | undefined
  ): Promise<SealedApprovalEnvelope | null> {
    const existing = row.sealed_envelope_json
      ? (JSON.parse(row.sealed_envelope_json) as SealedApprovalEnvelope)
      : null;
    if (!device) return existing;
    if (
      existing &&
      existing.device_id === device.device_id &&
      existing.kem_key_version === device.kem_key_version &&
      existing.sequence === row.sequence
    ) {
      return existing;
    }
    return this.sealAndPersistApprovalEnvelope(row, device);
  }

  private getApprovalStatus(approvalId: string, clientId?: string): Record<string, unknown> {
    const now = nowSec();
    this.ctx.storage.transactionSync(() => {
      this.expireOverdueApprovalsLazySync(now);
    });
    const row = this.sql
      .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
      .toArray()[0];
    if (!row) {
      throw new PostkeyError(404, "APPROVAL_NOT_FOUND", `Approval ${approvalId} not found`);
    }
    if (clientId && row.client_id !== clientId) {
      throw new PostkeyError(404, "APPROVAL_NOT_FOUND", `Approval ${approvalId} not found`);
    }
    const st = this.getCoordinatorStateRow();
    return {
      ...this.formatPublicApproval(row, now),
      frozen: st.frozen === 1,
    };
  }

  private async cancelApprovalByAgent(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const approvalId = String(body["approval_id"] ?? "");
    const clientId = String(body["client_id"] ?? "");
    const now = nowSec();

    let updated: ApprovalRow | null = null;
    this.ctx.storage.transactionSync(() => {
      this.expireOverdueApprovalsLazySync(now);
      const row = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0];
      if (!row || (clientId && row.client_id !== clientId)) {
        throw new PostkeyError(404, "APPROVAL_NOT_FOUND", `Approval ${approvalId} not found`);
      }
      if (row.state === "CANCELLED") {
        updated = row;
        return;
      }
      // Agent cancel ONLY permitted in PENDING_APPROVAL (never once SIGNING/SIGNED/SUBMITTED!)
      if (row.state !== "PENDING_APPROVAL") {
        throw new PostkeyError(
          409,
          "INVALID_STATE_TRANSITION",
          `Cannot cancel approval in state ${row.state}`
        );
      }

      assertValidApprovalTransition(row.state, "CANCELLED");
      this.sql.exec(
        "UPDATE approvals SET state = 'CANCELLED', reservation_released = 1, updated_at = ? WHERE approval_id = ?",
        now,
        approvalId
      );
      this.releaseReservationsSync(approvalId);
      appendHashChainedEvent(this.sql, {
        event_type: "APPROVAL_CANCELLED",
        actor: `agent:${clientId}`,
        payload: { approval_id: approvalId },
        nowSec: now,
      });
      updated = { ...row, state: "CANCELLED", reservation_released: 1, updated_at: now };
    });

    if (updated) {
      this.broadcastApprovalUpdate(updated);
    }
    return this.formatPublicApproval(updated!, now);
  }

  // ============================================================================
  // Device Inbox, Requote (Bound-Preserving!), Decision, Reconcile, Freeze, Mute
  // ============================================================================

  private async getDeviceInbox(deviceId: string): Promise<Record<string, unknown>> {
    const now = nowSec();
    this.ctx.storage.transactionSync(() => {
      this.expireOverdueApprovalsLazySync(now);
    });

    const st = this.getCoordinatorStateRow();
    const activeDev = this.sql
      .exec<DeviceRow>("SELECT * FROM devices WHERE device_id = ? AND status = 'active'", deviceId)
      .toArray()[0];
    const pendingRows = this.sql
      .exec<ApprovalRow>(
        `SELECT * FROM approvals
         WHERE state IN ('PENDING_APPROVAL', 'SIGNING', 'SUBMISSION_UNKNOWN')
         ORDER BY created_at DESC, rowid DESC`
      )
      .toArray();

    const pendingApprovals = [];
    for (const row of pendingRows) {
      const sealed =
        row.state === "PENDING_APPROVAL"
          ? await this.ensureEnvelopeFreshForDevice(row, activeDev)
          : row.sealed_envelope_json
            ? JSON.parse(row.sealed_envelope_json)
            : null;
      pendingApprovals.push(this.formatDeviceApproval(row, now, sealed));
    }

    const consents = this.listPendingOAuthConsents()["consents"];
    const eventHead = await this.getSignedEventHead();

    return {
      device_id: deviceId,
      frozen: st.frozen === 1,
      freeze_reason: st.freeze_reason,
      pending_approvals: pendingApprovals,
      pending_consents: consents,
      event_head: eventHead,
    };
  }

  private async getDeviceApprovalDetail(
    approvalId: string,
    deviceId: string
  ): Promise<Record<string, unknown>> {
    const now = nowSec();
    this.ctx.storage.transactionSync(() => {
      this.expireOverdueApprovalsLazySync(now);
    });
    const row = this.sql
      .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
      .toArray()[0];
    if (!row) {
      throw new PostkeyError(404, "APPROVAL_NOT_FOUND", `Approval ${approvalId} not found`);
    }
    const activeDev = this.sql
      .exec<DeviceRow>("SELECT * FROM devices WHERE device_id = ? AND status = 'active'", deviceId)
      .toArray()[0];
    const sealed =
      row.state === "PENDING_APPROVAL"
        ? await this.ensureEnvelopeFreshForDevice(row, activeDev)
        : row.sealed_envelope_json
          ? JSON.parse(row.sealed_envelope_json)
          : null;
    return this.formatDeviceApproval(row, now, sealed);
  }

  /**
   * Re-quote on phone open (#11 rule 5):
   * Refreshes execution quote strictly within original user-reviewed bounds
   * (maxSpend, minGain, recipient, asset_in, asset_out, chain_id, action CANNOT mutate),
   * bumps `sequence`, re-seals fresh HPKE/X-Wing envelope with new AAD + Worker composite sig!
   */
  private async requoteApproval(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const approvalId = String(body["approval_id"] ?? "");
    const deviceId = String(body["device_id"] ?? "");
    const now = nowSec();

    const row = this.sql
      .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
      .toArray()[0];
    if (!row) throw new PostkeyError(404, "APPROVAL_NOT_FOUND", "Approval not found");
    if (row.state !== "PENDING_APPROVAL") {
      throw new PostkeyError(409, "INVALID_STATE_TRANSITION", `Cannot requote approval in state ${row.state}`);
    }
    if (row.expires_at <= now) {
      throw new PostkeyError(410, "APPROVAL_EXPIRED", "This request expired. Ask for a new payment request.");
    }

    const st = this.getCoordinatorStateRow();
    if (st.frozen === 1) {
      throw new PostkeyError(403, "WALLET_FROZEN", "Coordinator is frozen");
    }

    const origIntent = JSON.parse(row.intent_json) as SupportedIntent;
    const origExec = JSON.parse(row.execution_json) as QuoteExecutionDetails;
    const pocket = this.sql
      .exec<PocketRow>("SELECT * FROM pockets WHERE pocket_id = ?", row.pocket_id)
      .toArray()[0]!;
    const chain = getChainById(row.chain_id)!;
    const rpc = new EvmRpcClient();
    const ledger = ledgerForTransfer(this.env, pocket, row.chain_id, row.action);
    const fees = await rpc.estimateFees(getRpcUrlForChain(this.env, chain), row.chain_id);
    if (ledger) {
      if (!origExec.ledger || origIntent.kind !== "erc20_transfer") {
        throw new PostkeyError(403, "LEDGER_USDC_ONLY", "Ledger payments require a verified USDC transfer.");
      }
      const current = await checkLedgerTransfer(this.env, rpc, pocket, ledger, {
        contract: origExec.to, recipient: origIntent.recipient,
        amount: BigInt(origIntent.amount_atomic), maxFeePerGas: fees.maxFeePerGas,
      });
      if (current.nonce !== row.reserved_nonce || current.policyVersion !== origExec.ledger.policyVersion) {
        throw new PostkeyError(409, "LEDGER_NONCE_CHANGED", "The Ledger wallet changed. Request a new quote.");
      }
    }

    let updatedExec: QuoteExecutionDetails = {
      ...origExec,
      max_fee_per_gas: fees.maxFeePerGas.toString(),
      max_priority_fee_per_gas: fees.maxPriorityFeePerGas.toString(),
      estimated_l1_data_fee_wei: fees.estimatedL1DataFeeWei.toString(),
    };
    let updatedIntent: SupportedIntent = { ...origIntent };
    const isSmartAccount = pocket.pocket_mode === "smart_account";

    // Fetch fresh swap quote FIRST so updatedExec.gas_limit reflects the new route BEFORE checking fee cap!
    if (origIntent.kind === "exact_input_swap") {
      const tokenIn = resolveCanonicalToken(origIntent.chain_id, origIntent.asset_in);
      const tokenOut = resolveCanonicalToken(origIntent.chain_id, origIntent.asset_out);
      const newDeadline = Math.max(origIntent.deadline, now + 180);
      const freshSwap = await fetchZeroXExactInputQuote(this.env, {
        chainId: origIntent.chain_id,
        tokenIn,
        tokenOut,
        amountInAtomic: BigInt(origIntent.amount_in_atomic),
        takerAddress: pocket.pocket_address,
        slippageBps: 50,
        deadline: newDeadline,
      });

      // Strict bound preservation: fresh expected/min output MUST be >= original minimum_out_atomic!
      if (BigInt(freshSwap.minimum_out_atomic) < BigInt(origIntent.minimum_out_atomic)) {
        throw new PostkeyError(
          409,
          "REQUOTE_BOUNDS_EXCEEDED",
          "Fresh swap quote falls below original minimum_out_atomic bound"
        );
      }
      if (origIntent.recipient.toLowerCase() !== pocket.pocket_address.toLowerCase()) {
        throw new PostkeyError(409, "REQUOTE_BOUNDS_EXCEEDED", "Swap recipient mismatch");
      }

      const swapGuardAddr = requirePinnedSwapGuardAddress(this.env);
      const rawGasLimit = BigInt(freshSwap.tx.gas || "280000");
      const minSwapGas = isSmartAccount ? SMART_ACCOUNT_MIN_SWAP_CALL_GAS : EOA_MIN_SWAP_GAS;
      const callGasLimit = rawGasLimit < minSwapGas ? minSwapGas : rawGasLimit;

      updatedExec = {
        ...updatedExec,
        to: freshSwap.tx.to,
        data: freshSwap.tx.data,
        value: freshSwap.tx.value,
        gas_limit: callGasLimit.toString(),
        allowance_target: freshSwap.allowance_target,
        expected_out_atomic: freshSwap.expected_out_atomic,
      };
      updatedIntent = {
        ...origIntent,
        deadline: newDeadline,
        adapter: {
          ...origIntent.adapter,
          router_address: freshSwap.tx.to.toLowerCase(),
          allowance_target: freshSwap.allowance_target.toLowerCase(),
          swap_guard: swapGuardAddr,
        },
      };
    }

    // Verify full updated gas fee (including Smart Account verification + preVerification gas!)
    // does NOT exceed original user-reviewed max_total_fee_native_atomic
    const totalGasUnits = isSmartAccount
      ? BigInt(updatedExec.gas_limit) +
        SMART_ACCOUNT_VERIFICATION_GAS_LIMIT +
        SMART_ACCOUNT_PRE_VERIFICATION_GAS
      : BigInt(updatedExec.gas_limit);
    const newTotalFee = totalGasUnits * fees.maxFeePerGas + fees.estimatedL1DataFeeWei;
    if (newTotalFee > BigInt(origIntent.max_total_fee_native_atomic)) {
      throw new PostkeyError(
        409,
        "REQUOTE_BOUNDS_EXCEEDED",
        "Fresh fee estimate exceeds original max_total_fee_native_atomic bound"
      );
    }

    const nextSeq = row.sequence + 1;
    const newExpiresAt = Math.min(now + APPROVAL_TTL_SEC, origExec.ledger?.validUntil ?? Infinity);
    let updatedRow!: ApprovalRow;

    this.ctx.storage.transactionSync(() => {
      const fresh = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0];
      if (!fresh || fresh.state !== "PENDING_APPROVAL" || fresh.sequence !== row.sequence) {
        throw new PostkeyError(409, "INVALID_STATE_TRANSITION", "Approval state changed concurrently");
      }
      if (fresh.expires_at <= nowSec()) {
        throw new PostkeyError(410, "APPROVAL_EXPIRED", "This request expired while refreshing.");
      }
      if (this.getCoordinatorStateRow().frozen === 1) {
        throw new PostkeyError(403, "WALLET_FROZEN", "The wallet was frozen while refreshing.");
      }
      this.sql.exec(
        `UPDATE approvals
         SET sequence = ?, intent_json = ?, execution_json = ?, expires_at = ?, updated_at = ?
         WHERE approval_id = ?`,
        nextSeq,
        JSON.stringify(updatedIntent),
        JSON.stringify(updatedExec),
        newExpiresAt,
        now,
        approvalId
      );
      appendHashChainedEvent(this.sql, {
        event_type: "APPROVAL_REQUOTED",
        actor: `device:${deviceId}`,
        payload: { approval_id: approvalId, sequence: nextSeq, expires_at: newExpiresAt },
        nowSec: now,
      });
      updatedRow = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0]!;
    });

    // Seal specifically for the requesting active device (critical for multi-device setups!)
    const requestingDevice = this.sql
      .exec<DeviceRow>("SELECT * FROM devices WHERE device_id = ? AND status = 'active'", deviceId)
      .toArray()[0];
    const sealed = await this.sealAndPersistApprovalEnvelope(updatedRow, requestingDevice);
    await this.scheduleNextAlarm();

    return this.formatDeviceApproval(updatedRow, now, sealed);
  }

  /**
   * Phone device reports decision / broadcast outcome.
   * CRITICAL SECURITY RULES:
   * - Phone broadcasts directly! NEVER accept raw signed tx bytes (`raw_tx`, `signed_tx`, `raw_signed_tx`)!
   * - NEVER release spend or nonce reservations on `SUBMISSION_UNKNOWN`!
   * - Track consecutive rejections -> exponential cooldown & auto-suspend!
   */
  private async applyDeviceDecision(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    // Reject any attempt to upload raw signed tx bytes to Worker (anti-withholding invariant!)
    if ("raw_tx" in body || "signed_tx" in body || "raw_signed_tx" in body || "signed_tx_rlp" in body) {
      throw new PostkeyError(
        400,
        "UNSUPPORTED_OPERATION",
        "Worker never accepts raw signed transaction bytes; phone must broadcast directly to RPC/bundler and report tx_hash only"
      );
    }

    const approvalId = String(body["approval_id"] ?? "");
    const deviceId = String(body["device_id"] ?? "");
    const decision = String(body["decision"] ?? "").toLowerCase();
    const txHash = typeof body["tx_hash"] === "string" && body["tx_hash"] ? body["tx_hash"].toLowerCase() : null;
    const reportedNonce =
      typeof body["nonce"] === "number" && Number.isInteger(body["nonce"]) ? body["nonce"] : null;
    const reasonCode =
      typeof body["reason_code"] === "string"
        ? sanitizeUntrustedString(body["reason_code"], 48, { asciiOnly: true })
        : null;

    if (txHash && !/^0x[0-9a-f]{64}$/.test(txHash)) {
      throw new PostkeyError(400, "INVALID_TX_HASH", "tx_hash must be a 32-byte 0x hex string");
    }

    const now = nowSec();
    let updatedRow!: ApprovalRow;
    let scheduleReconcile = false;

    this.ctx.storage.transactionSync(() => {
      this.expireOverdueApprovalsLazySync(now);
      const row = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0];
      if (!row) {
        throw new PostkeyError(404, "APPROVAL_NOT_FOUND", `Approval ${approvalId} not found`);
      }

      const st = this.getCoordinatorStateRow();
      const targetStateMap: Record<string, ApprovalState> = {
        signing: "SIGNING",
        signed: "SIGNED",
        submitted: "SUBMITTED",
        submission_unknown: "SUBMISSION_UNKNOWN",
        rejected: "REJECTED",
        cancelled: "CANCELLED",
      };
      const targetState = targetStateMap[decision];
      if (!targetState) {
        throw new PostkeyError(400, "INVALID_DECISION", `Unsupported device decision: ${decision}`);
      }

      // If coordinator is frozen, forbid ANY signing or single-roundtrip broadcast from PENDING_APPROVAL/SIGNING!
      // Only allow REJECTED/CANCELLED, or SIGNED -> SUBMITTED|SUBMISSION_UNKNOWN for already-signed residual-risk txs.
      if (
        st.frozen === 1 &&
        (row.state === "PENDING_APPROVAL" || row.state === "SIGNING") &&
        targetState !== "REJECTED" &&
        targetState !== "CANCELLED"
      ) {
        throw new PostkeyError(
          403,
          "WALLET_FROZEN",
          "Coordinator is frozen; cannot sign or submit an unsigned approval"
        );
      }

      // Support single-roundtrip mobile flow (PENDING_APPROVAL -> SIGNING -> SIGNED -> SUBMITTED / SUBMISSION_UNKNOWN)
      // while validating EVERY intermediate edge strictly!
      const transitions: ApprovalState[] = [];
      let cursor = row.state;
      if (cursor === "PENDING_APPROVAL" && (targetState === "SIGNED" || targetState === "SUBMITTED" || targetState === "SUBMISSION_UNKNOWN")) {
        assertValidApprovalTransition(cursor, "SIGNING");
        transitions.push("SIGNING");
        cursor = "SIGNING";
      }
      if (cursor === "SIGNING" && (targetState === "SUBMITTED" || targetState === "SUBMISSION_UNKNOWN")) {
        assertValidApprovalTransition(cursor, "SIGNED");
        transitions.push("SIGNED");
        cursor = "SIGNED";
      }
      assertValidApprovalTransition(cursor, targetState);
      transitions.push(targetState);

      if (targetState === "SUBMITTED" && !txHash) {
        throw new PostkeyError(400, "MISSING_TX_HASH", "tx_hash is required when reporting SUBMITTED");
      }

      const release = shouldReleaseReservationsOnState(targetState);
      const finalNonce = reportedNonce ?? row.reserved_nonce;

      this.sql.exec(
        `UPDATE approvals
         SET state = ?, tx_hash = COALESCE(?, tx_hash), reserved_nonce = COALESCE(?, reserved_nonce),
             reservation_released = CASE WHEN ? = 1 THEN 1 ELSE reservation_released END,
             error_code = COALESCE(?, error_code), updated_at = ?
         WHERE approval_id = ?`,
        targetState,
        txHash,
        finalNonce,
        release ? 1 : 0,
        reasonCode,
        now,
        approvalId
      );

      if (release) {
        this.releaseReservationsSync(approvalId);
      } else if (targetState === "SUBMITTED" || targetState === "SUBMISSION_UNKNOWN") {
        // Bind nonce reservation firmly — NEVER release on SUBMISSION_UNKNOWN!
        this.sql.exec(
          `UPDATE nonce_reservations
           SET status = ?, nonce = COALESCE(?, nonce), updated_at = ?
           WHERE approval_id = ?`,
          targetState === "SUBMITTED" ? "SUBMITTED" : "UNKNOWN",
          finalNonce,
          now,
          approvalId
        );
        // For smart accounts the phone reports a UserOperation hash, not a
        // transaction hash. The phone reconciles it via its configured bundler.
        if (!this.isSmartPocket(row.pocket_id)) {
          scheduleReconcile = true;
          this.sql.exec(
            `INSERT INTO outbox_jobs (job_id, job_type, payload_json, run_after, status, created_at)
             VALUES (?, 'RECONCILE_TX', ?, ?, 'PENDING', ?)`,
            randomId("job"),
            JSON.stringify({ approval_id: approvalId }),
            Date.now() + 4000,
            now
          );
        }
      }

      // Anti-fatigue: consecutive rejections -> exponential cooldown + auto-suspend client!
      if (targetState === "REJECTED") {
        const ctrl = this.sql
          .exec<{ consecutive_rejections: number }>(
            "SELECT consecutive_rejections FROM agent_controls WHERE client_id = ?",
            row.client_id
          )
          .toArray()[0];
        const nextCount = (ctrl?.consecutive_rejections ?? 0) + 1;
        const cooldownSec = Math.min(3600, 15 * Math.pow(2, nextCount - 1));
        const autoMute = nextCount >= MAX_CONSECUTIVE_REJECTIONS_BEFORE_SUSPEND ? 1 : 0;
        this.sql.exec(
          `INSERT INTO agent_controls (client_id, muted, consecutive_rejections, cooldown_until, updated_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(client_id) DO UPDATE SET
             muted = CASE WHEN ? = 1 THEN 1 ELSE muted END,
             consecutive_rejections = ?,
             cooldown_until = ?,
             updated_at = ?`,
          row.client_id,
          autoMute,
          nextCount,
          now + cooldownSec,
          now,
          autoMute,
          nextCount,
          now + cooldownSec,
          now
        );
      } else if (targetState === "SUBMITTED") {
        // Reset consecutive rejection streak on approved broadcast
        this.sql.exec(
          `INSERT INTO agent_controls (client_id, muted, consecutive_rejections, cooldown_until, updated_at)
           VALUES (?, 0, 0, 0, ?)
           ON CONFLICT(client_id) DO UPDATE SET consecutive_rejections = 0, cooldown_until = 0, updated_at = ?`,
          row.client_id,
          now,
          now
        );
      }

      appendHashChainedEvent(this.sql, {
        event_type: "APPROVAL_TRANSITION",
        actor: `device:${deviceId}`,
        payload: {
          approval_id: approvalId,
          from: row.state,
          transitions,
          to: targetState,
          tx_hash: txHash,
          reason_code: reasonCode,
        },
        nowSec: now,
      });

      updatedRow = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0]!;
    });

    this.broadcastApprovalUpdate(updatedRow);
    if (scheduleReconcile) {
      await this.scheduleNextAlarm();
    }

    return this.formatPublicApproval(updatedRow, now);
  }

  private async reconcileApprovalFromDevice(
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    const approvalId = String(body["approval_id"] ?? "");
    const deviceId = String(body["device_id"] ?? "");
    const targetState = String(body["state"] ?? "").toUpperCase() as ApprovalState;
    const txHash = String(body["tx_hash"] ?? "").toLowerCase();
    const blockNumber = typeof body["block_number"] === "number" ? body["block_number"] : null;
    const confirmations = typeof body["confirmations"] === "number" ? body["confirmations"] : 0;

    if (!["INCLUDED", "CONFIRMED", "FINALIZED", "REVERTED"].includes(targetState)) {
      throw new PostkeyError(400, "INVALID_STATE", `Invalid reconcile state: ${targetState}`);
    }
    if (!/^0x[0-9a-f]{64}$/.test(txHash)) {
      throw new PostkeyError(400, "INVALID_TX_HASH", "Valid 32-byte tx_hash is required");
    }

    const now = nowSec();
    let updatedRow!: ApprovalRow;

    this.ctx.storage.transactionSync(() => {
      const row = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0];
      if (!row) throw new PostkeyError(404, "APPROVAL_NOT_FOUND", "Approval not found");

      // Prevent overwriting an already-recorded tx_hash with a mismatched hash!
      if (row.tx_hash && row.tx_hash.toLowerCase() !== txHash.toLowerCase()) {
        throw new PostkeyError(
          409,
          "TX_HASH_MISMATCH",
          `Reconcile tx_hash (${txHash}) does not match recorded tx_hash (${row.tx_hash})`
        );
      }

      // Walk intermediate reconciliation edges safely
      let cursor = row.state;
      if ((cursor === "SUBMITTED" || cursor === "SUBMISSION_UNKNOWN") && targetState !== "INCLUDED") {
        assertValidApprovalTransition(cursor, "INCLUDED");
        cursor = "INCLUDED";
      }
      if (cursor === "INCLUDED" && targetState === "FINALIZED") {
        assertValidApprovalTransition(cursor, "CONFIRMED");
        cursor = "CONFIRMED";
      }
      assertValidApprovalTransition(cursor, targetState);

      this.sql.exec(
        `UPDATE approvals
         SET state = ?, tx_hash = ?, block_number = COALESCE(?, block_number),
             confirmations = MAX(confirmations, ?), updated_at = ?
         WHERE approval_id = ?`,
        targetState,
        txHash,
        blockNumber,
        confirmations,
        now,
        approvalId
      );

      if (targetState === "REVERTED") {
        this.releaseReservationsSync(approvalId);
      } else if (targetState === "FINALIZED") {
        this.sql.exec("DELETE FROM nonce_reservations WHERE approval_id = ?", approvalId);
      }

      appendHashChainedEvent(this.sql, {
        event_type: "APPROVAL_RECONCILED",
        actor: `device:${deviceId}`,
        payload: {
          approval_id: approvalId,
          from: row.state,
          to: targetState,
          tx_hash: txHash,
          block_number: blockNumber,
          confirmations,
        },
        nowSec: now,
      });

      updatedRow = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ?", approvalId)
        .toArray()[0]!;
    });

    this.broadcastApprovalUpdate(updatedRow);
    return this.formatPublicApproval(updatedRow, now);
  }

  private async setCoordinatorFreeze(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const frozen = Boolean(body["frozen"]);
    const reason =
      typeof body["reason"] === "string"
        ? sanitizeUntrustedString(body["reason"], 120, { asciiOnly: true })
        : null;
    const deviceId = String(body["device_id"] ?? "device");
    const now = nowSec();

    const pendingSubmitted = this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        "UPDATE coordinator_state SET frozen = ?, freeze_reason = ?, freeze_updated_at = ? WHERE id = 1",
        frozen ? 1 : 0,
        frozen ? reason : null,
        now
      );
      appendHashChainedEvent(this.sql, {
        event_type: frozen ? "COORDINATOR_FROZEN" : "COORDINATOR_UNFROZEN",
        actor: `device:${deviceId}`,
        payload: { frozen, reason },
        nowSec: now,
      });

      // Surface any already-broadcast in-flight txs (Residual Risk Warning from DESIGN.md §5.2!)
      return this.sql
        .exec<{ approval_id: string; chain: string; state: string; tx_hash: string | null }>(
          `SELECT approval_id, chain, state, tx_hash FROM approvals
           WHERE state IN ('SUBMITTED', 'SUBMISSION_UNKNOWN', 'INCLUDED')`
        )
        .toArray();
    });

    this.broadcastAll({
      type: "freeze_updated",
      frozen,
      reason: frozen ? reason : null,
      updated_at: now,
    });

    const eventHead = await this.getSignedEventHead();
    return {
      frozen,
      reason: frozen ? reason : null,
      updated_at: now,
      pending_submitted_txs: pendingSubmitted,
      event_head: eventHead,
    };
  }

  private async setAgentMute(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const clientId = String(body["client_id"] ?? "");
    const muted = Boolean(body["muted"]);
    const deviceId = String(body["device_id"] ?? "device");
    const now = nowSec();

    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        `INSERT INTO agent_controls (client_id, muted, consecutive_rejections, cooldown_until, updated_at)
         VALUES (?, ?, 0, 0, ?)
         ON CONFLICT(client_id) DO UPDATE SET
           muted = ?,
           consecutive_rejections = CASE WHEN ? = 0 THEN 0 ELSE consecutive_rejections END,
           cooldown_until = CASE WHEN ? = 0 THEN 0 ELSE cooldown_until END,
           updated_at = ?`,
        clientId,
        muted ? 1 : 0,
        now,
        muted ? 1 : 0,
        muted ? 1 : 0,
        muted ? 1 : 0,
        now
      );
      appendHashChainedEvent(this.sql, {
        event_type: muted ? "AGENT_MUTED" : "AGENT_UNMUTED",
        actor: `device:${deviceId}`,
        payload: { client_id: clientId, muted },
        nowSec: now,
      });
    });

    if (muted) {
      for (const ws of this.ctx.getWebSockets(`client:${clientId}`)) {
        try {
          ws.close(4003, "Agent muted");
        } catch {
          // ignore
        }
      }
    }

    return { client_id: clientId, muted, updated_at: now };
  }

  private updateDevicePushToken(body: Record<string, unknown>): Record<string, unknown> {
    const deviceId = String(body["device_id"] ?? "");
    const platform = body["platform"] === "apns" ? "apns" : body["platform"] === "fcm" ? "fcm" : null;
    const pushToken = String(body["push_token"] ?? "").trim();
    const sandbox = typeof body["sandbox"] === "boolean" ? (body["sandbox"] ? 1 : 0) : null;
    if (!platform || !pushToken || pushToken.length > 512) {
      throw new PostkeyError(400, "INVALID_PUSH_TOKEN", "Valid platform ('apns'|'fcm') and push_token required");
    }

    this.sql.exec(
      "UPDATE devices SET push_platform = ?, push_token = ?, push_sandbox = ? WHERE device_id = ? AND status = 'active'",
      platform,
      pushToken,
      sandbox,
      deviceId
    );
    return { ok: true, device_id: deviceId, platform };
  }

  private async rotateDeviceKem(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const deviceId = String(body["device_id"] ?? "");
    const xPubB64 = String(body["device_kem_pub_x25519"] ?? "");
    const kemPubB64 = String(body["device_kem_pub_mlkem768"] ?? "");
    const xPub = decodeBase64UrlStrict(xPubB64, "device_kem_pub_x25519");
    const kemPub = decodeBase64UrlStrict(kemPubB64, "device_kem_pub_mlkem768");

    if (xPub.length !== X25519_PUB_LEN || kemPub.length !== MLKEM768_PUB_LEN) {
      throw new PostkeyError(400, "INVALID_KEY_LENGTH", "Invalid X-Wing KEM public key lengths");
    }

    const now = nowSec();
    const newVersion = this.ctx.storage.transactionSync(() => {
      const dev = this.sql
        .exec<{ kem_key_version: number }>(
          "SELECT kem_key_version FROM devices WHERE device_id = ? AND status = 'active'",
          deviceId
        )
        .toArray()[0];
      if (!dev) throw new PostkeyError(404, "DEVICE_NOT_FOUND", "Active device not found");
      const nextVer = dev.kem_key_version + 1;
      this.sql.exec(
        `UPDATE devices
         SET device_kem_pub_x25519 = ?, device_kem_pub_mlkem768 = ?, kem_key_version = ?
         WHERE device_id = ?`,
        xPubB64,
        kemPubB64,
        nextVer,
        deviceId
      );
      appendHashChainedEvent(this.sql, {
        event_type: "KEM_ROTATED",
        actor: `device:${deviceId}`,
        payload: { device_id: deviceId, kem_key_version: nextVer },
        nowSec: now,
      });
      return nextVer;
    });

    // Immediately re-seal all active PENDING_APPROVAL envelopes under the rotated KEM key!
    const rotatedDev = this.sql
      .exec<DeviceRow>("SELECT * FROM devices WHERE device_id = ? AND status = 'active'", deviceId)
      .toArray()[0];
    if (rotatedDev) {
      const pending = this.sql
        .exec<ApprovalRow>("SELECT * FROM approvals WHERE state = 'PENDING_APPROVAL'")
        .toArray();
      for (const row of pending) {
        await this.sealAndPersistApprovalEnvelope(row, rotatedDev);
      }
    }

    return { ok: true, device_id: deviceId, kem_key_version: newVersion };
  }

  private async revokeDevice(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const actorDeviceId = String(body["actor_device_id"] ?? "");
    const targetDeviceId = String(body["target_device_id"] ?? actorDeviceId);
    const reason =
      typeof body["reason"] === "string"
        ? sanitizeUntrustedString(body["reason"], 120, { asciiOnly: true })
        : null;
    const now = nowSec();

    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        "UPDATE devices SET status = 'revoked', push_token = NULL, revoked_at = ? WHERE device_id = ?",
        now,
        targetDeviceId
      );
      appendHashChainedEvent(this.sql, {
        event_type: "DEVICE_REVOKED",
        actor: `device:${actorDeviceId}`,
        payload: { target_device_id: targetDeviceId, reason },
        nowSec: now,
      });
    });

    // Immediately terminate any open WebSockets belonging to the revoked device
    for (const ws of this.ctx.getWebSockets(`device:${targetDeviceId}`)) {
      try {
        ws.close(4001, "Device revoked");
      } catch {
        // ignore already closed socket
      }
    }

    return { revoked: true, device_id: targetDeviceId, revoked_at: now };
  }

  private async getSignedEventHead(): Promise<{
    seq: number;
    event_hash: string;
    worker_signature: string | null;
  }> {
    const latest = this.sql
      .exec<{ seq: number; event_hash: string }>(
        "SELECT seq, event_hash FROM event_log ORDER BY seq DESC LIMIT 1"
      )
      .toArray()[0];

    const seq = latest?.seq ?? 0;
    const eventHash = latest?.event_hash ?? GENESIS_EVENT_HASH;

    if (!hasWorkerIdentitySecrets(this.env)) {
      return { seq, event_hash: eventHash, worker_signature: null };
    }

    const workerKeys = loadWorkerIdentityFromEnv(this.env);
    const sig = await signCompositeTranscript(
      {
        domain: "postkey/v1/event-head",
        event_hash: eventHash,
        seq,
        version: PROTOCOL_VERSION,
        worker_id: this.env.WORKER_ID,
      },
      workerKeys
    );
    return {
      seq,
      event_hash: eventHash,
      worker_signature: bytesToBase64Url(sig),
    };
  }

  private async getEventLog(sinceSeq: number, limit: number): Promise<Record<string, unknown>> {
    const cappedLimit = Math.max(1, Math.min(200, Number.isFinite(limit) ? limit : 100));
    const events = this.sql
      .exec<EventLogRow>(
        "SELECT * FROM event_log WHERE seq > ? ORDER BY seq ASC LIMIT ?",
        Math.max(0, sinceSeq),
        cappedLimit
      )
      .toArray();
    const head = await this.getSignedEventHead();
    return { events, head };
  }

  // ============================================================================
  // WebSocket Hibernation + Single-Use WS Ticket Auth
  // ============================================================================

  private issueWsTicket(body: Record<string, unknown>): Record<string, unknown> {
    const principalType = body["principal_type"] === "device" ? "device" : "agent";
    const subjectId = String(body["subject_id"] ?? "");
    const clientId = String(body["client_id"] ?? subjectId);
    const tokenId = typeof body["token_id"] === "string" ? body["token_id"] : null;
    const scopes = Array.isArray(body["scopes"]) ? body["scopes"] : [];
    const approvalId = typeof body["approval_id"] === "string" ? body["approval_id"] : null;

    if (principalType === "agent") {
      const ctrl = this.sql
        .exec<{ muted: number }>(
          "SELECT muted FROM agent_controls WHERE client_id = ?",
          clientId
        )
        .toArray()[0];
      if (ctrl?.muted === 1) {
        throw new PostkeyError(403, "AGENT_MUTED", "This agent is muted/suspended by the wallet owner");
      }
    }

    const rawTicket = this.credential("pkw", 24);
    const ticketHash = bytesToHex(sha256(utf8ToBytes(rawTicket)));
    const now = nowSec();
    const expiresAt = now + WS_TICKET_TTL_SEC;

    this.sql.exec(
      `INSERT INTO ws_tickets (ticket_hash, principal_type, subject_id, client_id, token_id, scopes_json, approval_id, used, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
      ticketHash,
      principalType,
      subjectId,
      clientId,
      tokenId,
      JSON.stringify(scopes),
      approvalId,
      expiresAt,
      now
    );

    return {
      ticket: rawTicket,
      expires_at: expiresAt,
      expires_in: WS_TICKET_TTL_SEC,
    };
  }

  private handleWsUpgrade(request: Request): Response {
    const url = new URL(request.url);
    const ticket = url.searchParams.get("ticket") ?? "";
    if (!ticket) {
      return new PostkeyError(401, "AUTH_REQUIRED", "Single-use WS ticket is required").toResponse();
    }

    const ticketHash = bytesToHex(sha256(utf8ToBytes(ticket)));
    const now = nowSec();

    let attachment: WsAttachment | null = null;
    try {
      attachment = this.ctx.storage.transactionSync(() => {
        const row = this.sql
          .exec<{
            principal_type: "agent" | "device";
            subject_id: string;
            client_id: string;
            token_id: string | null;
            approval_id: string | null;
            used: number;
            expires_at: number;
          }>("SELECT * FROM ws_tickets WHERE ticket_hash = ?", ticketHash)
          .toArray()[0];

        if (!row || row.used === 1 || row.expires_at <= now) {
          return null;
        }
        // Single-use consume immediately!
        this.sql.exec("UPDATE ws_tickets SET used = 1 WHERE ticket_hash = ?", ticketHash);

        // Synchronously verify active principal on upgrade (device active OR agent token unrevoked!)
        if (row.principal_type === "device") {
          const dev = this.sql
            .exec<{ status: string }>("SELECT status FROM devices WHERE device_id = ?", row.subject_id)
            .toArray()[0];
          if (!dev || dev.status !== "active") return null;
        } else {
          const tokId = row.token_id ?? row.subject_id;
          const tok = this.sql
            .exec<{ revoked: number; expires_at: number | null }>(
              "SELECT revoked, expires_at FROM agent_tokens WHERE token_id = ?",
              tokId
            )
            .toArray()[0];
          if (!tok || tok.revoked === 1 || (tok.expires_at !== null && tok.expires_at <= now)) {
            return null;
          }
          const ctrl = this.sql
            .exec<{ muted: number }>(
              "SELECT muted FROM agent_controls WHERE client_id = ?",
              row.client_id
            )
            .toArray()[0];
          if (ctrl?.muted === 1) {
            return null;
          }
        }

        return {
          principal_type: row.principal_type,
          subject_id: row.subject_id,
          client_id: row.client_id,
          ...(row.token_id ? { token_id: row.token_id } : {}),
          ...(row.approval_id ? { approval_id: row.approval_id } : {}),
        };
      });
    } catch {
      attachment = null;
    }

    if (!attachment) {
      return new PostkeyError(401, "INVALID_WS_TICKET", "WS ticket invalid, expired, or already used").toResponse();
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    const tags = [
      attachment.principal_type,
      `${attachment.principal_type}:${attachment.subject_id}`,
      `client:${attachment.client_id}`,
      ...(attachment.token_id ? [`token:${attachment.token_id}`] : []),
    ];
    this.ctx.acceptWebSocket(server, tags);
    server.serializeAttachment(attachment);

    return new Response(null, { status: 101, webSocket: client });
  }

  public override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    try {
      const text = typeof message === "string" ? message : new TextDecoder().decode(message);
      const parsed = JSON.parse(text) as { type?: string };
      if (parsed.type === "ping") {
        ws.send(JSON.stringify({ type: "pong", ts: nowSec() }));
      }
    } catch {
      // Ignore malformed client frames
    }
  }

  public override webSocketClose(ws: WebSocket): void {
    try {
      ws.close();
    } catch {
      // already closed
    }
  }

  private broadcastToDevices(payload: Record<string, unknown>): void {
    const text = JSON.stringify(payload);
    for (const ws of this.ctx.getWebSockets("device")) {
      try {
        ws.send(text);
      } catch {
        // ignore closed sockets
      }
    }
  }

  private broadcastAll(payload: Record<string, unknown>): void {
    const text = JSON.stringify(payload);
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(text);
      } catch {
        // ignore closed sockets
      }
    }
  }

  private broadcastApprovalUpdate(row: ApprovalRow): void {
    const pub = this.formatPublicApproval(row, nowSec());
    const frame = JSON.stringify({ type: "approval_updated", approval: pub });

    // Deliver to all active paired devices
    for (const ws of this.ctx.getWebSockets("device")) {
      try {
        ws.send(frame);
      } catch {
        // ignore
      }
    }
    // Deliver ONLY to agent sockets matching client_id (and optional approval_id scope)
    for (const ws of this.ctx.getWebSockets(`client:${row.client_id}`)) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      if (att?.principal_type === "agent") {
        if (!att.approval_id || att.approval_id === row.approval_id) {
          try {
            ws.send(frame);
          } catch {
            // ignore
          }
        }
      }
    }
  }

  // ============================================================================
  // Helpers
  // ============================================================================

  private assertCoordinatorWritableForAgentSync(clientId: string, now: number): void {
    const st = this.getCoordinatorStateRow();
    if (st.frozen === 1) {
      throw new PostkeyError(
        403,
        "WALLET_FROZEN",
        st.freeze_reason ? `Wallet frozen: ${st.freeze_reason}` : "Wallet is frozen by owner"
      );
    }
    const ctrl = this.sql
      .exec<{ muted: number; cooldown_until: number }>(
        "SELECT muted, cooldown_until FROM agent_controls WHERE client_id = ?",
        clientId
      )
      .toArray()[0];
    if (ctrl?.muted === 1) {
      throw new PostkeyError(403, "AGENT_MUTED", "This agent is muted/suspended by the wallet owner");
    }
    if (ctrl && ctrl.cooldown_until > now) {
      throw new PostkeyError(
        429,
        "AGENT_COOLDOWN",
        `Agent in post-rejection cooldown for ${ctrl.cooldown_until - now}s`,
        { retryable: true, details: { retry_after_seconds: ctrl.cooldown_until - now } }
      );
    }
  }

  /** The phone decodes inbox, single-item and refreshed quotes with the same wire model. */
  private formatDeviceApproval(
    row: ApprovalRow, now: number, sealed: SealedApprovalEnvelope | null,
  ): Record<string, unknown> {
    return {
      ...this.formatPublicApproval(row, now),
      sequence: row.sequence,
      stated_reason: row.stated_reason,
      client_id: row.client_id,
      client_name: row.client_name,
      intent: JSON.parse(row.intent_json),
      reserved_nonce: row.reserved_nonce,
      sealed_envelope: sealed,
    };
  }

  private isSmartPocket(pocketId: string): boolean {
    const pocket = this.sql.exec<{ pocket_mode: PocketMode }>(
      "SELECT pocket_mode FROM pockets WHERE pocket_id = ?", pocketId
    ).toArray()[0];
    return pocket?.pocket_mode === "smart_account";
  }

  private formatPublicApproval(row: ApprovalRow, now: number): Record<string, unknown> {
    const summary = JSON.parse(row.summary_json) as ApprovalSummary;
    const isUserOp = row.tx_hash && this.isSmartPocket(row.pocket_id);
    const explorerUrl = row.tx_hash && !isUserOp ? buildExplorerUrl(row.chain_id, row.tx_hash) : undefined;
    return {
      approval_id: row.approval_id,
      quote_id: row.quote_id,
      request_code: row.request_code,
      state: row.state,
      chain: row.chain,
      chain_id: row.chain_id,
      action: row.action,
      summary,
      expires_at: row.expires_at,
      expires_in: Math.max(0, row.expires_at - now),
      poll_after_ms: computePollAfterMs(row.state),
      ...(row.tx_hash ? { tx_hash: row.tx_hash } : {}),
      ...(isUserOp ? { user_op_hash: row.tx_hash } : {}),
      ...(explorerUrl ? { explorer_url: explorerUrl } : {}),
      ...(row.block_number !== null ? { block_number: row.block_number } : {}),
      ...(row.confirmations > 0 ? { confirmations: row.confirmations } : {}),
      ...(row.error_code ? { error_code: row.error_code } : {}),
      updated_at: row.updated_at,
    };
  }
}

function coordinatorId(env: Env, route?: string): DurableObjectId {
  const root = env.WORKER_ID || "primary";
  return env.WALLET_COORDINATOR.idFromName(route ? JSON.stringify(["wallet", root, route]) : root);
}

export function getCoordinatorStub(env: Env): DurableObjectStub {
  return env.WALLET_COORDINATOR.get(coordinatorId(env, env.walletRoute));
}

// Re-export helpers used in quote building
export { abbreviateAddress, estimateUsdMicros, formatAtomicToDecimal, formatUsdMicros };
