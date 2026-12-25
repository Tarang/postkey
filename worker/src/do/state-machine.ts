import { bytesToHex, sha256, utf8ToBytes } from "../crypto/encoding.js";
import { PostkeyError, type ApprovalState } from "../types.js";

/**
 * Exact directed state transition graph from DESIGN.md §6.2:
 *
 * QUOTED -> PENDING_APPROVAL -> REJECTED | CANCELLED | EXPIRED_UNSIGNED
 *                            -> SIGNING -> SIGNED -> SUBMITTED -> SUBMISSION_UNKNOWN
 *                                                              -> INCLUDED -> REVERTED
 *                                                                          -> CONFIRMED -> FINALIZED
 *
 * Plus safe operational edges:
 * - QUOTED -> EXPIRED_UNSIGNED (quote expires unused)
 * - SIGNING -> REJECTED | CANCELLED | EXPIRED_UNSIGNED (phone aborts cleanly before signing)
 * - SIGNED -> SUBMISSION_UNKNOWN (ambiguous broadcast network failure after signing)
 * - SUBMISSION_UNKNOWN -> INCLUDED (automatic chain reconciliation finds tx mined on-chain!)
 */
const ALLOWED_TRANSITIONS: Readonly<Record<ApprovalState, readonly ApprovalState[]>> = {
  QUOTED: ["PENDING_APPROVAL", "EXPIRED_UNSIGNED"],
  PENDING_APPROVAL: ["REJECTED", "CANCELLED", "EXPIRED_UNSIGNED", "SIGNING"],
  SIGNING: ["SIGNED", "REJECTED", "CANCELLED", "EXPIRED_UNSIGNED"],
  SIGNED: ["SUBMITTED", "SUBMISSION_UNKNOWN"],
  SUBMITTED: ["SUBMISSION_UNKNOWN", "INCLUDED"],
  SUBMISSION_UNKNOWN: ["INCLUDED"],
  INCLUDED: ["REVERTED", "CONFIRMED"],
  CONFIRMED: ["FINALIZED"],
  REJECTED: [],
  CANCELLED: [],
  EXPIRED_UNSIGNED: [],
  REVERTED: [],
  FINALIZED: [],
};

export function canTransitionApprovalState(from: ApprovalState, to: ApprovalState): boolean {
  return ALLOWED_TRANSITIONS[from].includes(to);
}

export function assertValidApprovalTransition(from: ApprovalState, to: ApprovalState): void {
  if (!canTransitionApprovalState(from, to)) {
    throw new PostkeyError(
      409,
      "INVALID_STATE_TRANSITION",
      `Illegal approval state transition: ${from} -> ${to}`,
      { details: { from, to } }
    );
  }
}

export function isActivePendingState(state: ApprovalState): boolean {
  return state === "PENDING_APPROVAL" || state === "SIGNING";
}

export function shouldReleaseReservationsOnState(state: ApprovalState): boolean {
  // CRITICAL: SUBMISSION_UNKNOWN NEVER releases spend or nonce reservations!
  return state === "REJECTED" || state === "CANCELLED" || state === "EXPIRED_UNSIGNED";
}

export function computePollAfterMs(state: ApprovalState): number {
  switch (state) {
    case "PENDING_APPROVAL":
      return 2500;
    case "SIGNING":
    case "SIGNED":
      return 2000;
    case "SUBMITTED":
    case "INCLUDED":
      return 4000;
    case "SUBMISSION_UNKNOWN":
      return 8000;
    case "CONFIRMED":
      return 10000;
    default:
      return 0;
  }
}

export const GENESIS_EVENT_HASH = "0".repeat(64);

export type EventLogRow = {
  seq: number;
  prev_hash: string;
  event_hash: string;
  event_type: string;
  actor: string;
  payload_json: string;
  created_at: number;
};

export function computeEventHash(params: {
  prev_hash: string;
  event_type: string;
  actor: string;
  payload_json: string;
  created_at: number;
}): string {
  const input = `${params.prev_hash}|${params.event_type}|${params.actor}|${params.created_at}|${params.payload_json}`;
  return bytesToHex(sha256(utf8ToBytes(input)));
}

export function appendHashChainedEvent(
  sql: SqlStorage,
  params: {
    event_type: string;
    actor: string;
    payload: Record<string, unknown>;
    nowSec: number;
  }
): EventLogRow {
  const latest = sql
    .exec<{ seq: number; event_hash: string }>(
      "SELECT seq, event_hash FROM event_log ORDER BY seq DESC LIMIT 1"
    )
    .toArray()[0];

  const prevHash = latest ? latest.event_hash : GENESIS_EVENT_HASH;
  const payloadJson = JSON.stringify(params.payload);
  const eventHash = computeEventHash({
    prev_hash: prevHash,
    event_type: params.event_type,
    actor: params.actor,
    payload_json: payloadJson,
    created_at: params.nowSec,
  });

  sql.exec(
    `INSERT INTO event_log (prev_hash, event_hash, event_type, actor, payload_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    prevHash,
    eventHash,
    params.event_type,
    params.actor,
    payloadJson,
    params.nowSec
  );

  const inserted = sql
    .exec<EventLogRow>("SELECT * FROM event_log ORDER BY seq DESC LIMIT 1")
    .toArray()[0]!;

  return inserted;
}

export function verifyEventLogChain(rows: readonly EventLogRow[]): boolean {
  let expectedPrev = GENESIS_EVENT_HASH;
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) return false;
    const recomputed = computeEventHash({
      prev_hash: row.prev_hash,
      event_type: row.event_type,
      actor: row.actor,
      payload_json: row.payload_json,
      created_at: row.created_at,
    });
    if (recomputed !== row.event_hash) return false;
    expectedPrev = row.event_hash;
  }
  return true;
}
