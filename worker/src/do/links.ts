import { validateAndNormalizeScopes } from "../auth/scopes.js";
import { bytesToBase64Url, bytesToHex, constantTimeEqual, randomBytes, sha256, utf8ToBytes } from "../crypto/encoding.js";
import { sanitizeUntrustedString } from "../sanitize.js";
import { type AgentScope, PostkeyError } from "../types.js";

export type LinkSession = {
  consent_id: string;
  client_id: string;
  client_name: string;
  redirect_uri: string;
  scopes: AgentScope[];
  code_challenge: string;
  state: string | null;
  verification_code: string;
  poll_secret_hash: string;
  expires_at: number;
  wallet_route: string | null;
  ready: boolean;
};

type LinkRow = Omit<LinkSession, "scopes" | "ready"> & { scopes_json: string; ready: number };
type Body = Record<string, unknown>;

const now = () => Math.floor(Date.now() / 1000);

// A comparison aid only. Neither a pairing credential nor a browser secret.
function comparisonCode(): string {
  let n: number;
  do {
    const bytes = randomBytes(3);
    n = ((bytes[0]! & 15) << 16) | (bytes[1]! << 8) | bytes[2]!;
  } while (n >= 1_000_000);
  return n.toString().padStart(6, "0");
}

function linkId(body: Body): string {
  const id = body["consent_id"];
  if (typeof id !== "string" || !/^lnk_[a-f0-9]{32}$/.test(id)) {
    throw new PostkeyError(400, "INVALID_LINK", "Invalid connection ID");
  }
  return id;
}

function walletRoute(body: Body): string {
  const route = body["wallet_route"];
  if (typeof route !== "string" || !/^(?:[a-f0-9]{32}|legacy)$/.test(route)) {
    throw new PostkeyError(400, "INVALID_WALLET_ROUTE", "Invalid wallet route");
  }
  return route;
}

function readLink(sql: SqlStorage, id: string): LinkSession {
  const row = sql.exec<LinkRow>("SELECT * FROM wallet_links WHERE consent_id = ?", id).toArray()[0];
  if (!row || row.expires_at <= now()) {
    throw new PostkeyError(410, "LINK_EXPIRED", "Restart the connection to get a fresh code");
  }
  const { scopes_json, ready, ...fields } = row;
  return { ...fields, scopes: JSON.parse(scopes_json) as AgentScope[], ready: ready === 1 };
}

export function createLink(sql: SqlStorage, body: Body): LinkSession & { poll_secret: string } {
  const client = body["client_id"];
  const redirect = body["redirect_uri"];
  const challenge = body["code_challenge"];
  const scopes = body["scopes"];
  const state = body["state"] ?? null;
  if (typeof client !== "string" || !client || typeof redirect !== "string" || !redirect ||
      (state !== null && typeof state !== "string")) {
    throw new PostkeyError(400, "INVALID_REQUEST", "Invalid client, redirect or OAuth state");
  }
  if (body["code_challenge_method"] !== "S256" || typeof challenge !== "string" ||
      !/^[a-zA-Z0-9_-]{43,128}$/.test(challenge)) {
    throw new PostkeyError(400, "INVALID_PKCE", "A valid S256 challenge is required");
  }
  if (!Array.isArray(scopes) || !scopes.every(scope => typeof scope === "string")) {
    throw new PostkeyError(400, "INVALID_SCOPE", "Invalid permissions");
  }

  // The OAuth handler has already resolved and validated the registered client
  // and redirect. Snapshot those values once, never from a scanning phone.
  const poll_secret = `pkp_${bytesToBase64Url(randomBytes(32))}`;
  const link: LinkSession = {
    consent_id: `lnk_${bytesToHex(randomBytes(16))}`,
    client_id: client,
    client_name: sanitizeUntrustedString(body["client_name"], 64, { asciiOnly: true }) || "Unnamed app",
    redirect_uri: redirect,
    scopes: validateAndNormalizeScopes(scopes),
    code_challenge: challenge,
    state,
    verification_code: comparisonCode(),
    poll_secret_hash: bytesToHex(sha256(utf8ToBytes(poll_secret))),
    expires_at: now() + 300,
    wallet_route: null,
    ready: false,
  };
  sql.exec(
    `INSERT INTO wallet_links (consent_id, client_id, client_name, redirect_uri, scopes_json,
       code_challenge, state, verification_code, poll_secret_hash, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    link.consent_id, client, link.client_name, redirect, JSON.stringify(link.scopes),
    challenge, state, link.verification_code, link.poll_secret_hash, link.expires_at
  );
  return { ...link, poll_secret };
}

export function lookupLink(sql: SqlStorage, body: Body): LinkSession {
  const link = readLink(sql, linkId(body));
  const hash = body["poll_secret_hash"];
  if (typeof hash !== "string" || hash.length !== 64 ||
      !constantTimeEqual(utf8ToBytes(hash), utf8ToBytes(link.poll_secret_hash))) {
    throw new PostkeyError(401, "INVALID_POLL_SECRET", "Poll session secret mismatch");
  }
  return link;
}

// Internal calls only. A single conditional write chooses exactly one wallet.
// A second scan cannot move the request, even if the first phone disconnects.
export function claimLink(sql: SqlStorage, body: Body): LinkSession {
  const id = linkId(body);
  const claimed = sql.exec(
    "UPDATE wallet_links SET wallet_route = ? WHERE consent_id = ? AND wallet_route IS NULL AND expires_at > ?",
    walletRoute(body), id, now()
  ).rowsWritten;
  const link = readLink(sql, id);
  if (claimed !== 1) {
    throw new PostkeyError(409, "LINK_CLAIMED", "This code was already scanned");
  }
  return link;
}

export function boundLink(sql: SqlStorage, body: Body): LinkSession {
  const link = readLink(sql, linkId(body));
  if (!link.wallet_route) {
    throw new PostkeyError(409, "LINK_NOT_CLAIMED", "Connection has not been scanned");
  }
  return link;
}

export function readyLink(sql: SqlStorage, body: Body): { ok: true } {
  const result = sql.exec(
    "UPDATE wallet_links SET ready = 1 WHERE consent_id = ? AND wallet_route = ? AND expires_at > ?",
    linkId(body), walletRoute(body), now()
  );
  if (result.rowsWritten !== 1) {
    throw new PostkeyError(410, "LINK_UNAVAILABLE", "Connection expired or assigned to another wallet");
  }
  return { ok: true };
}

export function previewLink(sql: SqlStorage, body: Body): LinkSession {
  return readLink(sql, linkId(body));
}
