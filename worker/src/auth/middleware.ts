import { bytesToHex, sha256, utf8ToBytes } from "../crypto/encoding.js";
import { getCoordinatorStub } from "../do/coordinator.js";
import {
  PostkeyError,
  type AgentScope,
  type AuthenticatedPrincipal,
  type Env,
} from "../types.js";
import { requireScope } from "./scopes.js";

export interface AgentAuthContext extends AuthenticatedPrincipal {
  frozen: boolean;
  freeze_reason: string | null;
  muted: boolean;
  cooldown_until: number;
}

export interface DeviceAuthContext {
  device_id: string;
  device_name: string;
  platform: "ios" | "android";
}

export function buildWwwAuthenticateHeader(request: Request): string {
  const origin = new URL(request.url).origin;
  return `Bearer realm="postkey", resource_metadata="${origin}/.well-known/oauth-protected-resource"`;
}

/**
 * Synchronously validates a Bearer token against `WalletCoordinatorDO` SQLite on EVERY read/write.
 * NEVER trusts eventually-consistent `OAUTH_KV` for revocation or coordinator freeze state!
 */
export async function authenticateAgentRequest(
  request: Request,
  env: Env,
  requiredScope?: AgentScope
): Promise<AgentAuthContext> {
  const authHeader = request.headers.get("authorization") ?? "";
  const match = authHeader.match(/^Bearer\s+([A-Za-z0-9._~+/-]+=*)$/i);
  if (!match || !match[1]) {
    throw new PostkeyError(401, "AUTH_REQUIRED", "Missing or malformed Authorization: Bearer token");
  }

  const rawToken = match[1];
  const tokenHash = bytesToHex(sha256(utf8ToBytes(rawToken)));
  const stub = getCoordinatorStub(env);

  const resp = await stub.fetch("http://do/internal/auth/verify-token", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token_hash: tokenHash }),
  });
  const data = (await resp.json()) as {
    valid: boolean;
    code?: string;
    token_id?: string;
    client_id?: string;
    client_name?: string;
    scopes?: AgentScope[];
    frozen?: boolean;
    freeze_reason?: string | null;
    muted?: boolean;
    cooldown_until?: number;
  };

  if (!data.valid || !data.client_id || !data.scopes) {
    const code = data.code || "AUTH_REQUIRED";
    throw new PostkeyError(
      401,
      code,
      code === "TOKEN_REVOKED"
        ? "Token has been revoked"
        : code === "TOKEN_EXPIRED"
          ? "Token has expired"
          : "Invalid bearer token"
    );
  }

  if (requiredScope) {
    requireScope(data.scopes, requiredScope);
  }

  return {
    principal_type: "agent",
    subject_id: data.token_id ?? data.client_id,
    client_id: data.client_id,
    client_name: data.client_name ?? data.client_id,
    token_id: data.token_id,
    scopes: data.scopes,
    frozen: Boolean(data.frozen),
    freeze_reason: data.freeze_reason ?? null,
    muted: Boolean(data.muted),
    cooldown_until: data.cooldown_until ?? 0,
  };
}

/**
 * Synchronously authenticates a phone device request via LAMPS composite Ed25519 + ML-DSA-65
 * signature over canonical CBOR HTTP transcript including exact `pathname + search` query string,
 * `SHA-256(rawBody)`, ±60s timestamp skew, and single-use `(device_id, nonce)` replay check!
 */
export async function authenticateDeviceRequest(
  request: Request,
  env: Env,
  rawBodyBytes: Uint8Array
): Promise<DeviceAuthContext> {
  const deviceId = (request.headers.get("x-postkey-device-id") ?? "").trim();
  const tsHeader = (request.headers.get("x-postkey-timestamp") ?? "").trim();
  const nonce = (request.headers.get("x-postkey-nonce") ?? "").trim();
  const signature = (request.headers.get("x-postkey-signature") ?? "").trim();

  if (!deviceId || !tsHeader || !nonce || !signature) {
    throw new PostkeyError(
      401,
      "AUTH_REQUIRED",
      "Missing required X-Postkey-Device-Id / Timestamp / Nonce / Signature headers"
    );
  }

  const ts = Number(tsHeader);
  if (!Number.isInteger(ts)) {
    throw new PostkeyError(401, "INVALID_TIMESTAMP", "X-Postkey-Timestamp must be unix seconds");
  }

  const url = new URL(request.url);
  // Per #11 security tightening: include canonical pathname + query string!
  const pathAndQuery = `${url.pathname}${url.search}`;
  const bodySha256Hex = bytesToHex(sha256(rawBodyBytes));

  const stub = getCoordinatorStub(env);
  const resp = await stub.fetch("http://do/internal/auth/verify-device", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      device_id: deviceId,
      ts,
      nonce,
      signature,
      method: request.method.toUpperCase(),
      path_and_query: pathAndQuery,
      body_sha256_hex: bodySha256Hex,
    }),
  });

  const data = (await resp.json()) as {
    valid: boolean;
    code?: string;
    message?: string;
    device_id?: string;
    device_name?: string;
    platform?: "ios" | "android";
  };

  if (!data.valid || !data.device_id) {
    throw new PostkeyError(
      401,
      data.code || "AUTH_REQUIRED",
      data.message || "Device request authentication failed"
    );
  }

  return {
    device_id: data.device_id,
    device_name: data.device_name ?? data.device_id,
    platform: data.platform ?? "ios",
  };
}
