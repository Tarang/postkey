import { bytesToBase64Url, utf8ToBytes } from "../crypto/encoding.js";
import type { Env } from "../types.js";

/**
 * Push Dispatcher for APNs (ES256 JWT cached 30 min) and FCM v1 (RS256 OAuth2 access token).
 *
 * SECURITY INVARIANT:
 * Push payloads MUST ONLY carry generic visible text ("New Postkey approval request").
 * ZERO sensitive transaction fields (amount, token, recipient, tx hash, request code, reason)
 * may EVER be sent through Apple APNs or Google FCM!
 */
export const GENERIC_PUSH_TITLE = "Postkey";
export const GENERIC_PUSH_BODY = "New Postkey approval request";

export interface PushTarget {
  platform: "apns" | "fcm";
  push_token: string;
  sandbox?: boolean;
}

export interface PushDispatchResult {
  attempted: boolean;
  delivered: boolean;
  provider: "apns" | "fcm" | "noop";
  status?: number;
  reason?: string;
}

interface CachedToken {
  token: string;
  expiresAtMs: number;
  cacheKey: string;
}

let cachedApnsJwt: CachedToken | null = null;
let cachedFcmAccessToken: CachedToken | null = null;

export function clearPushTokenCachesForTest(): void {
  cachedApnsJwt = null;
  cachedFcmAccessToken = null;
}

function pemToDerBytes(pem: string): Uint8Array {
  const b64 = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function asArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function mintApnsEs256Jwt(
  params: { keyId: string; teamId: string; privateKeyPem: string },
  nowSec = Math.floor(Date.now() / 1000)
): Promise<string> {
  const cacheKey = `${params.teamId}:${params.keyId}`;
  const nowMs = nowSec * 1000;
  // Cache APNs JWT for 30 minutes (Apple requires refresh within 60 min)
  if (cachedApnsJwt && cachedApnsJwt.cacheKey === cacheKey && nowMs < cachedApnsJwt.expiresAtMs) {
    return cachedApnsJwt.token;
  }

  const header = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: "ES256", kid: params.keyId })));
  const claims = bytesToBase64Url(utf8ToBytes(JSON.stringify({ iss: params.teamId, iat: nowSec })));
  const signingInput = `${header}.${claims}`;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    asArrayBuffer(pemToDerBytes(params.privateKeyPem)),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    asArrayBuffer(utf8ToBytes(signingInput))
  );
  const jwt = `${signingInput}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;

  cachedApnsJwt = {
    token: jwt,
    expiresAtMs: nowMs + 30 * 60 * 1000,
    cacheKey,
  };
  return jwt;
}

export async function mintFcmAccessToken(
  params: { clientEmail: string; privateKeyPem: string },
  fetchImpl: typeof fetch = fetch,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<string> {
  const cacheKey = params.clientEmail;
  const nowMs = nowSec * 1000;
  if (
    cachedFcmAccessToken &&
    cachedFcmAccessToken.cacheKey === cacheKey &&
    nowMs < cachedFcmAccessToken.expiresAtMs
  ) {
    return cachedFcmAccessToken.token;
  }

  const header = bytesToBase64Url(utf8ToBytes(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = bytesToBase64Url(
    utf8ToBytes(
      JSON.stringify({
        iss: params.clientEmail,
        scope: "https://www.googleapis.com/auth/firebase.messaging",
        aud: "https://oauth2.googleapis.com/token",
        iat: nowSec,
        exp: nowSec + 3600,
      })
    )
  );
  const signingInput = `${header}.${claims}`;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    asArrayBuffer(pemToDerBytes(params.privateKeyPem)),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign(
    { name: "RSASSA-PKCS1-v1_5" },
    key,
    asArrayBuffer(utf8ToBytes(signingInput))
  );
  const assertion = `${signingInput}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;

  const resp = await fetchImpl("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }).toString(),
    redirect: "manual",
    signal: AbortSignal.timeout(5000),
  });

  if (resp.status >= 300 && resp.status < 400) {
    await resp.body?.cancel().catch(() => undefined);
    throw new Error(`FCM OAuth token endpoint redirected unexpectedly (${resp.status})`);
  }
  if (!resp.ok) {
    await resp.body?.cancel().catch(() => undefined);
    throw new Error(`FCM OAuth token exchange failed with status ${resp.status}`);
  }
  const data = (await resp.json()) as { access_token?: string; expires_in?: number };
  if (!data.access_token) {
    throw new Error("FCM OAuth response missing access_token");
  }

  const ttlMs = Math.max(60, (data.expires_in ?? 3600) - 300) * 1000;
  cachedFcmAccessToken = {
    token: data.access_token,
    expiresAtMs: nowMs + ttlMs,
    cacheKey,
  };
  return data.access_token;
}

export function buildApnsGenericPayload(): Record<string, unknown> {
  return {
    aps: {
      alert: {
        title: GENERIC_PUSH_TITLE,
        body: GENERIC_PUSH_BODY,
      },
      sound: "default",
      "interruption-level": "time-sensitive",
    },
  };
}

export function buildFcmGenericPayload(deviceToken: string): Record<string, unknown> {
  return {
    message: {
      token: deviceToken,
      notification: {
        title: GENERIC_PUSH_TITLE,
        body: GENERIC_PUSH_BODY,
      },
      android: {
        priority: "HIGH",
        notification: {
          channel_id: "postkey_approvals",
        },
      },
    },
  };
}

export async function dispatchGenericApprovalPush(
  env: Env,
  target: PushTarget,
  fetchImpl: typeof fetch = fetch
): Promise<PushDispatchResult> {
  if (!target.push_token) {
    return { attempted: false, delivered: false, provider: "noop", reason: "missing_push_token" };
  }

  if (target.platform === "apns") {
    const apnsKeyPem = env.APNS_PRIVATE_KEY_P8 || env.APNS_PRIVATE_KEY_PEM;
    if (!env.APNS_KEY_ID || !env.APNS_TEAM_ID || !env.APNS_BUNDLE_ID || !apnsKeyPem) {
      return { attempted: false, delivered: false, provider: "noop", reason: "apns_not_configured" };
    }
    const jwt = await mintApnsEs256Jwt({
      keyId: env.APNS_KEY_ID,
      teamId: env.APNS_TEAM_ID,
      privateKeyPem: apnsKeyPem,
    });
    const useSandbox = target.sandbox ?? env.APNS_USE_SANDBOX !== "false";
    const host = useSandbox ? "api.sandbox.push.apple.com" : "api.push.apple.com";
    const url = `https://${host}/3/device/${encodeURIComponent(target.push_token)}`;

    const resp = await fetchImpl(url, {
      method: "POST",
      headers: {
        authorization: `bearer ${jwt}`,
        "apns-topic": env.APNS_BUNDLE_ID,
        "apns-push-type": "alert",
        "apns-priority": "10",
        "content-type": "application/json",
      },
      body: JSON.stringify(buildApnsGenericPayload()),
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });

    // Always drain/cancel push response body so Cloudflare Workers never leaks connections
    await resp.body?.cancel().catch(() => undefined);

    if (resp.status >= 300 && resp.status < 400) {
      return { attempted: true, delivered: false, provider: "apns", status: resp.status, reason: `apns_redirect_${resp.status}` };
    }

    return {
      attempted: true,
      delivered: resp.ok,
      provider: "apns",
      status: resp.status,
      ...(resp.ok ? {} : { reason: `apns_http_${resp.status}` }),
    };
  }

  if (target.platform === "fcm") {
    const fcmKeyPem = env.FCM_PRIVATE_KEY || env.FCM_PRIVATE_KEY_PEM;
    if (!env.FCM_PROJECT_ID || !env.FCM_CLIENT_EMAIL || !fcmKeyPem) {
      return { attempted: false, delivered: false, provider: "noop", reason: "fcm_not_configured" };
    }
    const accessToken = await mintFcmAccessToken(
      {
        clientEmail: env.FCM_CLIENT_EMAIL,
        privateKeyPem: fcmKeyPem,
      },
      fetchImpl
    );
    const url = `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(env.FCM_PROJECT_ID)}/messages:send`;

    const resp = await fetchImpl(url, {
      method: "POST",
      headers: {
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(buildFcmGenericPayload(target.push_token)),
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });

    // Always drain/cancel push response body so Cloudflare Workers never leaks connections
    await resp.body?.cancel().catch(() => undefined);

    if (resp.status >= 300 && resp.status < 400) {
      return { attempted: true, delivered: false, provider: "fcm", status: resp.status, reason: `fcm_redirect_${resp.status}` };
    }

    return {
      attempted: true,
      delivered: resp.ok,
      provider: "fcm",
      status: resp.status,
      ...(resp.ok ? {} : { reason: `fcm_http_${resp.status}` }),
    };
  }

  return { attempted: false, delivered: false, provider: "noop", reason: "unknown_platform" };
}
