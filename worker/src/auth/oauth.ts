import { bytesToHex, sha256, utf8ToBytes } from "../crypto/encoding.js";
import { getCoordinatorStub } from "../do/coordinator.js";
import type { LinkSession } from "../do/links.js";
import { sanitizeUntrustedString } from "../sanitize.js";
import { ALLOWED_AGENT_SCOPES, PostkeyError, type AgentScope, type Env } from "../types.js";
import { appIdentity, linkPage, pendingPage, resultPage } from "./authorization-page.js";
import { buildWwwAuthenticateHeader } from "./middleware.js";
import { validateAndNormalizeScopes } from "./scopes.js";
import { internalPost, linkQR } from "./wallet-link.js";
import { routeToken, withWallet } from "./wallet-route.js";

function json(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...headers,
    },
  });
}

/**
 * Validates redirect URIs strictly:
 * - HTTPS public origins OR localhost/127.0.0.1 loopback (RFC 8252 native/CLI OAuth clients)
 * - Blocks javascript:, data:, file:, fragment-bearing URIs, and credentials in URL
 */
export function isValidRedirectUri(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.username || u.password || u.hash) return false;
    if (u.protocol === "https:") return true;
    if (
      u.protocol === "http:" &&
      (u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]")
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Strict SSRF guard for CIMD (Client ID Metadata Document) URLs:
 * Must be HTTPS, non-IP / non-private host, non-localhost, no credentials, path present.
 */
export function isSafeCimdUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:") return false;
    if (u.username || u.password) return false;
    if (!u.pathname || u.pathname === "/") return false;
    const host = u.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      host === "metadata.google.internal"
    ) {
      return false;
    }
    // Block IPv4 literals (including 127.x, 10.x, 172.16-31.x, 192.168.x, 169.254.x) and IPv6 literals
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[") || host.includes(":")) {
      return false;
    }
    return host.includes(".");
  } catch {
    return false;
  }
}

export function handleProtectedResourceMetadata(request: Request): Response {
  const origin = new URL(request.url).origin;
  return json({
    resource: `${origin}/mcp`,
    authorization_servers: [origin],
    bearer_methods_supported: ["header"],
    scopes_supported: [...ALLOWED_AGENT_SCOPES],
    resource_documentation: "https://github.com/Tarang/postkey",
  });
}

export function handleAuthorizationServerMetadata(request: Request, env: Env): Response {
  const origin = new URL(request.url).origin;
  const dcrEnabled = env.DCR_ENABLED === "true";
  return json({
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/oauth/token`,
    revocation_endpoint: `${origin}/oauth/revoke`,
    ...(dcrEnabled ? { registration_endpoint: `${origin}/oauth/register` } : {}),
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: [...ALLOWED_AGENT_SCOPES],
    client_id_metadata_document_supported: true,
  });
}

/**
 * Toggleable, rate-limited Dynamic Client Registration (RFC 7591).
 * Disabled by default unless DCR_ENABLED="true".
 */
export async function handleOAuthRegister(request: Request, env: Env): Promise<Response> {
  if (env.DCR_ENABLED !== "true") {
    throw new PostkeyError(
      403,
      "DCR_DISABLED",
      "Dynamic Client Registration is disabled. Use CIMD or phone-minted scoped static Bearer tokens."
    );
  }

  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    throw new PostkeyError(400, "INVALID_CLIENT_METADATA", "Malformed JSON body");
  }

  const rawRedirects = body["redirect_uris"];
  if (!Array.isArray(rawRedirects) || rawRedirects.length === 0 || rawRedirects.length > 5) {
    throw new PostkeyError(400, "INVALID_REDIRECT_URI", "1..5 valid redirect_uris are required");
  }
  const redirectUris: string[] = [];
  for (const r of rawRedirects) {
    if (typeof r !== "string" || !isValidRedirectUri(r)) {
      throw new PostkeyError(400, "INVALID_REDIRECT_URI", `Disallowed redirect_uri: ${String(r)}`);
    }
    redirectUris.push(r);
  }

  // Validate optional requested scopes — hard-block forbidden scopes even at registration time
  if (typeof body["scope"] === "string" && body["scope"].trim().length > 0) {
    validateAndNormalizeScopes(body["scope"]);
  }

  const clientIp =
    request.headers.get("cf-connecting-ip") ??
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    "unknown";
  const rateKey = `dcr:${bytesToHex(sha256(utf8ToBytes(clientIp))).slice(0, 16)}`;

  const stub = getCoordinatorStub(env);
  const resp = await stub.fetch("http://do/internal/oauth/dcr-register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      rate_key: rateKey,
      client_name: sanitizeUntrustedString(body["client_name"] ?? "Registered MCP Client", 64, {
        asciiOnly: true,
      }),
      redirect_uris: redirectUris,
    }),
  });
  return resp;
}

const CIMD_MAX_BYTES = 16_384;
const CIMD_CACHE_TTL_SEC = 3600;
const PKCE_S256_CHALLENGE_RE = /^[A-Za-z0-9_-]{43,128}$/;

async function readResponseTextWithLimit(resp: Response, maxBytes: number): Promise<string> {
  const clHeader = resp.headers.get("content-length");
  if (clHeader !== null && Number.isFinite(Number(clHeader)) && Number(clHeader) > maxBytes) {
    try {
      await resp.body?.cancel();
    } catch {
      // ignore cancel errors
    }
    throw new PostkeyError(400, "INVALID_CLIENT", "CIMD metadata document exceeds 16 KB limit");
  }

  if (!resp.body) {
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new PostkeyError(400, "INVALID_CLIENT", "CIMD metadata document exceeds 16 KB limit");
    }
    return new TextDecoder().decode(buf);
  }

  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new PostkeyError(400, "INVALID_CLIENT", "CIMD metadata document exceeds 16 KB limit");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(combined);
}

async function resolveOAuthClient(
  env: Env,
  clientId: string,
  fetchImpl: typeof fetch = fetch,
  requestedRedirectUri?: string
): Promise<{ client_id: string; client_name: string; redirect_uris: string[] }> {
  const stub = getCoordinatorStub(env);

  // 1. Check DO registered clients first
  const lookup = await stub.fetch(
    `http://do/internal/oauth/client?client_id=${encodeURIComponent(clientId)}`
  );
  const existing = (await lookup.json()) as {
    found: boolean;
    client_id?: string;
    client_name?: string;
    redirect_uris?: string[];
    source?: string;
    created_at?: number;
  };
  const nowSec = Math.floor(Date.now() / 1000);
  const cimdNeedsRefresh =
    existing.source === "cimd" &&
    (nowSec - (existing.created_at ?? 0) > CIMD_CACHE_TTL_SEC ||
      (Boolean(requestedRedirectUri) &&
        !existing.redirect_uris?.includes(requestedRedirectUri!)));

  if (existing.found && existing.client_id && existing.redirect_uris && !cimdNeedsRefresh) {
    return {
      client_id: existing.client_id,
      client_name: existing.client_name ?? existing.client_id,
      redirect_uris: existing.redirect_uris,
    };
  }

  // 2. CIMD (Client ID Metadata Document — HTTPS URL client_id with strict SSRF protection)
  if (clientId.startsWith("https://") || clientId.startsWith("http://")) {
    if (!isSafeCimdUrl(clientId)) {
      throw new PostkeyError(
        400,
        "INVALID_CLIENT",
        "CIMD client_id URL blocked by SSRF policy (must be public HTTPS URL with path)"
      );
    }

    let resp: Response;
    try {
      resp = await fetchImpl(clientId, {
        method: "GET",
        headers: { accept: "application/json" },
        redirect: "manual", // Never follow redirects; explicitly reject 3xx below (no fetch_redirect_error dependency!)
        signal: AbortSignal.timeout(3000),
      });
    } catch {
      throw new PostkeyError(
        400,
        "INVALID_CLIENT",
        "CIMD metadata fetch failed or timed out"
      );
    }
    if (resp.status >= 300 && resp.status < 400) {
      throw new PostkeyError(
        400,
        "INVALID_CLIENT",
        `CIMD metadata URL must not redirect (received HTTP ${resp.status})`
      );
    }
    if (!resp.ok) {
      throw new PostkeyError(400, "INVALID_CLIENT", `CIMD metadata fetch failed (${resp.status})`);
    }
    const text = await readResponseTextWithLimit(resp, CIMD_MAX_BYTES);
    let doc: {
      client_id?: string;
      client_name?: string;
      redirect_uris?: unknown;
    };
    try {
      doc = JSON.parse(text) as {
        client_id?: string;
        client_name?: string;
        redirect_uris?: unknown;
      };
    } catch {
      throw new PostkeyError(400, "INVALID_CLIENT", "CIMD metadata document is not valid JSON");
    }
    if (doc.client_id !== clientId) {
      throw new PostkeyError(400, "INVALID_CLIENT", "CIMD document client_id mismatch");
    }
    if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0) {
      throw new PostkeyError(400, "INVALID_CLIENT", "CIMD document missing redirect_uris");
    }
    const validRedirects = doc.redirect_uris.filter(
      (u): u is string => typeof u === "string" && isValidRedirectUri(u)
    );
    if (validRedirects.length === 0) {
      throw new PostkeyError(400, "INVALID_CLIENT", "CIMD document has no valid redirect_uris");
    }
    const clientName = sanitizeUntrustedString(doc.client_name ?? new URL(clientId).hostname, 64, {
      asciiOnly: true,
    });

    await stub.fetch("http://do/internal/oauth/client-upsert", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_id: clientId,
        client_name: clientName,
        redirect_uris: validRedirects,
        source: "cimd",
      }),
    });

    return {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: validRedirects,
    };
  }

  throw new PostkeyError(400, "INVALID_CLIENT", `Unknown OAuth client_id: ${clientId}`);
}

function html(body: string, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      ...headers,
    },
  });
}

// Keep API errors intact. For a browser, explain the next step without
// echoing untrusted client metadata or protocol diagnostics to the page.
async function browserAuthorization(request: Request, handle: () => Promise<Response>): Promise<Response> {
  const accept = request.headers.get("accept") ?? "";
  if (!accept.includes("text/html") || accept.includes("application/json")) return handle();
  let status: number;
  try {
    const response = await handle();
    if (response.status < 400 || !response.headers.get("content-type")?.includes("application/json")) {
      return response;
    }
    status = response.status;
  } catch (error) {
    if (!(error instanceof PostkeyError)) throw error;
    status = error.status;
  }
  if (status === 401 || status === 404 || status === 410) {
    return html(resultPage("This request has ended",
      status === 401
        ? "Open the original browser tab. If it’s closed or cookies are blocked, allow cookies for Postkey and reconnect from your app."
        : "Return to the app you wanted to connect. If it’s still waiting, start a new connection and keep that browser window open."),
      status, status === 401 ? { "www-authenticate": buildWwwAuthenticateHeader(request) } : {});
  }
  if (status === 403) {
    return html(resultPage("Connection blocked",
      "Check whether your wallet is frozen in Postkey before trying again."), status);
  }
  return html(resultPage("Couldn’t connect",
    "Close this page and try again from your app. If this keeps happening, open Apps in Postkey and copy the MCP link again."), status);
}

/**
 * Owner-Authenticated OAuth 2.1 `/oauth/authorize`:
 * NEVER auto-approves or issues an authorization code without authenticated owner phone consent!
 * Creates a short-lived link after validating the client, redirect, scopes and PKCE.
 * Scanning selects a wallet. Its phone must still explicitly decide the consent.
 */
export async function handleOAuthAuthorize(
  request: Request,
  env: Env,
  fetchImpl: typeof fetch = fetch
): Promise<Response> {
  return browserAuthorization(request, () => authorize(request, env, fetchImpl));
}

async function authorize(request: Request, env: Env, fetchImpl: typeof fetch): Promise<Response> {
  const url = new URL(request.url);
  const params =
    request.method === "POST"
      ? new URLSearchParams(await request.text())
      : url.searchParams;

  const responseType = params.get("response_type") ?? "";
  const clientId = params.get("client_id") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const scopeRaw = params.get("scope") ?? "";
  const codeChallenge = params.get("code_challenge") ?? "";
  const codeChallengeMethod = params.get("code_challenge_method") ?? "";
  const state = params.get("state") ?? undefined;

  if (responseType !== "code") {
    throw new PostkeyError(400, "UNSUPPORTED_RESPONSE_TYPE", "Only response_type=code is supported");
  }
  if (!clientId || !redirectUri) {
    throw new PostkeyError(400, "INVALID_REQUEST", "client_id and redirect_uri are required");
  }
  if (codeChallengeMethod !== "S256" || !PKCE_S256_CHALLENGE_RE.test(codeChallenge)) {
    throw new PostkeyError(400, "INVALID_PKCE", "PKCE S256 code_challenge must be 43..128 base64url characters");
  }

  // Default to the 6 safe read+propose scopes if an OAuth MCP client omits `scope`;
  // explicit unknown/forbidden scopes remain strictly rejected by validateAndNormalizeScopes.
  const scopes =
    scopeRaw.trim().length > 0
      ? validateAndNormalizeScopes(scopeRaw)
      : [...ALLOWED_AGENT_SCOPES];
  const client = await resolveOAuthClient(env, clientId, fetchImpl, redirectUri);
  if (!client.redirect_uris.includes(redirectUri)) {
    throw new PostkeyError(
      400,
      "INVALID_REDIRECT_URI",
      "redirect_uri does not exactly match registered client metadata"
    );
  }

  const created = await internalPost(env, "links/create", {
    client_id: client.client_id,
    client_name: client.client_name,
    redirect_uri: redirectUri,
    scopes,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    state,
  });
  if (!created.ok) return created;

  const { poll_secret, ...link } = await created.json<LinkSession & { poll_secret: string }>();
  const ttl = Math.max(0, link.expires_at - Math.floor(Date.now() / 1000));
  const headers = {
    "set-cookie": `${pollCookieName(link.consent_id)}=${encodeURIComponent(poll_secret)}; HttpOnly; Secure; SameSite=Lax; Path=/oauth/authorize/poll; Max-Age=${ttl}`,
  };
  const wantsJson = request.headers.get("accept")?.includes("application/json");
  const pollPath = `/oauth/authorize/poll?consent_id=${encodeURIComponent(link.consent_id)}`;
  // On a browser navigation, move to the stable polling URL *before* the
  // first QR is displayed. Reloading or resuming the tab must not submit
  // another authorization request or replace a code the phone just scanned.
  // API clients that render the response body themselves still get the QR.
  if (!wantsJson && request.headers.get("sec-fetch-mode") === "navigate") {
    return new Response(null, {
      status: 303,
      headers: { ...headers, "cache-control": "no-store", location: pollPath },
    });
  }
  const pairing = linkQR(env, url.origin, link);
  if (wantsJson) {
    return json({
      status: "PENDING_PHONE_APPROVAL",
      consent_id: link.consent_id,
      verification_code: link.verification_code,
      poll_secret,
      pairing,
      client_name: link.client_name,
      redirect_host: new URL(link.redirect_uri).host,
      scopes: link.scopes,
      expires_at: link.expires_at,
      poll_url: url.origin + pollPath,
    }, 202, headers);
  }
  return html(renderLink(link, pairing), 200, headers);
}

function renderLink(link: LinkSession, pairing: ReturnType<typeof linkQR>, paused = false): string {
  return linkPage(
    appIdentity(link.client_id, link.client_name, link.redirect_uri),
    link.consent_id, link.verification_code, link.scopes, JSON.stringify(pairing), link.expires_at, paused
  );
}

// Each QR gets its own browser session. Preserve the original cookie for
// in-flight con_ requests created before per-wallet routing was enabled.
function pollCookieName(consentId: string): string {
  return consentId.startsWith("lnk_") ? `postkey_consent_poll_${consentId}` : "postkey_consent_poll";
}

function extractPollSecret(request: Request, consentId: string): string {
  const headerSecret = (request.headers.get("x-postkey-consent-poll") ?? "").trim();
  if (headerSecret) return headerSecret;
  const cookieName = pollCookieName(consentId);
  const cookieHeader = request.headers.get("cookie") ?? "";
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === cookieName && rest.length > 0) {
      try {
        return decodeURIComponent(rest.join("="));
      } catch {
        return "";
      }
    }
  }
  return "";
}

/**
 * Polling endpoint for `/oauth/authorize` waiting screen.
 * Bound to the initiating session via HttpOnly cookie / `X-Postkey-Consent-Poll` secret,
 * and claims the single-use authorization code ATOMICALLY inside `WalletCoordinatorDO` SQLite
 * (NEVER reading plaintext codes from eventually-consistent `OAUTH_KV`!).
 */
export async function handleOAuthAuthorizePoll(request: Request, env: Env): Promise<Response> {
  return browserAuthorization(request, () => poll(request, env));
}

async function poll(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const consentId = url.searchParams.get("consent_id") ?? "";
  if (!consentId) {
    throw new PostkeyError(400, "INVALID_REQUEST", "consent_id is required");
  }
  const pollSecret = extractPollSecret(request, consentId);
  if (!pollSecret) {
    throw new PostkeyError(
      401,
      "POLL_AUTH_REQUIRED",
      "Missing session poll cookie or X-Postkey-Consent-Poll header"
    );
  }

  const proof = {
    consent_id: consentId,
    poll_secret_hash: bytesToHex(sha256(utf8ToBytes(pollSecret))),
  };
  const wantsJson = request.headers.get("accept")?.includes("application/json");
  const paused = url.searchParams.get("paused") === "1";
  let wallet = env;
  let expiresAt: number | undefined;
  if (consentId.startsWith("lnk_")) {
    // Only the session's own authenticated lookup can select the wallet.
    const lookup = await internalPost(env, "links/lookup", proof);
    if (!lookup.ok) return lookup;
    const link = await lookup.json<LinkSession>();
    expiresAt = link.expires_at;
    if (!link.wallet_route || !link.ready) {
      if (wantsJson) {
        return json({ consent_id: consentId, status: "PENDING", verification_code: link.verification_code }, 202);
      }
      // Remove the QR immediately when a phone claims it, even while the
      // wallet coordinator is still preparing the request.
      if (!link.wallet_route) return html(renderLink(link, linkQR(env, url.origin, link), paused));
      return html(pendingPage(
        appIdentity(link.client_id, link.client_name, link.redirect_uri),
        consentId, link.verification_code, link.scopes, paused, true, expiresAt
      ));
    }
    wallet = withWallet(env, link.wallet_route);
  }

  const stub = getCoordinatorStub(wallet);
  const resp = await stub.fetch("http://do/internal/oauth/consents/claim", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(proof),
  });
  if (!resp.ok) return resp;

  const claim = (await resp.json()) as {
    consent_id: string;
    status: string;
    code?: string;
    client_id?: string;
    client_name?: string;
    scopes?: AgentScope[];
    verification_code?: string;
    redirect_uri: string;
    state: string | null;
  };

  if (claim.status === "PENDING") {
    if (wantsJson) {
      return json(
        {
          consent_id: consentId,
          status: "PENDING",
          ...(claim.verification_code ? { verification_code: claim.verification_code } : {}),
        },
        202
      );
    }
    return html(pendingPage(
      appIdentity(claim.client_id, claim.client_name ?? "", claim.redirect_uri),
      consentId, claim.verification_code ?? "—", claim.scopes ?? [], paused, false, expiresAt
    ));
  }
  if (claim.status === "DENIED" || claim.status === "EXPIRED") {
    const redirect = new URL(claim.redirect_uri);
    redirect.searchParams.set("error", "access_denied");
    if (claim.state) redirect.searchParams.set("state", claim.state);
    if (wantsJson) {
      return json({ status: claim.status, redirect_url: redirect.toString() }, 403);
    }
    return Response.redirect(redirect.toString(), 302);
  }
  if (claim.status === "APPROVED" && claim.code) {
    const redirect = new URL(claim.redirect_uri);
    redirect.searchParams.set("code", claim.code);
    if (claim.state) redirect.searchParams.set("state", claim.state);

    if (wantsJson) {
      return json({
        status: "APPROVED",
        code: claim.code,
        state: claim.state,
        redirect_url: redirect.toString(),
      });
    }
    return Response.redirect(redirect.toString(), 302);
  }

  if (wantsJson) {
    return json({ consent_id: consentId, status: claim.status }, 409);
  }
  return html(resultPage("Request complete", "You can close this page and return to your app."));
}

function extractBasicAuthClientId(request: Request): string {
  const auth = request.headers.get("authorization") ?? "";
  const m = auth.match(/^Basic\s+([A-Za-z0-9+/=]+)$/i);
  if (!m || !m[1]) return "";
  try {
    const decoded = atob(m[1]);
    const sep = decoded.indexOf(":");
    const raw = sep >= 0 ? decoded.slice(0, sep) : decoded;
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  } catch {
    return "";
  }
}

function oauthTokenError(
  error:
    | "invalid_request"
    | "invalid_client"
    | "invalid_grant"
    | "unauthorized_client"
    | "unsupported_grant_type"
    | "invalid_scope"
    | "access_denied",
  description: string,
  status = 400
): Response {
  return json({ error, error_description: description }, status);
}

async function normalizeTokenEndpointResponse(resp: Response): Promise<Response> {
  if (resp.ok) return resp;
  try {
    const raw = (await resp.json()) as {
      error?: string | { code?: string; message?: string };
      error_description?: string;
    };
    if (typeof raw.error === "string") {
      return json(raw, resp.status);
    }
    const code = (raw.error?.code ?? "").toUpperCase();
    const msg = raw.error?.message ?? "OAuth token request failed";
    switch (code) {
      case "INVALID_GRANT":
        return oauthTokenError("invalid_grant", msg, 400);
      case "INVALID_CLIENT":
        return oauthTokenError("invalid_client", msg, 401);
      case "UNSUPPORTED_GRANT_TYPE":
        return oauthTokenError("unsupported_grant_type", msg, 400);
      case "INVALID_SCOPE":
        return oauthTokenError("invalid_scope", msg, 400);
      case "WALLET_FROZEN":
        return oauthTokenError("access_denied", msg, 403);
      default:
        return oauthTokenError("invalid_request", msg, 400);
    }
  } catch {
    return oauthTokenError("invalid_request", "OAuth token request failed", 400);
  }
}

export async function handleOAuthToken(request: Request, env: Env): Promise<Response> {
  const contentType = request.headers.get("content-type") ?? "";
  let params: Record<string, string> = {};
  if (contentType.includes("application/json")) {
    try {
      const parsed = (await request.json()) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v === "string") params[k] = v;
        }
      }
    } catch {
      return oauthTokenError("invalid_request", "Malformed JSON body on /oauth/token", 400);
    }
  } else {
    const sp = new URLSearchParams(await request.text());
    for (const [k, v] of sp.entries()) params[k] = v;
  }

  const clientId = params["client_id"] || extractBasicAuthClientId(request);
  const grantType = params["grant_type"] ?? "";

  if (grantType === "authorization_code") {
    const code = params["code"] ?? "";
    const stub = getCoordinatorStub(routeToken(env, code));
    const resp = await stub.fetch("http://do/internal/oauth/token/exchange-code", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        code,
        code_verifier: params["code_verifier"] ?? "",
        client_id: clientId,
        redirect_uri: params["redirect_uri"] ?? "",
      }),
    });
    return normalizeTokenEndpointResponse(resp);
  }

  if (grantType === "refresh_token") {
    const refreshToken = params["refresh_token"] ?? "";
    const stub = getCoordinatorStub(routeToken(env, refreshToken));
    const resp = await stub.fetch("http://do/internal/oauth/token/refresh", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        refresh_token: refreshToken,
        client_id: clientId,
      }),
    });
    return normalizeTokenEndpointResponse(resp);
  }

  return oauthTokenError("unsupported_grant_type", `Unsupported grant_type: ${grantType}`, 400);
}

export async function handleOAuthRevoke(request: Request, env: Env): Promise<Response> {
  const contentType = request.headers.get("content-type") ?? "";
  let token = "";
  if (contentType.includes("application/json")) {
    try {
      const body = (await request.json()) as { token?: string };
      token = typeof body?.token === "string" ? body.token : "";
    } catch {
      throw new PostkeyError(400, "INVALID_REQUEST", "Malformed JSON body on /oauth/revoke");
    }
  } else {
    const sp = new URLSearchParams(await request.text());
    token = sp.get("token") ?? "";
  }

  if (!token) {
    return json({ revoked: false });
  }

  const tokenHash = bytesToHex(sha256(utf8ToBytes(token)));
  const stub = getCoordinatorStub(routeToken(env, token));
  return stub.fetch("http://do/internal/oauth/token/revoke", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token_hash: tokenHash, actor: "oauth:revoke" }),
  });
}
