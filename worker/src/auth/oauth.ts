import { bytesToHex, sha256, utf8ToBytes } from "../crypto/encoding.js";
import { getCoordinatorStub } from "../do/coordinator.js";
import { sanitizeUntrustedString } from "../sanitize.js";
import { ALLOWED_AGENT_SCOPES, PostkeyError, type Env } from "../types.js";
import { validateAndNormalizeScopes } from "./scopes.js";

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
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
    resource_documentation: "https://github.com/postkey/postkey",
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

async function resolveOAuthClient(
  env: Env,
  clientId: string,
  fetchImpl: typeof fetch = fetch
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
  };
  if (existing.found && existing.client_id && existing.redirect_uris) {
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

    const resp = await fetchImpl(clientId, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "error", // Never follow redirects to internal hosts!
      signal: AbortSignal.timeout(3000),
    });
    if (!resp.ok) {
      throw new PostkeyError(400, "INVALID_CLIENT", `CIMD metadata fetch failed (${resp.status})`);
    }
    const text = await resp.text();
    if (text.length > 16_384) {
      throw new PostkeyError(400, "INVALID_CLIENT", "CIMD metadata document exceeds 16 KB limit");
    }
    const doc = JSON.parse(text) as {
      client_id?: string;
      client_name?: string;
      redirect_uris?: unknown;
    };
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

/**
 * Owner-Authenticated OAuth 2.1 `/oauth/authorize`:
 * NEVER auto-approves or issues an authorization code without authenticated owner phone consent!
 * Creates a pending consent in DO (with PKCE S256 + strict scope validation) and returns a
 * waiting page / pending consent handle until the paired phone approves via `/v1/device/oauth/consents/:id/decision`.
 */
export async function handleOAuthAuthorize(
  request: Request,
  env: Env,
  fetchImpl: typeof fetch = fetch
): Promise<Response> {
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
  if (codeChallengeMethod !== "S256" || codeChallenge.length < 43) {
    throw new PostkeyError(400, "INVALID_PKCE", "PKCE S256 code_challenge is mandatory");
  }

  const scopes = validateAndNormalizeScopes(scopeRaw);
  const client = await resolveOAuthClient(env, clientId, fetchImpl);
  if (!client.redirect_uris.includes(redirectUri)) {
    throw new PostkeyError(
      400,
      "INVALID_REDIRECT_URI",
      "redirect_uri does not exactly match registered client metadata"
    );
  }

  const stub = getCoordinatorStub(env);
  const createResp = await stub.fetch("http://do/internal/oauth/consents", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_id: client.client_id,
      client_name: client.client_name,
      redirect_uri: redirectUri,
      scopes,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      state,
    }),
  });
  if (!createResp.ok) return createResp;

  const consent = (await createResp.json()) as {
    consent_id: string;
    verification_code: string;
    poll_secret: string;
    status: string;
    expires_at: number;
    expires_in: number;
  };

  const pollCookie = `postkey_consent_poll=${encodeURIComponent(consent.poll_secret)}; HttpOnly; Secure; SameSite=Lax; Path=/oauth/authorize/poll; Max-Age=${consent.expires_in}`;

  const accept = request.headers.get("accept") ?? "";
  if (accept.includes("application/json")) {
    return new Response(
      JSON.stringify({
        status: "PENDING_PHONE_APPROVAL",
        consent_id: consent.consent_id,
        verification_code: consent.verification_code,
        poll_secret: consent.poll_secret,
        client_name: client.client_name,
        redirect_host: new URL(redirectUri).host,
        scopes,
        expires_at: consent.expires_at,
        poll_url: `${url.origin}/oauth/authorize/poll?consent_id=${encodeURIComponent(consent.consent_id)}`,
      }),
      {
        status: 202,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
          "set-cookie": pollCookie,
        },
      }
    );
  }

  // Safe HTML waiting page — zero auto-approve buttons, zero inline secrets, waits strictly for phone approval!
  const esc = (s: string) =>
    s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'">
<title>Postkey — Approve Agent Access on Your Phone</title>
<style>body{font-family:system-ui,sans-serif;max-width:480px;margin:48px auto;padding:0 16px;color:#111} .box{border:1px solid #ddd;border-radius:12px;padding:20px} .code{font-family:monospace;font-size:20px;font-weight:700;padding:10px;background:#f5f5f5;border-radius:8px;display:inline-block} ul{padding-left:20px}</style>
</head>
<body>
<div class="box">
  <h2>Approve Agent Access on Your Phone</h2>
  <p>Open the <strong>Postkey</strong> mobile app on your paired phone to review and approve or deny this OAuth authorization request.</p>
  <p><strong>Client:</strong> ${esc(client.client_name)}<br>
     <strong>Redirect host:</strong> ${esc(new URL(redirectUri).host)}</p>
  <p><strong>Requested scopes:</strong></p>
  <ul>${scopes.map((s) => `<li><code>${esc(s)}</code></li>`).join("")}</ul>
  <p><strong>Request code:</strong> <span class="code">${esc(consent.verification_code)}</span></p>
  <p><a href="/oauth/authorize/poll?consent_id=${encodeURIComponent(consent.consent_id)}">Check phone approval status &amp; continue</a></p>
</div>
</body>
</html>`;

  return new Response(html, {
    status: 202,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "set-cookie": pollCookie,
    },
  });
}

function extractPollSecret(request: Request): string {
  const headerSecret = (request.headers.get("x-postkey-consent-poll") ?? "").trim();
  if (headerSecret) return headerSecret;
  const cookieHeader = request.headers.get("cookie") ?? "";
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === "postkey_consent_poll" && rest.length > 0) {
      return decodeURIComponent(rest.join("="));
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
  const url = new URL(request.url);
  const consentId = url.searchParams.get("consent_id") ?? "";
  if (!consentId) {
    throw new PostkeyError(400, "INVALID_REQUEST", "consent_id is required");
  }
  const pollSecret = extractPollSecret(request);
  if (!pollSecret) {
    throw new PostkeyError(
      401,
      "POLL_AUTH_REQUIRED",
      "Missing session poll cookie or X-Postkey-Consent-Poll header"
    );
  }

  const stub = getCoordinatorStub(env);
  const resp = await stub.fetch("http://do/internal/oauth/consents/claim", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      consent_id: consentId,
      poll_secret_hash: bytesToHex(sha256(utf8ToBytes(pollSecret))),
    }),
  });
  if (!resp.ok) return resp;

  const claim = (await resp.json()) as {
    consent_id: string;
    status: string;
    code?: string;
    redirect_uri: string;
    state: string | null;
  };

  if (claim.status === "PENDING") {
    return json({ consent_id: consentId, status: "PENDING" }, 202);
  }
  if (claim.status === "DENIED" || claim.status === "EXPIRED") {
    const redirect = new URL(claim.redirect_uri);
    redirect.searchParams.set("error", "access_denied");
    if (claim.state) redirect.searchParams.set("state", claim.state);
    if ((request.headers.get("accept") ?? "").includes("application/json")) {
      return json({ status: claim.status, redirect_url: redirect.toString() }, 403);
    }
    return Response.redirect(redirect.toString(), 302);
  }
  if (claim.status === "APPROVED" && claim.code) {
    const redirect = new URL(claim.redirect_uri);
    redirect.searchParams.set("code", claim.code);
    if (claim.state) redirect.searchParams.set("state", claim.state);

    if ((request.headers.get("accept") ?? "").includes("application/json")) {
      return json({
        status: "APPROVED",
        code: claim.code,
        state: claim.state,
        redirect_url: redirect.toString(),
      });
    }
    return Response.redirect(redirect.toString(), 302);
  }

  return json({ consent_id: consentId, status: claim.status }, 409);
}

export async function handleOAuthToken(request: Request, env: Env): Promise<Response> {
  const contentType = request.headers.get("content-type") ?? "";
  let params: Record<string, string> = {};
  if (contentType.includes("application/json")) {
    params = (await request.json()) as Record<string, string>;
  } else {
    const sp = new URLSearchParams(await request.text());
    for (const [k, v] of sp.entries()) params[k] = v;
  }

  const grantType = params["grant_type"] ?? "";
  const stub = getCoordinatorStub(env);

  if (grantType === "authorization_code") {
    return stub.fetch("http://do/internal/oauth/token/exchange-code", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        code: params["code"] ?? "",
        code_verifier: params["code_verifier"] ?? "",
        client_id: params["client_id"] ?? "",
        redirect_uri: params["redirect_uri"] ?? "",
      }),
    });
  }

  if (grantType === "refresh_token") {
    return stub.fetch("http://do/internal/oauth/token/refresh", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        refresh_token: params["refresh_token"] ?? "",
        client_id: params["client_id"] ?? "",
      }),
    });
  }

  throw new PostkeyError(400, "UNSUPPORTED_GRANT_TYPE", `Unsupported grant_type: ${grantType}`);
}

export async function handleOAuthRevoke(request: Request, env: Env): Promise<Response> {
  const contentType = request.headers.get("content-type") ?? "";
  let token = "";
  if (contentType.includes("application/json")) {
    const body = (await request.json()) as { token?: string };
    token = body.token ?? "";
  } else {
    const sp = new URLSearchParams(await request.text());
    token = sp.get("token") ?? "";
  }

  if (!token) {
    return json({ revoked: false });
  }

  const tokenHash = bytesToHex(sha256(utf8ToBytes(token)));
  const stub = getCoordinatorStub(env);
  return stub.fetch("http://do/internal/oauth/token/revoke", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token_hash: tokenHash, actor: "oauth:revoke" }),
  });
}
