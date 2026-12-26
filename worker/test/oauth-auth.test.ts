import { describe, expect, it } from "vitest";
import { env as baseEnv, runInDurableObject } from "cloudflare:test";
import { bytesToBase64Url, sha256, utf8ToBytes } from "../src/crypto/encoding.js";
import { linkPage, pendingPage } from "../src/auth/authorization-page.js";
import { handleOAuthAuthorize, isSafeCimdUrl } from "../src/auth/oauth.js";
import { getCoordinatorStub } from "../src/do/coordinator.js";
import { ALLOWED_AGENT_SCOPES, type Env } from "../src/types.js";
import {
  createTestDevice,
  createTestWorkerEnv,
  mintStaticToken,
  pairTestDevice,
  signedDeviceFetch,
  type TestDevice,
  workerFetch,
} from "./helpers.js";

interface PendingLink {
  consent_id: string;
  verification_code: string;
  poll_secret: string;
  pairing: { pairing_nonce: string; mac_key: string };
  client_name: string;
  scopes: string[];
}

async function readPendingLink(response: Response): Promise<PendingLink> {
  expect(response.status).toBe(202);
  const link = await response.json<PendingLink>();
  expect(link.consent_id).toMatch(/^lnk_[0-9a-f]{32}$/);
  expect(link.verification_code).toMatch(/^\d{6}$/);
  expect(link.poll_secret).toMatch(/^pkp_/);
  expect(link.pairing.pairing_nonce).toBe(link.consent_id);
  expect(link.pairing.mac_key).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(link).not.toHaveProperty("code");
  expect(response.headers.get("set-cookie")).toContain(
    `postkey_consent_poll_${link.consent_id}=${encodeURIComponent(link.poll_secret)}; HttpOnly; Secure; SameSite=Lax`
  );
  return link;
}

async function scanLink(env: Env, device: TestDevice, link: PendingLink): Promise<void> {
  const { pairing_nonce, mac_key } = link.pairing;
  const attached = await signedDeviceFetch(env, device, "POST", "/v1/device/links", { pairing_nonce, mac_key });
  expect(attached.ok).toBe(true);
}

describe("OAuth 2.1 + PKCE, Phone-Approved /authorize, Scopes, Synchronous Revocation & Freeze, WS Tickets", () => {
  it("publishes compliant RFC 9728 / RFC 8414 metadata with ONLY the 6 allowed scopes", async () => {
    const { env } = createTestWorkerEnv(baseEnv as Env);

    const prmResp = await workerFetch(env, "/.well-known/oauth-protected-resource");
    expect(prmResp.status).toBe(200);
    expect(prmResp.headers.get("access-control-allow-origin")).toBe("*");
    const prm = (await prmResp.json()) as {
      scopes_supported: string[];
      resource: string;
      resource_documentation: string;
    };
    expect(prm.scopes_supported).toEqual([...ALLOWED_AGENT_SCOPES]);
    expect(prm.resource).toBe("https://postkey.test/mcp");
    expect(prm.resource_documentation).toBe("https://github.com/Tarang/postkey");

    // RFC 9728 path-scoped discovery (/.well-known/oauth-protected-resource/mcp) & openid-configuration alias
    const prmScopedResp = await workerFetch(env, "/.well-known/oauth-protected-resource/mcp");
    expect(prmScopedResp.status).toBe(200);
    expect(prmScopedResp.headers.get("access-control-allow-origin")).toBe("*");
    expect(((await prmScopedResp.json()) as { resource: string }).resource).toBe(
      "https://postkey.test/mcp"
    );
    const oidcResp = await workerFetch(env, "/.well-known/openid-configuration");
    expect(oidcResp.status).toBe(200);

    const asResp = await workerFetch(env, "/.well-known/oauth-authorization-server");
    expect(asResp.status).toBe(200);
    const asMeta = (await asResp.json()) as {
      scopes_supported: string[];
      code_challenge_methods_supported: string[];
      client_id_metadata_document_supported: boolean;
      registration_endpoint?: string;
    };
    expect(asMeta.scopes_supported).toEqual([...ALLOWED_AGENT_SCOPES]);
    expect(asMeta.code_challenge_methods_supported).toEqual(["S256"]);
    expect(asMeta.client_id_metadata_document_supported).toBe(true);
    expect(asMeta.registration_endpoint).toBeUndefined(); // DCR disabled by default!
  });

  it("enforces DCR toggle & rate limit and blocks CIMD SSRF URLs", async () => {
    // DCR disabled by default
    const { env: disabledEnv } = createTestWorkerEnv(baseEnv as Env, { DCR_ENABLED: "false" });
    const dcrBlocked = await workerFetch(disabledEnv, "/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Rogue Client",
        redirect_uris: ["https://client.example/cb"],
      }),
    });
    expect(dcrBlocked.status).toBe(403);

    // DCR enabled -> enforces redirect URI validation & 5/hour rate limit
    const { env: enabledEnv } = createTestWorkerEnv(baseEnv as Env, { DCR_ENABLED: "true" });
    const badRedirect = await workerFetch(enabledEnv, "/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "XSS Client",
        redirect_uris: ["javascript:alert(1)"],
      }),
    });
    expect(badRedirect.status).toBe(400);

    for (let i = 0; i < 5; i++) {
      const ok = await workerFetch(enabledEnv, "/oauth/register", {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.10" },
        body: JSON.stringify({
          client_name: `Client ${i}`,
          redirect_uris: ["https://app.example.com/callback"],
        }),
      });
      expect(ok.status).toBe(201);
    }
    const rateLimited = await workerFetch(enabledEnv, "/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.10" },
      body: JSON.stringify({
        client_name: "Client 6",
        redirect_uris: ["https://app.example.com/callback"],
      }),
    });
    expect(rateLimited.status).toBe(429);

    // CIMD SSRF guard
    expect(isSafeCimdUrl("https://app.example.com/.well-known/oauth-client.json")).toBe(true);
    expect(isSafeCimdUrl("http://app.example.com/client.json")).toBe(false);
    expect(isSafeCimdUrl("https://localhost/client.json")).toBe(false);
    expect(isSafeCimdUrl("https://127.0.0.1/client.json")).toBe(false);
    expect(isSafeCimdUrl("https://169.254.169.254/latest/meta-data")).toBe(false);
    expect(isSafeCimdUrl("https://metadata.google.internal/computeMetadata/v1")).toBe(false);
  });

  it("blocks forbidden signing/approve/policy/register/vault scopes across all token/OAuth paths", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env, { DCR_ENABLED: "true" });
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);

    const forbidden = [
      "wallet:sign",
      "approval:approve",
      "policy:write",
      "device:register",
      "vault:export",
      "admin",
      "*",
    ];

    for (const scope of forbidden) {
      const resp = await signedDeviceFetch(env, device, "POST", "/v1/device/tokens", {
        name: "Evil Token",
        scopes: [scope],
      });
      expect(resp.status).toBe(400);
    }
  });

  it("requires phone cryptographic approval on /oauth/authorize (never open unauthenticated /authorize!) and enforces PKCE S256", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env, { DCR_ENABLED: "true" });
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);

    // Register a DCR client
    const regResp = await workerFetch(env, "/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Grok Bot",
        redirect_uris: ["https://grok.example.com/oauth/callback"],
      }),
    });
    expect(regResp.status).toBe(201);
    const { client_id } = (await regResp.json()) as { client_id: string };

    const codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_postkey_verifier";
    const codeChallenge = bytesToBase64Url(sha256(utf8ToBytes(codeVerifier)));

    // Even with a paired phone, starting a connection only creates a QR session.
    const authUrl = `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client_id)}&redirect_uri=${encodeURIComponent("https://grok.example.com/oauth/callback")}&scope=${encodeURIComponent("portfolio:read approval:read")}&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256&state=xyz123`;
    const authResp = await workerFetch(env, authUrl, {
      headers: { accept: "application/json" },
    });
    const pending = await readPendingLink(authResp);
    const beforeScan = await signedDeviceFetch(env, device, "GET", "/v1/device/oauth/consents");
    expect(beforeScan.status).toBe(200);
    expect(await beforeScan.json()).toMatchObject({ consents: [] });

    // Unauthenticated poll WITHOUT poll_secret / session cookie MUST FAIL 401 (prevents hijack!)
    const unauthPoll = await workerFetch(
      env,
      `/oauth/authorize/poll?consent_id=${encodeURIComponent(pending.consent_id)}`,
      { headers: { accept: "application/json" } }
    );
    expect(unauthPoll.status).toBe(401);

    // A successful browser poll cannot attach the link to a phone.
    const pollBefore = await workerFetch(
      env,
      `/oauth/authorize/poll?consent_id=${encodeURIComponent(pending.consent_id)}`,
      {
        headers: {
          accept: "application/json",
          "x-postkey-consent-poll": pending.poll_secret,
        },
      }
    );
    expect(pollBefore.status).toBe(202);

    // 2. Scanning from the signed-in phone adds this request to that wallet.
    await scanLink(env, device, pending);
    const listConsents = await signedDeviceFetch(env, device, "GET", "/v1/device/oauth/consents");
    expect(listConsents.status).toBe(200);
    expect(await listConsents.json()).toMatchObject({
      consents: [{ consent_id: pending.consent_id, verification_code: pending.verification_code }],
    });

    const approveResp = await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/oauth/consents/${pending.consent_id}/decision`,
      { decision: "approve" }
    );
    expect(approveResp.status).toBe(200);

    // 3. Poll with wrong poll_secret MUST FAIL 401 even after approval!
    const wrongSecretPoll = await workerFetch(
      env,
      `/oauth/authorize/poll?consent_id=${encodeURIComponent(pending.consent_id)}`,
      {
        headers: {
          accept: "application/json",
          "x-postkey-consent-poll": "pkp_wrong_secret_0000000000000000000",
        },
      }
    );
    expect(wrongSecretPoll.status).toBe(401);

    // Poll with valid poll_secret atomically claims single-use auth code from DO SQLite!
    const pollAfter = await workerFetch(
      env,
      `/oauth/authorize/poll?consent_id=${encodeURIComponent(pending.consent_id)}`,
      {
        headers: {
          accept: "application/json",
          "x-postkey-consent-poll": pending.poll_secret,
        },
      }
    );
    expect(pollAfter.status).toBe(200);
    const approved = (await pollAfter.json()) as { code: string; state: string };
    expect(approved.state).toBe("xyz123");

    // Second poll attempt MUST FAIL 410 (atomic single-use claim in DO SQLite, zero double-read!)
    const doublePoll = await workerFetch(
      env,
      `/oauth/authorize/poll?consent_id=${encodeURIComponent(pending.consent_id)}`,
      {
        headers: {
          accept: "application/json",
          "x-postkey-consent-poll": pending.poll_secret,
        },
      }
    );
    expect(doublePoll.status).toBe(410);

    // 4. Wrong PKCE code_verifier MUST be rejected!
    const badPkce = await workerFetch(env, "/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: approved.code,
        code_verifier: "wrong_verifier_0000000000000000000000000000000000000",
        client_id,
        redirect_uri: "https://grok.example.com/oauth/callback",
      }).toString(),
    });
    expect(badPkce.status).toBe(400);

    // 5. Correct PKCE code_verifier succeeds
    const tokenResp = await workerFetch(env, "/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: approved.code,
        code_verifier: codeVerifier,
        client_id,
        redirect_uri: "https://grok.example.com/oauth/callback",
      }).toString(),
    });
    expect(tokenResp.status).toBe(200);
    const tokens = (await tokenResp.json()) as {
      access_token: string;
      refresh_token: string;
      scope: string;
    };
    expect(tokens.scope).toBe("portfolio:read approval:read");

    // Reusing auth code MUST fail!
    const replayCode = await workerFetch(env, "/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: approved.code,
        code_verifier: codeVerifier,
        client_id,
        redirect_uri: "https://grok.example.com/oauth/callback",
      }).toString(),
    });
    expect(replayCode.status).toBe(400);

    // Access token works for portfolio:read, but is DENIED (403) for quote:create!
    const portResp = await workerFetch(env, "/v1/portfolio?chain=base-sepolia", {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(portResp.status).toBe(200);

    const noQuoteScope = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokens.access_token}`,
        "content-type": "application/json",
        "idempotency-key": "k1",
      },
      body: JSON.stringify({
        action: "transfer",
        chain: "base-sepolia",
        token: "USDC",
        recipient: "0x3333333333333333333333333333333333333333",
        amount: "1.00",
      }),
    });
    expect(noQuoteScope.status).toBe(403);
  });

  it("enforces synchronous revocation and coordinator freeze immediately on every read/write (bypassing KV lag)", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token, token_id } = await mintStaticToken(env, device);

    // Coordinator Freeze immediately blocks quote creation with 403 WALLET_FROZEN
    const freezeResp = await signedDeviceFetch(env, device, "POST", "/v1/device/freeze", {
      frozen: true,
      reason: "Suspicious agent activity",
    });
    expect(freezeResp.status).toBe(200);

    const blockedQuote = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "frozen-q",
      },
      body: JSON.stringify({
        action: "transfer",
        chain: "base-sepolia",
        token: "USDC",
        recipient: "0x3333333333333333333333333333333333333333",
        amount: "10.00",
      }),
    });
    expect(blockedQuote.status).toBe(403);
    expect(((await blockedQuote.json()) as { error: { code: string } }).error.code).toBe(
      "WALLET_FROZEN"
    );

    // Portfolio read reflects live frozen=true synchronously
    const frozenPort = (await (
      await workerFetch(env, "/v1/portfolio?chain=base-sepolia", {
        headers: { authorization: `Bearer ${token}` },
      })
    ).json()) as { frozen: boolean };
    expect(frozenPort.frozen).toBe(true);

    // Unfreeze restores quote creation
    await signedDeviceFetch(env, device, "POST", "/v1/device/freeze", { frozen: false });

    // Revoke token synchronously -> IMMEDIATELY fails every read and write with 401 TOKEN_REVOKED!
    const revokeResp = await signedDeviceFetch(
      env,
      device,
      "DELETE",
      `/v1/device/tokens/${token_id}`
    );
    expect(revokeResp.status).toBe(200);

    const afterRevoke = await workerFetch(env, "/v1/portfolio?chain=base-sepolia", {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(afterRevoke.status).toBe(401);
    expect(afterRevoke.headers.get("www-authenticate")).toContain("oauth-protected-resource");
    expect(((await afterRevoke.json()) as { error: { code: string } }).error.code).toBe(
      "TOKEN_REVOKED"
    );
  });

  it("enforces single-use WS ticket auth and strictly forbids bearer tokens in WebSocket query params", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token, token_id } = await mintStaticToken(env, device);

    // Bearer in query MUST be rejected with 401 BEARER_IN_QUERY_FORBIDDEN
    const badWs = await workerFetch(env, `/v1/ws?token=${encodeURIComponent(token)}`, {
      headers: { upgrade: "websocket" },
    });
    expect(badWs.status).toBe(401);
    expect(((await badWs.json()) as { error: { code: string } }).error.code).toBe(
      "BEARER_IN_QUERY_FORBIDDEN"
    );

    // Issue two WS tickets before revocation: one upgrades immediately, one attempts upgrade post-revocation
    const ticketResp1 = await workerFetch(env, "/v1/ws/ticket", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(ticketResp1.status).toBe(201);
    const { ticket: ticket1 } = (await ticketResp1.json()) as { ticket: string };

    const ticketResp2 = await workerFetch(env, "/v1/ws/ticket", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(ticketResp2.status).toBe(201);
    const { ticket: ticket2 } = (await ticketResp2.json()) as { ticket: string };

    // First upgrade succeeds (101)
    const wsResp = await workerFetch(env, `/v1/ws?ticket=${encodeURIComponent(ticket1)}`, {
      headers: { upgrade: "websocket" },
    });
    expect(wsResp.status).toBe(101);
    const ws = wsResp.webSocket!;
    let closedEventCode: number | null = null;
    const closedPromise = new Promise<void>((resolve) => {
      ws.addEventListener("close", (ev) => {
        closedEventCode = ev.code;
        resolve();
      });
    });
    ws.accept();

    // Reusing the SAME single-use ticket MUST fail 401 INVALID_WS_TICKET!
    const reuseResp = await workerFetch(env, `/v1/ws?ticket=${encodeURIComponent(ticket1)}`, {
      headers: { upgrade: "websocket" },
    });
    expect(reuseResp.status).toBe(401);

    // Revoking token IMMEDIATELY closes active agent WebSocket AND invalidates ticket2 on upgrade!
    await signedDeviceFetch(env, device, "DELETE", `/v1/device/tokens/${token_id}`);
    await closedPromise;
    expect(closedEventCode).toBe(4001);

    const postRevokeUpgrade = await workerFetch(
      env,
      `/v1/ws?ticket=${encodeURIComponent(ticket2)}`,
      { headers: { upgrade: "websocket" } }
    );
    expect(postRevokeUpgrade.status).toBe(401);
  });

  it("blocks muted agents from minting or upgrading WS tickets and scrubs auth_code_pickup on expiry/consume", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env, { DCR_ENABLED: "true" });
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const agent = await mintStaticToken(env, device, undefined, "Muted Candidate");

    // Pre-mint a WS ticket before muting
    const preMuteTicketResp = await workerFetch(env, "/v1/ws/ticket", {
      method: "POST",
      headers: { authorization: `Bearer ${agent.token}`, "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(preMuteTicketResp.status).toBe(201);
    const { ticket: preMuteTicket } = (await preMuteTicketResp.json()) as { ticket: string };

    // Mute the agent
    const muteResp = await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/agents/${encodeURIComponent(agent.client_id)}/mute`,
      { muted: true }
    );
    expect(muteResp.status).toBe(200);

    // Muted agent CANNOT mint a new WS ticket (403 AGENT_MUTED)
    const blockedTicket = await workerFetch(env, "/v1/ws/ticket", {
      method: "POST",
      headers: { authorization: `Bearer ${agent.token}`, "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(blockedTicket.status).toBe(403);
    expect(((await blockedTicket.json()) as { error: { code: string } }).error.code).toBe(
      "AGENT_MUTED"
    );

    // Muted agent CANNOT upgrade a pre-existing WS ticket (401)
    const blockedUpgrade = await workerFetch(
      env,
      `/v1/ws?ticket=${encodeURIComponent(preMuteTicket)}`,
      { headers: { upgrade: "websocket" } }
    );
    expect(blockedUpgrade.status).toBe(401);

    // Verify alarm() scrubs auth_code_pickup on expired APPROVED consents!
    const regResp = await workerFetch(env, "/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Expiry Check Client",
        redirect_uris: ["https://expiry.example.com/cb"],
      }),
    });
    const { client_id } = (await regResp.json()) as { client_id: string };
    const codeChallenge = bytesToBase64Url(sha256(utf8ToBytes("verifier_for_expiry_scrub_test_1234567890123")));
    const authResp = await workerFetch(
      env,
      `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client_id)}&redirect_uri=${encodeURIComponent("https://expiry.example.com/cb")}&scope=portfolio:read&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256`,
      { headers: { accept: "application/json" } }
    );
    const pending = await readPendingLink(authResp);
    await scanLink(env, device, pending);
    const decision = await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/oauth/consents/${pending.consent_id}/decision`,
      { decision: "approve" }
    );
    expect(decision.status).toBe(200);

    const stub = getCoordinatorStub(env);
    await runInDurableObject(stub, async (_instance, state) => {
      const before = state.storage.sql
        .exec<{ auth_code_pickup: string | null }>(
          "SELECT auth_code_pickup FROM oauth_consents WHERE consent_id = ?",
          pending.consent_id
        )
        .toArray()[0];
      expect(before?.auth_code_pickup).toMatch(/^pkc_/);
      state.storage.sql.exec(
        "UPDATE oauth_consents SET expires_at = ? WHERE consent_id = ?",
        Math.floor(Date.now() / 1000) - 5,
        pending.consent_id
      );
    });
    await stub.fetch("http://do/internal/alarm/run", { method: "POST" });

    await runInDurableObject(stub, async (_instance, state) => {
      const after = state.storage.sql
        .exec<{ status: string; auth_code_pickup: string | null }>(
          "SELECT status, auth_code_pickup FROM oauth_consents WHERE consent_id = ?",
          pending.consent_id
        )
        .toArray()[0];
      expect(after?.status).toBe("EXPIRED");
      expect(after?.auth_code_pickup).toBeNull();
    });
  });

  it("keeps the registered Cursor identity and return address visible throughout setup and review", () => {
    const app = { clientName: "Cursor", redirectHost: "callback.example.com" };
    const setup = linkPage(app, "consent-test", "012345", ["portfolio:read"], "{}", 1_800_000_000);
    const review = pendingPage(app, "consent-test", "012345", ["portfolio:read"]);
    for (const page of [setup, review]) {
      expect(page).toContain("<bdi>Cursor</bdi>");
      expect(page).toContain('Returns to <bdi dir="ltr">callback.example.com</bdi>');
      expect(page).not.toContain("Grok Bot");
      expect(page).toContain("recognize the return address");
    }
    const other = linkPage({ ...app, clientName: "Cursor & co." }, "consent-test", "012345", [], "{}", 1_800_000_000);
    expect(other).toContain("<bdi>Cursor &amp; co.</bdi>");
    expect(other).not.toContain("Grok Bot");
  });

  it("uses redirect: 'manual' on CIMD fetch, fails closed on 3xx redirects, and handles unpaired/paired CIMD /oauth/authorize cleanly", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const cimdUrl = "https://grok-bot.example.com/.well-known/oauth-client.json";
    const redirectUri = "https://grok-bot.example.com/oauth/callback";
    const codeChallenge = bytesToBase64Url(sha256(utf8ToBytes("cimd_verifier_0123456789abcdefghijklmnopqrstuvwxyz")));

    // 1. CIMD returning 302 redirect MUST use redirect: "manual" (never "error") and fail closed with 400 INVALID_CLIENT!
    let capturedRedirect: string | undefined;
    const redirectMockFetch: typeof fetch = async (_input, init) => {
      capturedRedirect = init?.redirect;
      return new Response(null, {
        status: 302,
        headers: { location: "http://169.254.169.254/latest/meta-data" },
      });
    };
    const redirectReq = new Request(
      `https://postkey.test/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdUrl)}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=portfolio:read&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256`
    );
    await expect(handleOAuthAuthorize(redirectReq, env, redirectMockFetch)).rejects.toThrow(
      /must not redirect/i
    );
    expect(capturedRedirect).toBe("manual");

    // 2. A valid client gets a private QR even when the server has no phones yet.
    const validCimdFetch: typeof fetch = async (_input, init) => {
      capturedRedirect = init?.redirect;
      return new Response(
        JSON.stringify({
          client_id: cimdUrl,
          client_name: "Grok Bot",
          redirect_uris: [redirectUri],
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };
    // Ensure fresh unpaired DO state (no active devices)
    const stub = getCoordinatorStub(env);
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec("DELETE FROM devices");
      state.storage.sql.exec("DELETE FROM oauth_clients WHERE client_id = ?", cimdUrl);
    });

    const unpairedHtmlReq = new Request(
      `https://postkey.test/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdUrl)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256`,
      { headers: { accept: "text/html" } }
    );
    const unpairedHtmlResp = await handleOAuthAuthorize(unpairedHtmlReq, env, validCimdFetch);
    expect(capturedRedirect).toBe("manual");
    expect(unpairedHtmlResp.status).toBe(200);
    const unpairedHtml = await unpairedHtmlResp.text();
    expect(unpairedHtml).toContain('class="qr"');
    expect(unpairedHtml).toMatch(/<code>\d{6}<\/code>/);
    expect(unpairedHtml).toContain("Grok Bot");
    expect(unpairedHtml).toContain("grok-bot.example.com");
    expect(unpairedHtml).not.toMatch(/pnpm|<script|pkp_/);
    const cookie = unpairedHtmlResp.headers.get("set-cookie")!;
    expect(cookie).toContain("HttpOnly; Secure; SameSite=Lax");
    const linkId = cookie.match(/^postkey_consent_poll_(lnk_[a-f0-9]{32})=pkp_/)?.[1];
    expect(linkId).toBeTruthy();
    const pollPath = `/oauth/authorize/poll?consent_id=${linkId}`;
    expect(unpairedHtml).toContain(`http-equiv="refresh" content="3;url=${pollPath}"`);

    // Unclaimed sessions render a stable QR on every poll, with the option to pause.
    const browserHeaders = { accept: "text/html", cookie: cookie.split(";")[0]! };
    const next = await workerFetch(env, pollPath, { headers: browserHeaders });
    expect(next.status).toBe(200);
    expect(await next.text()).toBe(unpairedHtml);
    const paused = await workerFetch(env, `${pollPath}&paused=1`, { headers: browserHeaders });
    const manual = await paused.text();
    expect(manual).toContain('class="qr"');
    expect(manual).not.toContain('http-equiv="refresh"');
    expect(manual).toContain(`href="${pollPath}">Resume`);

    // POST state stays server-side. It must never become markup or executable text.
    const form = new URL(unpairedHtmlReq.url).searchParams;
    const state = 'a&b"><script>';
    form.set("state", state);
    form.set("ignored", "unexpected_field");
    const post = (accept: string) => new Request("https://postkey.test/oauth/authorize", {
      method: "POST",
      headers: { accept, "content-type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    const posted = await handleOAuthAuthorize(post("text/html"), env, validCimdFetch);
    expect(posted.status).toBe(200);
    const postPage = await posted.text();
    expect(postPage).toContain('class="qr"');
    expect(postPage).not.toMatch(/<script|<form|unexpected_field|name="state"/);
    expect(postPage).not.toContain(codeChallenge);

    // 3. A JSON client can also start a session before the first phone is paired.
    const pairedBody = await readPendingLink(
      await handleOAuthAuthorize(post("application/json"), env, validCimdFetch)
    );
    expect(pairedBody.client_name).toBe("Grok Bot");
    expect(pairedBody.scopes).toEqual([...ALLOWED_AGENT_SCOPES]);
    const pairedPath = `/oauth/authorize/poll?consent_id=${pairedBody.consent_id}`;
    const pairedCookie = `postkey_consent_poll_${pairedBody.consent_id}=${encodeURIComponent(pairedBody.poll_secret)}`;
    const wrongTab = await workerFetch(env, pairedPath, { headers: browserHeaders });
    expect(wrongTab.status).toBe(401);

    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    await scanLink(env, device, pairedBody);

    // Browser HTML poll while PENDING returns auto-refreshing HTML (never raw JSON trap!)
    const browserPollResp = await workerFetch(
      env,
      pairedPath,
      {
        headers: {
          accept: "text/html,application/xhtml+xml",
          cookie: `${browserHeaders.cookie}; ${pairedCookie}`,
        },
      }
    );
    expect(browserPollResp.status).toBe(200);
    expect(browserPollResp.headers.get("content-type")).toContain("text/html");
    const browserPollHtml = await browserPollResp.text();
    expect(browserPollHtml).toContain('http-equiv="refresh"');
    expect(browserPollHtml).toContain("Review on your phone");
    expect(browserPollHtml).toContain("Postkey → Apps");
    expect(browserPollHtml).toContain("View wallet balances");
    expect(browserPollHtml).not.toContain(pairedBody.poll_secret);
    expect(browserPollHtml).not.toContain("<script");
    expect(browserPollHtml).toContain("Grok Bot");
    expect(browserPollHtml).toContain("grok-bot.example.com");
    expect(browserPollHtml).toContain(`<code>${pairedBody.verification_code}</code>`);
    expect(browserPollHtml).not.toContain('class="qr"');
    expect(browserPollHtml).not.toContain(pairedBody.pairing.mac_key);

    // Approve on phone -> browser poll redirects 302 with code -> exchange via Authorization: Basic client_id works!
    const approved = await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/oauth/consents/${pairedBody.consent_id}/decision`,
      { decision: "approve" }
    );
    expect(approved.status).toBe(200);
    const redirectPoll = await workerFetch(
      env,
      pairedPath,
      {
        headers: {
          accept: "text/html",
          cookie: pairedCookie,
        },
      }
    );
    expect(redirectPoll.status).toBe(302);
    const loc = new URL(redirectPoll.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe(redirectUri);
    expect(loc.searchParams.get("state")).toBe(state);
    const issuedCode = loc.searchParams.get("code")!;
    expect(issuedCode).toMatch(/^pkc_/);

    // Exchange code passing client_id via Authorization: Basic (standard OAuth client_secret_basic)
    const basicCreds = btoa(`${encodeURIComponent(cimdUrl)}:`);
    const basicTokenResp = await workerFetch(env, "/oauth/token", {
      method: "POST",
      headers: {
        authorization: `Basic ${basicCreds}`,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: issuedCode,
        code_verifier: "cimd_verifier_0123456789abcdefghijklmnopqrstuvwxyz",
        redirect_uri: redirectUri,
      }).toString(),
    });
    expect(basicTokenResp.status).toBe(200);
    const basicTokens = (await basicTokenResp.json()) as { access_token: string; refresh_token: string };
    expect(basicTokens.access_token).toMatch(/^pka_/);
    expect(basicTokens.refresh_token).toMatch(/^pkr_/);

    // Refreshing browser poll AFTER consent is CONSUMED renders clean 200 HTML (never raw 409 JSON!)
    const postConsumeBrowserPoll = await workerFetch(
      env,
      pairedPath,
      {
        headers: {
          accept: "text/html",
          cookie: pairedCookie,
        },
      }
    );
    expect(postConsumeBrowserPoll.status).toBe(200);
    expect(postConsumeBrowserPoll.headers.get("content-type")).toContain("text/html");
    expect(await postConsumeBrowserPoll.text()).toContain("Request complete");
    const missingCookie = await workerFetch(
      env, pairedPath,
      { headers: { accept: "text/html" } }
    );
    expect(missingCookie.status).toBe(401);
    expect(missingCookie.headers.get("www-authenticate")).toContain("Bearer");
    expect(await missingCookie.text()).toContain("This request has ended");

    // 4. RFC 6749 §5.2 OAuth error JSON format on /oauth/token (string `error` + `error_description`, HTTP 400!)
    const badRefreshResp = await workerFetch(env, "/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: "pkr_nonexistent_token_000000000000000000",
        client_id: cimdUrl,
      }).toString(),
    });
    expect(badRefreshResp.status).toBe(400);
    const badRefreshJson = (await badRefreshResp.json()) as {
      error: unknown;
      error_description: string;
    };
    expect(badRefreshJson.error).toBe("invalid_grant");
    expect(typeof badRefreshJson.error_description).toBe("string");

    // 5. CIMD cache refreshes when provider rotates redirect_uri, and streaming 16 KB cap rejects oversized bodies!
    const rotatedRedirect = "https://grok-bot.example.com/oauth/v2/callback";
    const rotatedCimdFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          client_id: cimdUrl,
          client_name: "Grok Bot v2",
          redirect_uris: [redirectUri, rotatedRedirect],
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    const rotatedReq = new Request(
      `https://postkey.test/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdUrl)}&redirect_uri=${encodeURIComponent(rotatedRedirect)}&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256`,
      { headers: { accept: "application/json" } }
    );
    const rotatedResp = await handleOAuthAuthorize(rotatedReq, env, rotatedCimdFetch);
    expect(rotatedResp.status).toBe(202);
    expect(((await rotatedResp.json()) as { client_name: string }).client_name).toBe("Grok Bot v2");

    const hugeCimdUrl = "https://huge-client.example.com/.well-known/oauth-client.json";
    const hugeCimdFetch: typeof fetch = async () =>
      new Response("A".repeat(20_000), { status: 200, headers: { "content-type": "application/json" } });
    const hugeReq = new Request(
      `https://postkey.test/oauth/authorize?response_type=code&client_id=${encodeURIComponent(hugeCimdUrl)}&redirect_uri=${encodeURIComponent("https://huge-client.example.com/cb")}&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256`
    );
    await expect(handleOAuthAuthorize(hugeReq, env, hugeCimdFetch)).rejects.toThrow(/16 KB/i);

    // 6. Invalid PKCE characters (non-base64url) & malformed JSON / percent-encoding return 400/401 (never 500!)
    const badPkceCharReq = new Request(
      `https://postkey.test/oauth/authorize?response_type=code&client_id=${encodeURIComponent(cimdUrl)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent("invalid+challenge/with=chars!".repeat(2))}&code_challenge_method=S256`
    );
    await expect(handleOAuthAuthorize(badPkceCharReq, env, validCimdFetch)).rejects.toThrow(/base64url/i);

    const badCookiePoll = await workerFetch(
      env,
      pairedPath,
      { headers: { cookie: `postkey_consent_poll_${pairedBody.consent_id}=%E0%A4%A` } }
    );
    expect(badCookiePoll.status).toBe(401);

    const { token } = await mintStaticToken(env, device);
    const badWsTicketJson = await workerFetch(env, "/v1/ws/ticket", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: "{not-valid-json",
    });
    expect(badWsTicketJson.status).toBe(400);

    const badPercentInspect = await workerFetch(env, "/v1/inspect/%ZZ/0x3333333333333333333333333333333333333333", {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(badPercentInspect.status).toBe(400);
  });
});
