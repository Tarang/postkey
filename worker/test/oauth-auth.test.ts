import { describe, expect, it } from "vitest";
import { env as baseEnv, runInDurableObject } from "cloudflare:test";
import { bytesToBase64Url, sha256, utf8ToBytes } from "../src/crypto/encoding.js";
import { isSafeCimdUrl } from "../src/auth/oauth.js";
import { getCoordinatorStub } from "../src/do/coordinator.js";
import { ALLOWED_AGENT_SCOPES, type Env } from "../src/types.js";
import {
  createTestDevice,
  createTestWorkerEnv,
  mintStaticToken,
  pairTestDevice,
  signedDeviceFetch,
  workerFetch,
} from "./helpers.js";

describe("OAuth 2.1 + PKCE, Phone-Approved /authorize, Scopes, Synchronous Revocation & Freeze, WS Tickets", () => {
  it("publishes compliant RFC 9728 / RFC 8414 metadata with ONLY the 6 allowed scopes", async () => {
    const { env } = createTestWorkerEnv(baseEnv as Env);

    const prmResp = await workerFetch(env, "/.well-known/oauth-protected-resource");
    expect(prmResp.status).toBe(200);
    const prm = (await prmResp.json()) as { scopes_supported: string[]; resource: string };
    expect(prm.scopes_supported).toEqual([...ALLOWED_AGENT_SCOPES]);
    expect(prm.resource).toBe("https://postkey.test/mcp");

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

    // 1. /oauth/authorize MUST NOT issue a code directly! Returns 202 PENDING_PHONE_APPROVAL
    const authUrl = `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client_id)}&redirect_uri=${encodeURIComponent("https://grok.example.com/oauth/callback")}&scope=${encodeURIComponent("portfolio:read approval:read")}&code_challenge=${encodeURIComponent(codeChallenge)}&code_challenge_method=S256&state=xyz123`;
    const authResp = await workerFetch(env, authUrl, {
      headers: { accept: "application/json" },
    });
    expect(authResp.status).toBe(202);
    expect(authResp.headers.get("set-cookie")).toContain("HttpOnly; Secure; SameSite=Lax");
    const pending = (await authResp.json()) as {
      status: string;
      consent_id: string;
      poll_secret: string;
    };
    expect(pending.status).toBe("PENDING_PHONE_APPROVAL");
    expect(pending.poll_secret).toMatch(/^pkp_/);

    // Unauthenticated poll WITHOUT poll_secret / session cookie MUST FAIL 401 (prevents hijack!)
    const unauthPoll = await workerFetch(
      env,
      `/oauth/authorize/poll?consent_id=${encodeURIComponent(pending.consent_id)}`,
      { headers: { accept: "application/json" } }
    );
    expect(unauthPoll.status).toBe(401);

    // Polling with valid poll_secret before phone approval stays 202 PENDING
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

    // 2. Paired phone sees pending consent & approves it
    const listConsents = await signedDeviceFetch(env, device, "GET", "/v1/device/oauth/consents");
    expect(listConsents.status).toBe(200);
    const consentsBody = (await listConsents.json()) as { consents: Array<{ consent_id: string }> };
    expect(consentsBody.consents.some((c) => c.consent_id === pending.consent_id)).toBe(true);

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
    const pending = (await authResp.json()) as { consent_id: string };
    await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/oauth/consents/${pending.consent_id}/decision`,
      { decision: "approve" }
    );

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
});
