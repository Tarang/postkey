import { env as baseEnv, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { bytesToBase64Url, randomBytes, sha256, utf8ToBytes } from "../src/crypto/encoding.js";
import { getCoordinatorStub } from "../src/do/coordinator.js";
import type { Env } from "../src/types.js";
import {
  createTestDevice, createTestWorkerEnv, pairUsingCode, signedDeviceFetch, workerFetch,
  type LinkCode, type TestDevice,
} from "./helpers.js";

// Simulate the connector, browser and phone. All HTTP calls enter the actual
// Worker with isolated wallet coordinators. No live accounts or external RPCs.
const clientId = "https://cursor.com/oauth/mcp-client.json";
const redirect = "https://www.cursor.com/bot/mcp/oauth/callback";
const origin = "https://postkey.test";
const resource = origin + "/mcp";
const protocolVersion = "2025-11-25";
const initialize = {
  id: 1, method: "initialize",
  params: { protocolVersion, capabilities: {}, clientInfo: { name: "Grok Bot", version: "test" } },
};

let env: Env;
beforeEach(() => {
  env = createTestWorkerEnv(baseEnv as Env, { DCR_ENABLED: "false" }).env;
  vi.stubGlobal("fetch", async (url: string) => {
    if (url !== clientId) throw new Error("Offline test");
    return Response.json({ client_id: clientId, client_name: "Cursor", redirect_uris: [redirect] });
  });
});
afterEach(() => { vi.unstubAllGlobals(); });

function mcp(message: object, accessToken?: string) {
  return workerFetch(env, "/mcp", {
    method: "POST",
    headers: {
      accept: "application/json, text/event-stream",
      "content-type": "application/json",
      "mcp-protocol-version": protocolVersion,
      ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", ...message }),
  });
}

function authorization() {
  const verifier = bytesToBase64Url(randomBytes(32));
  const state = "bot:resume&return=" + bytesToBase64Url(randomBytes(16));
  const params = new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: redirect, state,
    code_challenge: bytesToBase64Url(sha256(utf8ToBytes(verifier))),
    code_challenge_method: "S256", resource, scope: "portfolio:read",
  });
  return { verifier, state, url: `/oauth/authorize?${params}` };
}

function browser(url: string, cookie?: string) {
  return workerFetch(env, url, { headers: { accept: "text/html", ...(cookie ? { cookie } : {}) } });
}

async function openLink() {
  const { verifier, state, url } = authorization();
  const response = await workerFetch(env, url, { headers: { accept: "application/json" } });
  expect(response.status).toBe(202);
  const { pairing, consent_id, poll_url, verification_code, expires_at } = await response.json<{
    pairing: LinkCode; consent_id: string; poll_url: string; verification_code: string; expires_at: number;
  }>();
  expect(consent_id).toMatch(/^lnk_[a-f0-9]{32}$/);
  expect(verification_code).toMatch(/^\d{6}$/);
  expect(poll_url).toBe(`${origin}/oauth/authorize/poll?consent_id=${consent_id}`);
  expect(pairing).toMatchObject({
    v: "postkey/link/v1", worker_url: origin, worker_id: env.WORKER_ID, pairing_nonce: consent_id, expires_at,
  });
  const cookie = response.headers.get("set-cookie")!.split(";")[0]!;
  expect(cookie.startsWith(`postkey_consent_poll_${consent_id}=`)).toBe(true);
  const consent = {
    consent_id, verification_code, client_id: clientId, client_name: "Cursor",
    redirect_uri: redirect, scopes: ["portfolio:read"], expires_at,
  };
  return { pairing, consent, verifier, state, poll_url, cookie };
}
type Link = Awaited<ReturnType<typeof openLink>>;

async function scan(link: Link) {
  // The iOS standard wallet omits pocket_pub_key. Verify the consent returned
  // by the challenge before the simulated phone signs its wallet proof.
  const phone: TestDevice = { ...createTestDevice("eoa"), pocket_pub_key: new Uint8Array() };
  const linked = await pairUsingCode(env, link.pairing, phone, (request) => {
    expect(request).toMatchObject(link.consent);
  });
  expect(linked).toMatchObject({ status: "active", device_id: phone.device_id });
  return phone;
}

function rescan(phone: TestDevice, { pairing }: Link) {
  return signedDeviceFetch(env, phone, "POST", "/v1/device/links", {
    pairing_nonce: pairing.pairing_nonce, mac_key: pairing.mac_key,
  });
}

async function inbox(phone: TestDevice) {
  const response = await signedDeviceFetch(env, phone, "GET", "/v1/device/inbox");
  expect(response.status).toBe(200);
  return response.json<{ pending_consents: Link["consent"][]; frozen: boolean }>();
}

async function tokens(phone: TestDevice) {
  const response = await signedDeviceFetch(env, phone, "GET", "/v1/device/tokens");
  expect(response.status).toBe(200);
  return (await response.json<{ tokens: { token_id: string; token_type: string }[] }>()).tokens;
}

function decide(phone: TestDevice, link: Link, decision: "approve" | "deny") {
  return signedDeviceFetch(env, phone, "POST", `/v1/device/oauth/consents/${link.consent.consent_id}/decision`, { decision });
}

async function exchange(fields: Record<string, string>, phone: TestDevice) {
  const response = await workerFetch(env, "/oauth/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: clientId, resource, ...fields }).toString(),
  });
  expect(response.status).toBe(200);
  const grant = await response.json<{ access_token: string; refresh_token: string; scope: string }>();
  expect(grant.scope).toBe("portfolio:read");
  expect(grant.access_token.startsWith(`pka_${phone.walletRoute}.`)).toBe(true);
  expect(grant.refresh_token.startsWith(`pkr_${phone.walletRoute}.`)).toBe(true);
  return grant;
}

async function approve(phone: TestDevice, link: Link) {
  expect((await decide(phone, link, "approve")).status).toBe(200);
  const callback = await browser(link.poll_url, link.cookie);
  expect(callback.status).toBe(302);
  const location = new URL(callback.headers.get("location")!);
  expect(location.origin + location.pathname).toBe(redirect);
  expect(location.searchParams.get("state")).toBe(link.state);
  const code = location.searchParams.get("code")!;
  expect(code.startsWith(`pkc_${phone.walletRoute}.`)).toBe(true);
  return exchange({
    grant_type: "authorization_code", code, code_verifier: link.verifier, redirect_uri: redirect,
  }, phone);
}

async function checkPortfolio(phone: TestDevice, token: string) {
  const response = await mcp({
    id: 3, method: "tools/call", params: { name: "wallet_portfolio", arguments: { chain: "base-sepolia" } },
  }, token);
  expect(response.status).toBe(200);
  expect(await response.json()).toMatchObject({
    result: { structuredContent: { pocket_address: phone.pocket_address.toLowerCase() } },
  });
}

it("discovers the connector and shows one stable browser QR and six digits without a prior phone", async () => {
  const first = await mcp(initialize);
  expect(first.status).toBe(401);
  const metadataUrl = first.headers.get("www-authenticate")?.match(/resource_metadata="([^"]+)"/)?.[1];
  expect(metadataUrl).toBe(origin + "/.well-known/oauth-protected-resource");
  const metadata = await (await workerFetch(env, metadataUrl!)).json<{ resource: string; authorization_servers: [string] }>();
  expect(metadata.resource).toBe(resource);
  const issuer = metadata.authorization_servers[0];
  const oauth = await (await workerFetch(env, issuer + "/.well-known/oauth-authorization-server")).json();
  expect(oauth).toMatchObject({
    authorization_endpoint: origin + "/oauth/authorize", token_endpoint: origin + "/oauth/token",
    client_id_metadata_document_supported: true,
  });
  expect(oauth).not.toHaveProperty("registration_endpoint");
  const response = await browser(authorization().url);
  expect(response.status).toBe(200);
  const page = await response.text();
  const poll = page.match(/http-equiv="refresh" content="\d+;url=([^"]+)"/)?.[1];
  expect(poll).toMatch(/^\/oauth\/authorize\/poll\?consent_id=lnk_[a-f0-9]{32}$/);
  const digits = page.match(/<code>\d{6}<\/code>/)?.[0];
  expect(digits).toBeDefined();
  const qr = page.match(/<div class="qr">\s*<svg[^>]+>[\s\S]*?<\/svg>/)?.[0];
  expect(qr).toBeDefined();
  const cookie = response.headers.get("set-cookie")!.split(";")[0]!;
  const waiting = await browser(poll!, cookie);
  expect(waiting.status).toBe(200);
  const refreshed = await waiting.text();
  expect(refreshed).toContain(digits);
  expect(refreshed).toContain(qr);
  for (const html of [page, refreshed]) {
    expect(html).toContain("Grok Bot");
    expect(html).toContain("Cursor");
    expect(html).toContain("www.cursor.com");
    expect(html).not.toContain("pnpm");
  }
});

it.each(["GET", "POST"])("keeps a single QR when a browser reloads the first %s page or returns from Postkey", async method => {
  const { url, state } = authorization();
  const start = await workerFetch(env, method === "GET" ? url : "/oauth/authorize", {
    method,
    headers: {
      accept: "text/html",
      "sec-fetch-mode": "navigate",
      "content-type": "application/x-www-form-urlencoded",
    },
    ...(method === "POST" ? { body: new URL(url, origin).searchParams.toString() } : {}),
  });
  expect(start.status).toBe(303);
  const poll = start.headers.get("location")!;
  expect(poll).toMatch(/^\/oauth\/authorize\/poll\?consent_id=lnk_[a-f0-9]{32}$/);
  expect(poll).not.toContain(state);
  const cookie = start.headers.get("set-cookie")!.split(";")[0]!;
  const noCookie = await browser(poll);
  expect(noCookie.status).toBe(401);
  expect(await noCookie.text()).toContain("original browser tab");
  const first = await (await browser(poll, cookie)).text();
  const paused = await (await browser(poll + "&paused=1", cookie)).text();
  const resumed = await (await browser(poll, cookie)).text();
  const qr = first.match(/<div class="qr">\s*<svg[^>]+>[\s\S]*?<\/svg>/)?.[0];
  const code = first.match(/<code>\d{6}<\/code>/)?.[0];
  expect(qr).toBeDefined();
  expect(code).toBeDefined();
  expect(first).toContain("5 min left");
  expect(paused).not.toContain("min left");
  expect(paused).not.toContain('http-equiv="refresh"');
  for (const page of [paused, resumed]) {
    expect(page).toContain(qr);
    expect(page).toContain(code);
  }
  await runInDurableObject(getCoordinatorStub(env), async (_instance, coordinator) => {
    const count = coordinator.storage.sql.exec<{ n: number }>(
      "SELECT COUNT(*) AS n FROM wallet_links WHERE state = ?", state
    ).one();
    expect(count.n).toBe(1);
  });
});

it("retires an expired QR in the browser and rejects it on new and connected phones", async () => {
  const first = await openLink();
  const phone = await scan(first);
  const expired = await openLink();
  await runInDurableObject(getCoordinatorStub(env), async (_instance, state) => {
    state.storage.sql.exec(
      "UPDATE wallet_links SET expires_at = ? WHERE consent_id = ?",
      Math.floor(Date.now() / 1000) - 1, expired.consent.consent_id
    );
  });

  const ended = await browser(expired.poll_url, expired.cookie);
  expect(ended.status).toBe(410);
  const page = await ended.text();
  expect(page).not.toContain('class="qr"');
  expect(page).not.toContain('http-equiv="refresh"');
  await expect(scan(expired)).rejects.toThrow(/Pair challenge failed \(410\).*LINK_EXPIRED/);
  const retry = await rescan(phone, expired);
  expect(retry.status).toBe(410);
  expect(await retry.json()).toMatchObject({ error: { code: "LINK_EXPIRED" } });
  expect((await inbox(phone)).pending_consents).toMatchObject([first.consent]);
});

it("lets someone who cancelled the first review start again without granting the old request", async () => {
  const cancelled = await openLink();
  const phone = createTestDevice("eoa");
  await expect(pairUsingCode(env, cancelled.pairing, phone, () => {
    // Close the iPhone review before the phone signs its wallet proof.
    throw new Error("Cancelled on phone");
  })).rejects.toThrow("Cancelled on phone");
  const check = async () => {
    const pending = await browser(cancelled.poll_url + "&paused=1", cancelled.cookie);
    expect(pending.status).toBe(200);
    const page = await pending.text();
    expect(page).toContain("restart the connection");
    expect(page).toContain(cancelled.consent.verification_code);
    expect(page).not.toContain('class="qr"');
    expect(page).not.toContain('http-equiv="refresh"');
  };
  await check();
  const replacement = await openLink();
  expect(replacement.consent.consent_id).not.toBe(cancelled.consent.consent_id);
  await pairUsingCode(env, replacement.pairing, phone);
  expect((await inbox(phone)).pending_consents).toMatchObject([replacement.consent]);
  expect(await tokens(phone)).toEqual([]);
  await approve(phone, replacement);
  expect(await tokens(phone)).toHaveLength(1);
  await check();
});

it("requires the signed wallet route to match the phone’s selected wallet", async () => {
  const link = await openLink();
  const phone = await scan(link);
  // The device and its key are valid for this inbox. Only the signed route differs.
  const otherRoute = (await openLink()).consent.consent_id.slice(4);
  for (const signRouteOverride of [otherRoute, ""]) {
    const response = await signedDeviceFetch(env, phone, "GET", "/v1/device/inbox", undefined, { signRouteOverride });
    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ error: { code: "INVALID_DEVICE_SIGNATURE" } });
  }
  expect((await inbox(phone)).pending_consents).toMatchObject([link.consent]);
});

it("connects Grok Bot on the first scan, waits for signed consent and supports read-only MCP after refresh", async () => {
  const link = await openLink();
  const phone = await scan(link);
  expect((await inbox(phone)).pending_consents).toMatchObject([link.consent]);
  expect(await tokens(phone)).toEqual([]);
  const waiting = await browser(link.poll_url, link.cookie);
  expect(waiting.status).toBe(200);
  const review = await waiting.text();
  for (const text of ["Grok Bot", "Cursor", "www.cursor.com", "portfolio:read", link.consent.verification_code]) {
    expect(review).toContain(text);
  }
  expect(review).not.toContain('class="qr"');

  const grant = await approve(phone, link);
  expect((await inbox(phone)).pending_consents).toEqual([]);
  expect(await tokens(phone)).toContainEqual(expect.objectContaining({
    token_type: "oauth_access", client_id: clientId, name: "Grok Bot (Cursor)", revoked: false,
  }));

  const call = (message: object) => mcp(message, grant.access_token);
  expect(await (await call(initialize)).json()).toMatchObject({ result: { protocolVersion } });
  expect((await call({ method: "notifications/initialized" })).status).toBe(202);
  const listed = await call({ id: 2, method: "tools/list" });
  expect(await listed.json()).toMatchObject({
    result: { tools: expect.arrayContaining([expect.objectContaining({ name: "wallet_portfolio" })]) },
  });
  await checkPortfolio(phone, grant.access_token);
  const original = await tokens(phone);
  expect(original).toHaveLength(1);
  const renewed = await exchange({ grant_type: "refresh_token", refresh_token: grant.refresh_token }, phone);
  expect(renewed.refresh_token).not.toBe(grant.refresh_token);
  await checkPortfolio(phone, renewed.access_token);
  expect((await tokens(phone)).map(t => t.token_id)).toEqual([original[0]!.token_id]);

  // A second login by the same client remains independent.
  const other = await openLink();
  expect((await rescan(phone, other)).status).toBe(200);
  const anotherGrant = await approve(phone, other);
  expect(await tokens(phone)).toHaveLength(2);
  const disconnect = await signedDeviceFetch(env, phone, "DELETE", `/v1/device/tokens/${original[0]!.token_id}`);
  expect(disconnect.status).toBe(200);
  expect((await mcp(initialize, renewed.access_token)).status).toBe(401);
  const rejected = await workerFetch(env, "/oauth/token", {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: clientId, resource, grant_type: "refresh_token", refresh_token: renewed.refresh_token,
    }).toString(),
  });
  expect(rejected.status).toBe(400);
  expect(await rejected.json()).toMatchObject({ error: "invalid_grant" });
  await checkPortfolio(phone, anotherGrant.access_token);
});

it("keeps two phones’ approvals, access, inboxes and freeze state separate for the same connector", async () => {
  const linkA = await openLink();
  const linkB = await openLink();
  const a = await scan(linkA);
  const b = await scan(linkB);
  expect(a.walletRoute).not.toBe(b.walletRoute);
  expect((await inbox(a)).pending_consents).toMatchObject([linkA.consent]);
  expect((await inbox(b)).pending_consents).toMatchObject([linkB.consent]);
  expect((await decide(a, linkB, "approve")).status).toBe(404);
  expect((await inbox(b)).pending_consents).toMatchObject([linkB.consent]);
  const grantA = await approve(a, linkA);
  expect(await tokens(b)).toEqual([]);
  const grantB = await approve(b, linkB);
  const idsA = new Set((await tokens(a)).map(t => t.token_id));
  expect((await tokens(b)).some(t => idsA.has(t.token_id))).toBe(false);
  await checkPortfolio(a, grantA.access_token);
  await checkPortfolio(b, grantB.access_token);

  const freeze = await signedDeviceFetch(env, a, "POST", "/v1/device/freeze", { frozen: true });
  expect(freeze.status).toBe(200);
  expect((await inbox(a)).frozen).toBe(true);
  expect((await inbox(b)).frozen).toBe(false);
  await checkPortfolio(b, grantB.access_token);
});

it("reconnects an existing wallet through a single signed link claim and supports declining a later request", async () => {
  const first = await openLink();
  const phone = await scan(first);
  await approve(phone, first);
  const route = phone.walletRoute;
  const next = await openLink();
  expect((await inbox(phone)).pending_consents).toEqual([]);
  const claim = await rescan(phone, next);
  expect(claim.status).toBe(200);
  expect(await claim.json()).toMatchObject(next.consent);
  expect((await rescan(phone, next)).status).toBe(409);
  expect((await inbox(phone)).pending_consents).toMatchObject([next.consent]);
  const grant = await approve(phone, next);
  expect(phone.walletRoute).toBe(route);
  await checkPortfolio(phone, grant.access_token);
  const before = await tokens(phone);
  const last = await openLink();
  expect((await rescan(phone, last)).status).toBe(200);
  expect((await decide(phone, last, "deny")).status).toBe(200);
  const callback = await browser(last.poll_url, last.cookie);
  expect(callback.status).toBe(302);
  const denied = new URL(callback.headers.get("location")!);
  expect(denied.searchParams.get("error")).toBe("access_denied");
  expect(denied.searchParams.get("state")).toBe(last.state);
  expect(denied.searchParams.has("code")).toBe(false);
  expect(await tokens(phone)).toEqual(before);
});
