import { base64UrlToBytes, bytesToBase64Url, constantTimeEqual, utf8ToBytes } from "../crypto/encoding.js";
import { computeWorkerPubFingerprint, derivePairingMacKey, loadWorkerIdentityFromEnv } from "../crypto/pq.js";
import { getCoordinatorStub } from "../do/coordinator.js";
import type { LinkSession } from "../do/links.js";
import { PostkeyError, type Env } from "../types.js";
import { withWallet } from "./wallet-route.js";

export function linkQR(env: Env, origin: string, link: LinkSession) {
  if (!env.BOOTSTRAP_SECRET) throw new PostkeyError(503, "LINK_UNAVAILABLE", "Linking is unavailable");
  const keys = loadWorkerIdentityFromEnv(env);
  return {
    v: "postkey/link/v1", worker_url: origin, worker_id: env.WORKER_ID,
    worker_pub_fingerprint: computeWorkerPubFingerprint(keys.ed25519PublicKey, keys.mldsa65PublicKey),
    pairing_nonce: link.consent_id, expires_at: link.expires_at,
    mac_key: bytesToBase64Url(derivePairingMacKey(base64UrlToBytes(env.BOOTSTRAP_SECRET), {
      worker_id: "postkey/link/v1:" + env.WORKER_ID,
      pairing_nonce: link.consent_id, expires_at: link.expires_at,
    })),
  };
}

export function internalPost(env: Env, path: string, body: unknown) {
  return getCoordinatorStub(env).fetch("http://do/internal/" + path, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
}

function review(link: LinkSession) {
  const { consent_id, client_id, client_name, redirect_uri, scopes, verification_code, expires_at } = link;
  return { consent_id, client_id, client_name, redirect_uri, scopes, verification_code, expires_at };
}

async function attach(env: Env, link: LinkSession) {
  const response = await internalPost(env, "oauth/consents", { ...link, code_challenge_method: "S256" });
  if (!response.ok) return response;
  const ready = await internalPost(withWallet(env, "legacy"), "links/ready", {
    consent_id: link.consent_id, wallet_route: link.wallet_route,
  });
  if (!ready.ok) return ready;
  return Response.json(review(link));
}

// Only a device with a valid signed POST can attach a request to an existing wallet.
export async function reviewExistingLink(env: Env, body: Record<string, unknown>) {
  const root = withWallet(env, "legacy");
  const consent_id = body["pairing_nonce"];
  const response = await internalPost(root, "links/preview", { consent_id });
  if (!response.ok) return response;
  const link = await response.json<LinkSession>();
  const key = body["mac_key"];
  if (typeof key !== "string" || !constantTimeEqual(utf8ToBytes(key), utf8ToBytes(linkQR(env, "", link).mac_key))) {
    throw new PostkeyError(401, "INVALID_LINK", "Scan the code shown in your browser");
  }
  const claim = await internalPost(root, "links/claim", { consent_id, wallet_route: env.walletRoute ?? "legacy" });
  if (!claim.ok) return claim;
  return attach(env, await claim.json<LinkSession>());
}

// First use creates a fresh coordinator. The scanner cannot select another wallet.
export async function pairLink(env: Env, body: Record<string, unknown>, confirm: boolean) {
  const consent_id = String(body["pairing_nonce"]);
  if (!/^lnk_[a-f0-9]{32}$/.test(consent_id)) throw new PostkeyError(400, "INVALID_LINK", "Invalid connection ID");
  const route = consent_id.slice(4);
  const response = await internalPost(env, confirm ? "links/bound" : "links/preview", { consent_id });
  if (!response.ok) return response;
  const link = await response.json<LinkSession>();
  if (link.ready || (confirm ? link.wallet_route !== route : link.wallet_route !== null)) {
    throw new PostkeyError(409, "LINK_CLAIMED", "This link has already been scanned");
  }
  const wallet = withWallet(env, route);
  if (!confirm) {
    if (body["expires_at"] !== link.expires_at) throw new PostkeyError(400, "INVALID_LINK", "Incorrect expiry");
    const challenge = await internalPost(wallet, "pair/challenge", body);
    if (!challenge.ok) return challenge;
    const claimed = await internalPost(env, "links/claim", { consent_id, wallet_route: route });
    if (!claimed.ok) return claimed;
    return Response.json({ ...await challenge.json<object>(), consent: review(link) });
  }
  const confirmed = await internalPost(wallet, "pair/confirm", body);
  if (!confirmed.ok) return confirmed;
  const attached = await attach(wallet, link);
  if (!attached.ok) return attached;
  return confirmed;
}
