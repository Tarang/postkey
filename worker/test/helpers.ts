import { p256 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import worker from "../src/index.js";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  keccak256,
  randomBytes,
  sha256,
  utf8ToBytes,
} from "../src/crypto/encoding.js";
import { computeCanonicalSmartAccountAddress } from "../src/crypto/evm-tx.js";
import { encodeDeterministicCbor } from "../src/crypto/cbor.js";

export const TEST_FACTORY_ADDRESS = "0x1111111111111111111111111111111111111111";
export const TEST_SWAP_GUARD_ADDRESS = "0x5555555555555555555555555555555555555555";
import {
  computeWorkerPubFingerprint,
  buildWalletPopTranscript,
  computePairingBootstrapMac,
  computePairingCommitmentCode,
  deriveEvmAddressFromUncompressedPubKey,
  generateCompositeKeypair,
  generateXWingKeypair,
  signCompositeTranscript,
  signP256Pop,
  signSecp256k1Eip191Pop,
  verifyCompositeTranscript,
  type CompositeKeypair,
  type XWingKeypair,
} from "../src/crypto/pq.js";
import {
  generatePairingQrPayload,
  type BootstrapBundle,
  type PairingQrPayload,
} from "../scripts/postkey-admin.js";
import { PROTOCOL_VERSION, type AgentScope, type Env, type PocketMode } from "../src/types.js";

export interface TestDevice {
  device_id: string;
  walletRoute?: string;
  authKeys: CompositeKeypair;
  kemKeys: XWingKeypair;
  pocket_mode: PocketMode;
  pocket_address: string;
  pocket_pub_key: Uint8Array;
  eoaPrivateKey?: Uint8Array;
  p256PrivateKey?: Uint8Array;
  factory_address?: string;
  backup_owner?: string;
  recovery_delay?: number;
  account_salt?: string;
}

export function createTestWorkerEnv(
  baseEnv: Env,
  overrides?: Partial<Env>
): { env: Env; bootstrap: BootstrapBundle } {
  const edPub = base64UrlToBytes(baseEnv.WORKER_ED25519_PUBLIC_KEY!);
  const dsaPub = base64UrlToBytes(baseEnv.WORKER_MLDSA65_PUBLIC_KEY!);
  const bootstrap: BootstrapBundle = {
    worker_id: baseEnv.WORKER_ID,
    secrets: {
      WORKER_SIGNING_KEY_ED25519: baseEnv.WORKER_ED25519_PRIVATE_KEY!,
      WORKER_SIGNING_KEY_MLDSA65: baseEnv.WORKER_MLDSA65_PRIVATE_KEY!,
      WORKER_ED25519_PRIVATE_KEY: baseEnv.WORKER_ED25519_PRIVATE_KEY!,
      WORKER_MLDSA65_PRIVATE_KEY: baseEnv.WORKER_MLDSA65_PRIVATE_KEY!,
      WORKER_ED25519_PUBLIC_KEY: baseEnv.WORKER_ED25519_PUBLIC_KEY!,
      WORKER_MLDSA65_PUBLIC_KEY: baseEnv.WORKER_MLDSA65_PUBLIC_KEY!,
      BOOTSTRAP_SECRET: baseEnv.BOOTSTRAP_SECRET!,
    },
    worker_pub_fingerprint: computeWorkerPubFingerprint(edPub, dsaPub),
    wrangler_commands: [],
  };
  const env: Env = {
    ...baseEnv,
    ...overrides,
  };
  return { env, bootstrap };
}

export function createTestDevice(mode: PocketMode = "eoa", deviceId?: string): TestDevice {
  const id = deviceId ?? `dev_${bytesToBase64Url(randomBytes(6))}`;
  const authKeys = generateCompositeKeypair();
  const kemKeys = generateXWingKeypair();

  if (mode === "eoa") {
    const eoaSk = secp256k1.utils.randomSecretKey();
    const uncompressed = secp256k1.getPublicKey(eoaSk, false);
    const address = deriveEvmAddressFromUncompressedPubKey(uncompressed);
    return {
      device_id: id,
      authKeys,
      kemKeys,
      pocket_mode: "eoa",
      pocket_address: address,
      pocket_pub_key: uncompressed,
      eoaPrivateKey: eoaSk,
    };
  }

  const p256Sk = p256.utils.randomSecretKey();
  const p256Pub65 = p256.getPublicKey(p256Sk, false);
  const factoryAddress = TEST_FACTORY_ADDRESS;
  const backupOwner = "0x2222222222222222222222222222222222222222";
  const recoveryDelay = 0;
  const accountSalt = `0x${bytesToHex(randomBytes(32))}`;
  const derived = computeCanonicalSmartAccountAddress({
    factoryAddress,
    pocketPubKey64: p256Pub65.subarray(1, 65),
    backupOwner,
    recoveryDelay: BigInt(recoveryDelay),
    userSaltHex: accountSalt,
  });

  return {
    device_id: id,
    authKeys,
    kemKeys,
    pocket_mode: "smart_account",
    pocket_address: derived.address,
    pocket_pub_key: p256Pub65,
    p256PrivateKey: p256Sk,
    factory_address: factoryAddress,
    backup_owner: backupOwner,
    recovery_delay: recoveryDelay,
    account_salt: accountSalt,
  };
}

export async function workerFetch(
  env: Env,
  path: string,
  init?: RequestInit
): Promise<Response> {
  const url = path.startsWith("http") ? path : `https://postkey.test${path}`;
  return worker.fetch(new Request(url, init), env);
}

export async function pairTestDevice(
  env: Env,
  bootstrap: BootstrapBundle,
  device: TestDevice
): Promise<Record<string, unknown>> {
  const qr = generatePairingQrPayload({
    workerUrl: "https://postkey.test",
    workerId: env.WORKER_ID,
    bootstrapSecretB64: bootstrap.secrets.BOOTSTRAP_SECRET,
    workerPubFingerprint: bootstrap.worker_pub_fingerprint,
    ttlSeconds: 300,
  });
  return pairUsingCode(env, qr, device);
}

export type LinkCode = Omit<PairingQrPayload, "v"> & { v: "postkey/link/v1" };

export async function pairUsingCode(
  env: Env,
  qr: PairingQrPayload | LinkCode,
  device: TestDevice,
  review?: (consent: unknown) => void
): Promise<Record<string, unknown>> {
  const deviceBundle = {
    device_auth_pub_ed25519: device.authKeys.ed25519PublicKey,
    device_auth_pub_mldsa65: device.authKeys.mldsa65PublicKey,
    device_kem_pub_x25519: device.kemKeys.x25519PublicKey,
    device_kem_pub_mlkem768: device.kemKeys.mlkem768PublicKey,
    pocket_address: device.pocket_address.toLowerCase(),
    pocket_mode: device.pocket_mode,
    pocket_pub_key: device.pocket_pub_key,
  };
  const macKey = base64UrlToBytes(qr.mac_key);
  const bootstrapMac = computePairingBootstrapMac(macKey, {
    worker_id: env.WORKER_ID,
    pairing_nonce: qr.pairing_nonce,
    expires_at: qr.expires_at,
    device_id: device.device_id,
    ...deviceBundle,
    factory_address: device.factory_address,
    backup_owner: device.backup_owner,
    recovery_delay: device.recovery_delay,
    account_salt: device.account_salt,
  });

  const challengeResp = await workerFetch(env, "/v1/device/pair/challenge", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      pairing_nonce: qr.pairing_nonce,
      expires_at: qr.expires_at,
      bootstrap_mac: bytesToBase64Url(bootstrapMac),
      device_id: device.device_id,
      device_name: "Test iPhone 17 Pro",
      platform: "ios",
      device_auth_pub_ed25519: bytesToBase64Url(device.authKeys.ed25519PublicKey),
      device_auth_pub_mldsa65: bytesToBase64Url(device.authKeys.mldsa65PublicKey),
      device_kem_pub_x25519: bytesToBase64Url(device.kemKeys.x25519PublicKey),
      device_kem_pub_mlkem768: bytesToBase64Url(device.kemKeys.mlkem768PublicKey),
      pocket_address: device.pocket_address,
      pocket_mode: device.pocket_mode,
      ...(device.pocket_pub_key.length ? { pocket_pub_key: bytesToBase64Url(device.pocket_pub_key) } : {}),
      ...(device.factory_address ? { factory_address: device.factory_address } : {}),
      ...(device.backup_owner ? { backup_owner: device.backup_owner } : {}),
      ...(device.recovery_delay !== undefined ? { recovery_delay: device.recovery_delay } : {}),
      ...(device.account_salt ? { account_salt: device.account_salt } : {}),
    }),
  });
  if (!challengeResp.ok) {
    throw new Error(`Pair challenge failed (${challengeResp.status}): ${await challengeResp.text()}`);
  }
  const ch = (await challengeResp.json()) as {
    worker_id: string;
    worker_pub_ed25519: string;
    worker_pub_mldsa65: string;
    expires_at: number;
    worker_challenge_nonce: string;
    worker_signature: string;
    pairing_commitment_code: string;
    consent?: unknown;
  };

  // Mirror the phone's checks before the test wallet proves ownership.
  const ed = base64UrlToBytes(ch.worker_pub_ed25519);
  const ml = base64UrlToBytes(ch.worker_pub_mldsa65);
  const binding = {
    worker_id: qr.worker_id,
    pairing_nonce: qr.pairing_nonce,
    worker_challenge_nonce: ch.worker_challenge_nonce,
    device_id: device.device_id,
  };
  const commitment = computePairingCommitmentCode({ ...binding, pocket_address: device.pocket_address });
  const signed = await verifyCompositeTranscript(
    {
      ...binding,
      domain: "postkey/v1/pair-worker-challenge",
      version: PROTOCOL_VERSION,
      device_pub_bundle_sha256: sha256(encodeDeterministicCbor(deviceBundle)),
      expires_at: ch.expires_at,
    },
    base64UrlToBytes(ch.worker_signature),
    { ed25519PublicKey: ed, mldsa65PublicKey: ml }
  );
  if (
    ch.worker_id !== qr.worker_id || ch.expires_at !== qr.expires_at ||
    computeWorkerPubFingerprint(ed, ml) !== qr.worker_pub_fingerprint ||
    commitment !== ch.pairing_commitment_code || !signed
  ) {
    throw new Error("Pairing challenge did not match the phone's verified setup code");
  }
  review?.(ch.consent);

  const deviceConfirmSig = await signCompositeTranscript(
    {
      ...binding,
      domain: "postkey/v1/pair-device-confirm",
      pocket_address: device.pocket_address.toLowerCase(),
      pocket_mode: device.pocket_mode,
      version: PROTOCOL_VERSION,
    },
    device.authKeys
  );

  const popTranscript = buildWalletPopTranscript({
    ...binding,
    pocket_address: device.pocket_address,
    pocket_mode: device.pocket_mode,
    factory_address: device.factory_address,
    backup_owner: device.backup_owner,
    recovery_delay: device.recovery_delay,
    account_salt: device.account_salt,
  });

  const popSig =
    device.pocket_mode === "eoa"
      ? signSecp256k1Eip191Pop(popTranscript, device.eoaPrivateKey!)
      : signP256Pop(popTranscript, device.p256PrivateKey!);

  const confirmResp = await workerFetch(env, "/v1/device/pair/confirm", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      pairing_nonce: qr.pairing_nonce,
      device_id: device.device_id,
      device_auth_signature: bytesToBase64Url(deviceConfirmSig),
      wallet_pop_signature: bytesToBase64Url(popSig),
      wallet_pop_scheme: device.pocket_mode === "eoa" ? "secp256k1_eip191" : "p256_sha256",
    }),
  });
  if (!confirmResp.ok) {
    throw new Error(`Pair confirm failed (${confirmResp.status}): ${await confirmResp.text()}`);
  }
  if (qr.v === "postkey/link/v1") device.walletRoute = qr.pairing_nonce.slice("lnk_".length);
  return (await confirmResp.json()) as Record<string, unknown>;
}

export async function signedDeviceFetch(
  env: Env,
  device: TestDevice,
  method: string,
  pathAndQuery: string,
  bodyObj?: unknown,
  opts?: { timestampOverride?: number; nonceOverride?: string; signPathOverride?: string; signRouteOverride?: string }
): Promise<Response> {
  const upperMethod = method.toUpperCase();
  const bodyStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : "";
  const bodyBytes = upperMethod === "GET" || upperMethod === "DELETE" ? new Uint8Array(0) : utf8ToBytes(bodyStr);
  const ts = opts?.timestampOverride ?? Math.floor(Date.now() / 1000);
  const nonce = opts?.nonceOverride ?? bytesToBase64Url(randomBytes(18));
  const signedRoute = opts?.signRouteOverride ?? device.walletRoute;
  const sig = await signCompositeTranscript(
    {
      body_sha256: sha256(bodyBytes),
      device_id: device.device_id,
      domain: "postkey/v1/device-http",
      method: upperMethod,
      nonce,
      path_and_query: opts?.signPathOverride ?? pathAndQuery,
      ts,
      version: PROTOCOL_VERSION,
      worker_id: env.WORKER_ID + (signedRoute ? "/" + signedRoute : ""),
    },
    device.authKeys
  );

  return workerFetch(env, pathAndQuery, {
    method: upperMethod,
    headers: {
      ...(bodyStr ? { "content-type": "application/json" } : {}),
      ...(device.walletRoute ? { "x-postkey-wallet": device.walletRoute } : {}),
      "x-postkey-device-id": device.device_id,
      "x-postkey-timestamp": String(ts),
      "x-postkey-nonce": nonce,
      "x-postkey-signature": bytesToBase64Url(sig),
    },
    ...(upperMethod === "GET" || upperMethod === "DELETE" ? {} : { body: bodyStr }),
  });
}

export async function mintStaticToken(
  env: Env,
  device: TestDevice,
  scopes: AgentScope[] = [
    "portfolio:read",
    "inspect:read",
    "quote:create",
    "approval:request",
    "approval:read",
    "approval:cancel",
  ],
  name = "Test Agent"
): Promise<{ token: string; token_id: string; client_id: string }> {
  const resp = await signedDeviceFetch(env, device, "POST", "/v1/device/tokens", {
    name,
    scopes,
  });
  if (!resp.ok) {
    throw new Error(`Mint token failed (${resp.status}): ${await resp.text()}`);
  }
  return (await resp.json()) as { token: string; token_id: string; client_id: string };
}
