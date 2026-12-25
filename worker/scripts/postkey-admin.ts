#!/usr/bin/env node
/**
 * `postkey-admin` — Explicit Worker Bootstrap & Pairing QR CLI
 *
 * SECURITY INVARIANTS (DESIGN.md §3.3):
 * - Zero lazy TOFU: Worker hybrid identity keys (Ed25519 + ML-DSA-65) and one-time
 *   BOOTSTRAP_SECRET are explicitly generated offline and uploaded via `wrangler secret put`.
 * - Private keys are NEVER stored in Durable Object SQLite!
 * - Pairing QR NEVER transmits raw BOOTSTRAP_SECRET — only an HKDF-derived per-QR `mac_key`
 *   cryptographically bound to `(worker_id, pairing_nonce, expires_at)`.
 */
import { pathToFileURL } from "node:url";
import { bytesToBase64Url, base64UrlToBytes, randomBytes } from "../src/crypto/encoding.js";
import {
  computeWorkerPubFingerprint,
  derivePairingMacKey,
  generateCompositeKeypair,
} from "../src/crypto/pq.js";
import { PROTOCOL_VERSION } from "../src/types.js";

export interface BootstrapBundle {
  worker_id: string;
  secrets: {
    WORKER_SIGNING_KEY_ED25519: string;
    WORKER_SIGNING_KEY_MLDSA65: string;
    WORKER_ED25519_PRIVATE_KEY: string;
    WORKER_MLDSA65_PRIVATE_KEY: string;
    WORKER_ED25519_PUBLIC_KEY: string;
    WORKER_MLDSA65_PUBLIC_KEY: string;
    BOOTSTRAP_SECRET: string;
  };
  worker_pub_fingerprint: string;
  wrangler_commands: string[];
}

export interface PairingQrPayload {
  v: typeof PROTOCOL_VERSION;
  worker_url: string;
  worker_id: string;
  pairing_nonce: string;
  expires_at: number;
  worker_pub_fingerprint: string;
  mac_key: string;
}

export function generateBootstrapBundle(workerId: string): BootstrapBundle {
  const id = workerId.trim();
  if (!id) throw new Error("worker_id is required");
  // Use a 32-byte FIPS-204 ML-DSA-65 seed (43 bytes base64url) rather than the
  // 4,032-byte expanded secret key (5,376 bytes base64url), which exceeds
  // Cloudflare Workers' 5,120-byte per-secret limit (API code 10054) and also
  // enables native WebCrypto `importKey("raw-seed", { name: "ML-DSA-65" })`.
  const mldsa65Seed = randomBytes(32);
  const kp = generateCompositeKeypair({ mldsa65Seed });
  const bootstrapSecret = randomBytes(32);
  const fingerprint = computeWorkerPubFingerprint(kp.ed25519PublicKey, kp.mldsa65PublicKey);

  const edPriv = bytesToBase64Url(kp.ed25519PrivateKey);
  const dsaPriv = bytesToBase64Url(mldsa65Seed);
  const secrets = {
    WORKER_SIGNING_KEY_ED25519: edPriv,
    WORKER_SIGNING_KEY_MLDSA65: dsaPriv,
    WORKER_ED25519_PRIVATE_KEY: edPriv,
    WORKER_MLDSA65_PRIVATE_KEY: dsaPriv,
    WORKER_ED25519_PUBLIC_KEY: bytesToBase64Url(kp.ed25519PublicKey),
    WORKER_MLDSA65_PUBLIC_KEY: bytesToBase64Url(kp.mldsa65PublicKey),
    BOOTSTRAP_SECRET: bytesToBase64Url(bootstrapSecret),
  };

  const wranglerSecretNames = [
    "WORKER_SIGNING_KEY_ED25519",
    "WORKER_SIGNING_KEY_MLDSA65",
    "WORKER_ED25519_PUBLIC_KEY",
    "WORKER_MLDSA65_PUBLIC_KEY",
    "BOOTSTRAP_SECRET",
  ];
  const wrangler_commands = wranglerSecretNames.map(
    (name) => `printf '%s' "$${name}" | npx wrangler secret put ${name}`
  );

  return {
    worker_id: id,
    secrets,
    worker_pub_fingerprint: fingerprint,
    wrangler_commands,
  };
}

export function generatePairingQrPayload(params: {
  workerUrl: string;
  workerId: string;
  bootstrapSecretB64: string;
  workerPubFingerprint: string;
  ttlSeconds?: number;
  nowSec?: number;
}): PairingQrPayload {
  const url = new URL(params.workerUrl);
  if (url.protocol !== "https:" && url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
    throw new Error("worker_url must use https:// (or localhost for local dev)");
  }
  const ttl = Math.max(60, Math.min(600, params.ttlSeconds ?? 300));
  const now = params.nowSec ?? Math.floor(Date.now() / 1000);
  const expiresAt = now + ttl;
  const pairingNonce = bytesToBase64Url(randomBytes(24));
  const bootstrapSecret = base64UrlToBytes(params.bootstrapSecretB64);

  // Per #11 & #12: bind expires_at + worker_id + pairing_nonce into HKDF salt!
  const macKey = derivePairingMacKey(bootstrapSecret, {
    worker_id: params.workerId,
    pairing_nonce: pairingNonce,
    expires_at: expiresAt,
  });

  return {
    v: PROTOCOL_VERSION,
    worker_url: url.origin,
    worker_id: params.workerId,
    pairing_nonce: pairingNonce,
    expires_at: expiresAt,
    worker_pub_fingerprint: params.workerPubFingerprint,
    mac_key: bytesToBase64Url(macKey),
  };
}

function parseArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

function main(): void {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (cmd === "init") {
    const workerId = parseArg(args, "--worker-id") ?? `postkey-${bytesToBase64Url(randomBytes(6))}`;
    const bundle = generateBootstrapBundle(workerId);
    process.stdout.write(JSON.stringify(bundle, null, 2) + "\n");
    process.stderr.write(
      "\nUpload these secrets with `wrangler secret put` (NEVER commit them or store them in DO SQLite).\n"
    );
    return;
  }

  if (cmd === "pair-qr") {
    const workerUrl = parseArg(args, "--worker-url") ?? process.env["POSTKEY_WORKER_URL"];
    const workerId = parseArg(args, "--worker-id") ?? process.env["WORKER_ID"];
    const bootstrapSecret = parseArg(args, "--bootstrap-secret") ?? process.env["BOOTSTRAP_SECRET"];
    const fingerprint =
      parseArg(args, "--worker-pub-fingerprint") ?? process.env["WORKER_PUB_FINGERPRINT"];
    const ttl = Number(parseArg(args, "--ttl") ?? "300");

    if (!workerUrl || !workerId || !bootstrapSecret || !fingerprint) {
      process.stderr.write(
        "Usage: postkey-admin pair-qr --worker-url https://... --worker-id <id> --bootstrap-secret <b64url> --worker-pub-fingerprint <b64url> [--ttl 300]\n"
      );
      process.exit(2);
    }

    const qr = generatePairingQrPayload({
      workerUrl,
      workerId,
      bootstrapSecretB64: bootstrapSecret,
      workerPubFingerprint: fingerprint,
      ttlSeconds: ttl,
    });
    process.stdout.write(JSON.stringify(qr, null, 2) + "\n");
    return;
  }

  process.stderr.write(
    [
      "postkey-admin — Explicit Postkey Worker Bootstrap CLI",
      "",
      "Commands:",
      "  init     --worker-id <id>",
      "           Generate Ed25519 + ML-DSA-65 Worker identity & BOOTSTRAP_SECRET for `wrangler secret put`.",
      "  pair-qr  --worker-url <url> --worker-id <id> --bootstrap-secret <b64url> --worker-pub-fingerprint <b64url> [--ttl 300]",
      "           Emit a short-lived pairing QR JSON payload with HKDF-derived mac_key (never sends raw bootstrap secret).",
      "",
    ].join("\n")
  );
  process.exit(cmd ? 2 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
