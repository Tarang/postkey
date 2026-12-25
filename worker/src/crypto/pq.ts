import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { encodeDeterministicCbor, type CborValue } from "./cbor.js";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  hkdfSha256,
  hkdfSha256Expand,
  hkdfSha256Extract,
  hmacSha256,
  keccak256,
  randomBytes,
  sha256,
  sha3_256,
  sha512,
  utf8ToBytes,
} from "./encoding.js";
import { PROTOCOL_VERSION, type Env, type PocketMode, type SealedApprovalEnvelope } from "../types.js";

export const LAMPS_SIG_LEN = 64 + 3309; // 3373 bytes: Ed25519 (64B) || ML-DSA-65 (3309B)
export const ED25519_PUB_LEN = 32;
export const MLDSA65_PUB_LEN = 1952;
export const X25519_PUB_LEN = 32;
export const MLKEM768_PUB_LEN = 1184;
export const MLKEM768_CT_LEN = 1088;
export const XWING_CT_LEN = MLKEM768_CT_LEN + X25519_PUB_LEN; // 1120 bytes

const LAMPS_PREFIX = concatBytes(
  utf8ToBytes("postkey/v1/lamps-ed25519-mldsa65"),
  new Uint8Array([0x00, 0x0a]),
  utf8ToBytes("postkey/v1")
);

// X-Wing label: \.//^\ (draft-connolly-cfrg-xwing-kem)
const XWING_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);

// RFC 9180 HPKE Base suite_id: "HPKE" || kem_id(0x647a) || kdf_id(0x0001) || aead_id(0x0002)
const HPKE_SUITE_ID = concatBytes(
  utf8ToBytes("HPKE"),
  new Uint8Array([0x64, 0x7a, 0x00, 0x01, 0x00, 0x02])
);
const HPKE_V1_PREFIX = utf8ToBytes("HPKE-v1");
const EMPTY_BYTES = new Uint8Array(0);

// Half curve orders for strict low-s enforcement (anti-malleability)
const SECP256K1_HALF_N =
  0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const P256_HALF_N =
  0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8n;

export interface CompositeKeypair {
  ed25519PrivateKey: Uint8Array; // 32B seed
  ed25519PublicKey: Uint8Array; // 32B
  mldsa65PrivateKey: Uint8Array; // 4032B secret key (or 32B seed expanded)
  mldsa65PublicKey: Uint8Array; // 1952B
}

export interface XWingKeypair {
  x25519PrivateKey: Uint8Array; // 32B
  x25519PublicKey: Uint8Array; // 32B
  mlkem768PrivateKey: Uint8Array; // 2400B
  mlkem768PublicKey: Uint8Array; // 1184B
}

export interface PqBackendInfo {
  mldsa65: "webcrypto" | "noble-fallback";
  mlkem768: "webcrypto" | "noble-fallback";
}

let cachedWebCryptoMldsaSupport: boolean | null = null;
let cachedWebCryptoMlkemSupport: boolean | null = null;

async function supportsWebCryptoMldsa65(): Promise<boolean> {
  if (cachedWebCryptoMldsaSupport !== null) return cachedWebCryptoMldsaSupport;
  try {
    if (typeof crypto === "undefined" || !crypto.subtle) {
      cachedWebCryptoMldsaSupport = false;
      return false;
    }
    const subtle = crypto.subtle as SubtleCrypto & {
      generateKey: (
        algorithm: { name: string },
        extractable: boolean,
        keyUsages: string[]
      ) => Promise<CryptoKeyPair>;
    };
    const kp = await subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
    cachedWebCryptoMldsaSupport = Boolean(
      kp && typeof kp === "object" && "publicKey" in kp && "privateKey" in kp
    );
  } catch {
    cachedWebCryptoMldsaSupport = false;
  }
  return cachedWebCryptoMldsaSupport;
}

async function supportsWebCryptoMlkem768(): Promise<boolean> {
  if (cachedWebCryptoMlkemSupport !== null) return cachedWebCryptoMlkemSupport;
  try {
    if (typeof crypto === "undefined" || !crypto.subtle) {
      cachedWebCryptoMlkemSupport = false;
      return false;
    }
    const subtle = crypto.subtle as SubtleCrypto & {
      encapsulate?: unknown;
      generateKey: (
        algorithm: { name: string },
        extractable: boolean,
        keyUsages: string[]
      ) => Promise<CryptoKeyPair>;
    };
    if (typeof subtle.encapsulate !== "function") {
      cachedWebCryptoMlkemSupport = false;
      return false;
    }
    const kp = await subtle.generateKey({ name: "ML-KEM-768" }, true, [
      "encapsulateBits",
      "decapsulateBits",
    ]);
    cachedWebCryptoMlkemSupport = Boolean(
      kp && typeof kp === "object" && "publicKey" in kp && "privateKey" in kp
    );
  } catch {
    cachedWebCryptoMlkemSupport = false;
  }
  return cachedWebCryptoMlkemSupport;
}

export async function getPqBackendInfo(): Promise<PqBackendInfo> {
  const [dsa, kem] = await Promise.all([
    supportsWebCryptoMldsa65(),
    supportsWebCryptoMlkem768(),
  ]);
  return {
    mldsa65: dsa ? "webcrypto" : "noble-fallback",
    mlkem768: kem ? "webcrypto" : "noble-fallback",
  };
}

function asBufferSource(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function mlDsa65SignRaw(message: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array> {
  if (secretKey.length === 32 && (await supportsWebCryptoMldsa65())) {
    try {
      const key = await (crypto.subtle.importKey as unknown as (
        format: string,
        keyData: ArrayBuffer,
        algorithm: { name: string },
        extractable: boolean,
        keyUsages: string[]
      ) => Promise<CryptoKey>)(
        "raw-seed",
        asBufferSource(secretKey),
        { name: "ML-DSA-65" },
        false,
        ["sign"]
      );
      const sigBuf = await crypto.subtle.sign({ name: "ML-DSA-65" }, key, asBufferSource(message));
      return new Uint8Array(sigBuf);
    } catch {
      // Fall through cleanly to FIPS-204 @noble/post-quantum
    }
  }
  const sk = secretKey.length === 32 ? ml_dsa65.keygen(secretKey).secretKey : secretKey;
  return ml_dsa65.sign(message, sk);
}

async function mlDsa65VerifyRaw(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array
): Promise<boolean> {
  if (signature.length !== 3309 || publicKey.length !== MLDSA65_PUB_LEN) return false;
  if (await supportsWebCryptoMldsa65()) {
    try {
      const key = await (crypto.subtle.importKey as unknown as (
        format: string,
        keyData: ArrayBuffer,
        algorithm: { name: string },
        extractable: boolean,
        keyUsages: string[]
      ) => Promise<CryptoKey>)(
        "raw-public",
        asBufferSource(publicKey),
        { name: "ML-DSA-65" },
        false,
        ["verify"]
      );
      return await crypto.subtle.verify(
        { name: "ML-DSA-65" },
        key,
        asBufferSource(signature),
        asBufferSource(message)
      );
    } catch {
      // Fall through to @noble/post-quantum
    }
  }
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

async function mlKem768EncapsulateRaw(
  publicKey: Uint8Array
): Promise<{ cipherText: Uint8Array; sharedSecret: Uint8Array }> {
  if (publicKey.length !== MLKEM768_PUB_LEN) {
    throw new Error(`Invalid ML-KEM-768 public key length: ${publicKey.length}`);
  }
  if (await supportsWebCryptoMlkem768()) {
    try {
      const key = await (crypto.subtle.importKey as unknown as (
        format: string,
        keyData: ArrayBuffer,
        algorithm: { name: string },
        extractable: boolean,
        keyUsages: string[]
      ) => Promise<CryptoKey>)(
        "raw-public",
        asBufferSource(publicKey),
        { name: "ML-KEM-768" },
        false,
        ["encapsulateBits"]
      );
      const subtle = crypto.subtle as SubtleCrypto & {
        encapsulateBits: (
          algorithm: { name: string },
          encapsulationKey: CryptoKey
        ) => Promise<{ ciphertext: ArrayBuffer; sharedKey: ArrayBuffer }>;
      };
      const res = await subtle.encapsulateBits({ name: "ML-KEM-768" }, key);
      return {
        cipherText: new Uint8Array(res.ciphertext),
        sharedSecret: new Uint8Array(res.sharedKey),
      };
    } catch {
      // Fall through to FIPS-203 @noble/post-quantum
    }
  }
  return ml_kem768.encapsulate(publicKey);
}

export function generateCompositeKeypair(seed?: {
  ed25519Seed?: Uint8Array;
  mldsa65Seed?: Uint8Array;
}): CompositeKeypair {
  const edSk = seed?.ed25519Seed ?? ed25519.utils.randomSecretKey();
  const edPk = ed25519.getPublicKey(edSk);
  const dsa = seed?.mldsa65Seed ? ml_dsa65.keygen(seed.mldsa65Seed) : ml_dsa65.keygen();
  return {
    ed25519PrivateKey: edSk,
    ed25519PublicKey: edPk,
    mldsa65PrivateKey: dsa.secretKey,
    mldsa65PublicKey: dsa.publicKey,
  };
}

export function generateXWingKeypair(): XWingKeypair {
  const xSk = x25519.utils.randomSecretKey();
  const xPk = x25519.getPublicKey(xSk);
  const kem = ml_kem768.keygen();
  return {
    x25519PrivateKey: xSk,
    x25519PublicKey: xPk,
    mlkem768PrivateKey: kem.secretKey,
    mlkem768PublicKey: kem.publicKey,
  };
}

export function hasWorkerIdentitySecrets(env: Env): boolean {
  return Boolean(
    (env.WORKER_SIGNING_KEY_ED25519 || env.WORKER_ED25519_PRIVATE_KEY) &&
      (env.WORKER_SIGNING_KEY_MLDSA65 || env.WORKER_MLDSA65_PRIVATE_KEY)
  );
}

export function loadWorkerIdentityFromEnv(env: Env): CompositeKeypair {
  const edSkB64 = env.WORKER_SIGNING_KEY_ED25519 || env.WORKER_ED25519_PRIVATE_KEY;
  const dsaSkB64 = env.WORKER_SIGNING_KEY_MLDSA65 || env.WORKER_MLDSA65_PRIVATE_KEY;
  if (!edSkB64 || !dsaSkB64) {
    throw new Error(
      "Worker identity keys missing from Cloudflare Secrets. Run `postkey-admin init` and upload via `wrangler secret put`."
    );
  }
  const edSk = base64UrlToBytes(edSkB64);
  const edPk = env.WORKER_ED25519_PUBLIC_KEY
    ? base64UrlToBytes(env.WORKER_ED25519_PUBLIC_KEY)
    : ed25519.getPublicKey(edSk);

  const rawDsaSk = base64UrlToBytes(dsaSkB64);
  let dsaSk: Uint8Array;
  let dsaPk: Uint8Array;
  if (rawDsaSk.length === 32) {
    // Preserve the 32-byte FIPS-204 seed so mlDsa65SignRaw can use native
    // Cloudflare WebCrypto `importKey("raw-seed")` (and falls back cleanly to
    // @noble/post-quantum keygen expansion when WebCrypto ML-DSA-65 is absent).
    dsaSk = rawDsaSk;
    dsaPk = env.WORKER_MLDSA65_PUBLIC_KEY
      ? base64UrlToBytes(env.WORKER_MLDSA65_PUBLIC_KEY)
      : ml_dsa65.keygen(rawDsaSk).publicKey;
  } else {
    dsaSk = rawDsaSk;
    dsaPk = env.WORKER_MLDSA65_PUBLIC_KEY
      ? base64UrlToBytes(env.WORKER_MLDSA65_PUBLIC_KEY)
      : ml_dsa65.getPublicKey(rawDsaSk);
  }

  return {
    ed25519PrivateKey: edSk,
    ed25519PublicKey: edPk,
    mldsa65PrivateKey: dsaSk,
    mldsa65PublicKey: dsaPk,
  };
}

export function computeWorkerPubFingerprint(
  ed25519Pub: Uint8Array,
  mldsa65Pub: Uint8Array
): string {
  const digest = sha256(
    encodeDeterministicCbor({
      domain: "postkey/v1/worker-pub-fingerprint",
      ed25519: ed25519Pub,
      ml_dsa_65: mldsa65Pub,
    })
  );
  return bytesToBase64Url(digest);
}

/**
 * Computes LAMPS composite pre-hash message M' matching postkey-signer byte-for-byte:
 * M' = b"postkey/v1/lamps-ed25519-mldsa65" || 0x00 || 0x0a || b"postkey/v1" || SHA-512(canonical_cbor)
 */
export function buildLampsPrehashMessage(canonicalCborBytes: Uint8Array): Uint8Array {
  return concatBytes(LAMPS_PREFIX, sha512(canonicalCborBytes));
}

export async function signCompositeTranscript(
  transcript: CborValue,
  keys: { ed25519PrivateKey: Uint8Array; mldsa65PrivateKey: Uint8Array }
): Promise<Uint8Array> {
  const cborBytes = encodeDeterministicCbor(transcript);
  const mPrime = buildLampsPrehashMessage(cborBytes);
  const edSig = ed25519.sign(mPrime, keys.ed25519PrivateKey);
  const dsaSig = await mlDsa65SignRaw(mPrime, keys.mldsa65PrivateKey);
  const combined = concatBytes(edSig, dsaSig);
  if (combined.length !== LAMPS_SIG_LEN) {
    throw new Error(`Unexpected composite signature length: ${combined.length}`);
  }
  return combined;
}

/**
 * Strict AND-combiner verification: fails closed if EITHER Ed25519 or ML-DSA-65 fails,
 * or if signature/public key lengths do not match exact FIPS/RFC specs.
 */
export async function verifyCompositeTranscript(
  transcript: CborValue,
  signature: Uint8Array,
  pubKeys: { ed25519PublicKey: Uint8Array; mldsa65PublicKey: Uint8Array }
): Promise<boolean> {
  if (
    signature.length !== LAMPS_SIG_LEN ||
    pubKeys.ed25519PublicKey.length !== ED25519_PUB_LEN ||
    pubKeys.mldsa65PublicKey.length !== MLDSA65_PUB_LEN
  ) {
    return false;
  }
  try {
    const cborBytes = encodeDeterministicCbor(transcript);
    const mPrime = buildLampsPrehashMessage(cborBytes);
    const edSig = signature.subarray(0, 64);
    const dsaSig = signature.subarray(64, LAMPS_SIG_LEN);
    const edOk = ed25519.verify(edSig, mPrime, pubKeys.ed25519PublicKey);
    const dsaOk = await mlDsa65VerifyRaw(dsaSig, mPrime, pubKeys.mldsa65PublicKey);
    return Boolean(edOk && dsaOk);
  } catch {
    return false;
  }
}

function u16be(n: number): Uint8Array {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}

function u64be(n: bigint): Uint8Array {
  const out = new Uint8Array(8);
  let v = n;
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Exact Encrypt-then-Sign payload hash matching `crates/postkey-signer/src/xwing_hpke.rs`:
 * SHA256(envelope_salt(16B) || u64be(enc_ct.len) || enc_ct || u64be(ciphertext.len) || ciphertext)
 */
export function computeEnvelopeSignaturePayloadHash(
  envelopeSalt: Uint8Array,
  encCt: Uint8Array,
  ciphertext: Uint8Array
): Uint8Array {
  return sha256(
    concatBytes(
      envelopeSalt,
      u64be(BigInt(encCt.length)),
      encCt,
      u64be(BigInt(ciphertext.length)),
      ciphertext
    )
  );
}

function hpkeLabeledExtract(salt: Uint8Array, label: string, ikm: Uint8Array): Uint8Array {
  return hkdfSha256Extract(
    salt,
    concatBytes(HPKE_V1_PREFIX, HPKE_SUITE_ID, utf8ToBytes(label), ikm)
  );
}

function hpkeLabeledExpand(
  prk: Uint8Array,
  label: string,
  info: Uint8Array,
  length: number
): Uint8Array {
  return hkdfSha256Expand(
    prk,
    concatBytes(u16be(length), HPKE_V1_PREFIX, HPKE_SUITE_ID, utf8ToBytes(label), info),
    length
  );
}

function hpkeKeyScheduleBase(
  sharedSecret: Uint8Array,
  info: Uint8Array
): { key: Uint8Array; baseNonce: Uint8Array } {
  const pskIdHash = hpkeLabeledExtract(EMPTY_BYTES, "psk_id_hash", EMPTY_BYTES);
  const infoHash = hpkeLabeledExtract(EMPTY_BYTES, "info_hash", info);
  const ctx = concatBytes(new Uint8Array([0x00]), pskIdHash, infoHash);
  const secret = hpkeLabeledExtract(sharedSecret, "secret", EMPTY_BYTES);
  const key = hpkeLabeledExpand(secret, "key", ctx, 32);
  const baseNonce = hpkeLabeledExpand(secret, "base_nonce", ctx, 12);
  return { key, baseNonce };
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i]!;
  return acc === 0;
}

export function buildEnvelopeAad(params: {
  worker_id: string;
  device_id: string;
  approval_id: string;
  sequence: number;
  expires_at: number;
}): Uint8Array {
  return encodeDeterministicCbor({
    approval_id: params.approval_id,
    device_id: params.device_id,
    domain: "postkey/v1/envelope-aad",
    expires_at: params.expires_at,
    sequence: params.sequence,
    version: PROTOCOL_VERSION,
    worker_id: params.worker_id,
  });
}

export async function sealApprovalEnvelope(params: {
  worker_id: string;
  device_id: string;
  approval_id: string;
  chain_id: number;
  sequence: number;
  expires_at: number;
  kem_key_version: number;
  recipientX25519Pub: Uint8Array;
  recipientMlkem768Pub: Uint8Array;
  workerKeys: { ed25519PrivateKey: Uint8Array; mldsa65PrivateKey: Uint8Array };
  plaintextPayload: CborValue;
}): Promise<SealedApprovalEnvelope> {
  if (
    params.recipientX25519Pub.length !== X25519_PUB_LEN ||
    params.recipientMlkem768Pub.length !== MLKEM768_PUB_LEN
  ) {
    throw new Error("Invalid recipient X-Wing public key lengths");
  }

  const plaintextCbor = encodeDeterministicCbor(params.plaintextPayload);
  const envelopeSalt = randomBytes(16);

  // X-Wing Encap (ML-KEM-768 + X25519 + SHA3-256 combiner)
  const { cipherText: ctM, sharedSecret: ssM } = await mlKem768EncapsulateRaw(
    params.recipientMlkem768Pub
  );
  const ephXSk = x25519.utils.randomSecretKey();
  const ctX = x25519.getPublicKey(ephXSk);
  const ssX = x25519.getSharedSecret(ephXSk, params.recipientX25519Pub);
  if (isAllZero(ssX)) {
    throw new Error("Rejected low-order X25519 public key");
  }

  const encCt = concatBytes(ctM, ctX);
  const sharedSecret = sha3_256(
    concatBytes(ssM, ssX, ctX, params.recipientX25519Pub, XWING_LABEL)
  );

  // RFC 9180 HPKE Base KeySchedule (derived base_nonce, NEVER static zero!)
  const hpkeInfo = concatBytes(utf8ToBytes("postkey/v1/envelope"), envelopeSalt);
  const { key, baseNonce } = hpkeKeyScheduleBase(sharedSecret, hpkeInfo);

  const aad = buildEnvelopeAad({
    worker_id: params.worker_id,
    device_id: params.device_id,
    approval_id: params.approval_id,
    sequence: params.sequence,
    expires_at: params.expires_at,
  });

  const aesKey = await crypto.subtle.importKey(
    "raw",
    asBufferSource(key),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: asBufferSource(baseNonce), additionalData: asBufferSource(aad) },
    aesKey,
    asBufferSource(plaintextCbor)
  );
  const ciphertext = new Uint8Array(ctBuf);

  // Encrypt-then-Sign matching Rust `xwing_hpke.rs`: sign ciphertext + enc_ct + salt BEFORE transport
  const payloadSha256 = computeEnvelopeSignaturePayloadHash(envelopeSalt, encCt, ciphertext);
  const workerSig = await signCompositeTranscript(
    {
      approval_id: params.approval_id,
      chain_id: params.chain_id,
      device_id: params.device_id,
      domain: "postkey/v1/worker-approval",
      expires_at: params.expires_at,
      payload_sha256: payloadSha256,
      sequence: params.sequence,
      version: PROTOCOL_VERSION,
      worker_id: params.worker_id,
    },
    params.workerKeys
  );

  return {
    suite: "xwing-hpke-sha256-aes256gcm-v1",
    version: PROTOCOL_VERSION,
    worker_id: params.worker_id,
    device_id: params.device_id,
    approval_id: params.approval_id,
    chain_id: params.chain_id,
    sequence: params.sequence,
    expires_at: params.expires_at,
    kem_key_version: params.kem_key_version,
    envelope_salt: bytesToBase64Url(envelopeSalt),
    enc_ct: bytesToBase64Url(encCt),
    ciphertext: bytesToBase64Url(ciphertext),
    worker_signature: bytesToBase64Url(workerSig),
  };
}

/**
 * Authenticate & open X-Wing HPKE envelope (Encrypt-then-Sign):
 * 1. Verifies Worker composite signature BEFORE X-Wing decapsulation & AES-GCM decryption!
 * 2. Decapsulates X-Wing KEM and decrypts AES-256-GCM with canonical CBOR AAD.
 * Used for cross-language test vector verification and Worker self-tests.
 */
export async function openApprovalEnvelope(params: {
  envelope: SealedApprovalEnvelope;
  chain_id: number;
  recipientKeys: XWingKeypair;
  workerPubKeys: { ed25519PublicKey: Uint8Array; mldsa65PublicKey: Uint8Array };
}): Promise<Uint8Array> {
  const { envelope } = params;
  if (envelope.suite !== "xwing-hpke-sha256-aes256gcm-v1" || envelope.version !== PROTOCOL_VERSION) {
    throw new Error("Unsupported envelope suite or version");
  }
  if (envelope.chain_id !== params.chain_id) {
    throw new Error("Envelope chain_id mismatch");
  }
  const envelopeSalt = base64UrlToBytes(envelope.envelope_salt);
  if (envelopeSalt.length !== 16) throw new Error("Invalid envelope_salt length");
  const encCt = base64UrlToBytes(envelope.enc_ct);
  if (encCt.length !== XWING_CT_LEN) {
    throw new Error(`Invalid X-Wing ciphertext length: ${encCt.length}`);
  }
  const ciphertext = base64UrlToBytes(envelope.ciphertext);

  // CRITICAL (Encrypt-then-Sign): Verify Worker composite signature BEFORE decapsulation/AEAD!
  const payloadSha256 = computeEnvelopeSignaturePayloadHash(envelopeSalt, encCt, ciphertext);
  const sigValid = await verifyCompositeTranscript(
    {
      approval_id: envelope.approval_id,
      chain_id: envelope.chain_id,
      device_id: envelope.device_id,
      domain: "postkey/v1/worker-approval",
      expires_at: envelope.expires_at,
      payload_sha256: payloadSha256,
      sequence: envelope.sequence,
      version: PROTOCOL_VERSION,
      worker_id: envelope.worker_id,
    },
    base64UrlToBytes(envelope.worker_signature),
    params.workerPubKeys
  );
  if (!sigValid) {
    throw new Error("Invalid Worker composite signature on approval envelope");
  }

  const ctM = encCt.subarray(0, MLKEM768_CT_LEN);
  const ctX = encCt.subarray(MLKEM768_CT_LEN, XWING_CT_LEN);

  const ssM = ml_kem768.decapsulate(ctM, params.recipientKeys.mlkem768PrivateKey);
  const ssX = x25519.getSharedSecret(params.recipientKeys.x25519PrivateKey, ctX);
  if (isAllZero(ssX)) {
    throw new Error("Low-order X25519 ephemeral key");
  }
  const sharedSecret = sha3_256(
    concatBytes(ssM, ssX, ctX, params.recipientKeys.x25519PublicKey, XWING_LABEL)
  );

  const hpkeInfo = concatBytes(utf8ToBytes("postkey/v1/envelope"), envelopeSalt);
  const { key, baseNonce } = hpkeKeyScheduleBase(sharedSecret, hpkeInfo);

  const aad = buildEnvelopeAad({
    worker_id: envelope.worker_id,
    device_id: envelope.device_id,
    approval_id: envelope.approval_id,
    sequence: envelope.sequence,
    expires_at: envelope.expires_at,
  });

  const aesKey = await crypto.subtle.importKey(
    "raw",
    asBufferSource(key),
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: asBufferSource(baseNonce), additionalData: asBufferSource(aad) },
    aesKey,
    asBufferSource(ciphertext)
  );
  return new Uint8Array(ptBuf);
}

// ============================================================================
// Pairing Cryptography (incorporating #11 & #12)
// ============================================================================

export function derivePairingMacKey(
  bootstrapSecret: Uint8Array,
  params: { worker_id: string; pairing_nonce: string; expires_at: number }
): Uint8Array {
  const salt = encodeDeterministicCbor({
    expires_at: params.expires_at,
    pairing_nonce: params.pairing_nonce,
    worker_id: params.worker_id,
  });
  return hkdfSha256(bootstrapSecret, salt, utf8ToBytes("postkey/v1/pair-mac"), 32);
}

export interface PairingBootstrapMacInput {
  worker_id: string;
  pairing_nonce: string;
  expires_at: number;
  device_id: string;
  device_auth_pub_ed25519: Uint8Array;
  device_auth_pub_mldsa65: Uint8Array;
  device_kem_pub_x25519: Uint8Array;
  device_kem_pub_mlkem768: Uint8Array;
  pocket_address: string;
  pocket_mode: PocketMode;
  pocket_pub_key: Uint8Array;
  factory_address?: string;
  backup_owner?: string;
  recovery_delay?: number;
  account_salt?: string;
}

export function computePairingBootstrapMac(
  macKey: Uint8Array,
  input: PairingBootstrapMacInput
): Uint8Array {
  const transcript: Record<string, CborValue> = {
    device_auth_pub_ed25519: input.device_auth_pub_ed25519,
    device_auth_pub_mldsa65: input.device_auth_pub_mldsa65,
    device_id: input.device_id,
    device_kem_pub_mlkem768: input.device_kem_pub_mlkem768,
    device_kem_pub_x25519: input.device_kem_pub_x25519,
    domain: "postkey/v1/pair-bootstrap",
    expires_at: input.expires_at,
    pairing_nonce: input.pairing_nonce,
    pocket_address: input.pocket_address.toLowerCase(),
    pocket_mode: input.pocket_mode,
    pocket_pub_key: input.pocket_pub_key,
    worker_id: input.worker_id,
  };
  if (input.factory_address) transcript["factory_address"] = input.factory_address.toLowerCase();
  if (input.backup_owner) transcript["backup_owner"] = input.backup_owner.toLowerCase();
  if (input.recovery_delay !== undefined) transcript["recovery_delay"] = input.recovery_delay;
  if (input.account_salt) transcript["account_salt"] = input.account_salt.toLowerCase();
  return hmacSha256(macKey, encodeDeterministicCbor(transcript));
}

export function verifyPairingBootstrapMac(
  macKey: Uint8Array,
  input: PairingBootstrapMacInput,
  providedMac: Uint8Array
): boolean {
  if (providedMac.length !== 32) return false;
  const expected = computePairingBootstrapMac(macKey, input);
  return constantTimeEqual(expected, providedMac);
}

export function computePairingCommitmentCode(params: {
  worker_id: string;
  pairing_nonce: string;
  worker_challenge_nonce: string;
  device_id: string;
  pocket_address: string;
}): string {
  const hash = sha256(
    encodeDeterministicCbor({
      device_id: params.device_id,
      domain: "postkey/v1/pair-commitment",
      pairing_nonce: params.pairing_nonce,
      pocket_address: params.pocket_address.toLowerCase(),
      worker_challenge_nonce: params.worker_challenge_nonce,
      worker_id: params.worker_id,
    })
  );
  // 6 decimal digits formatted as XXX-XXX for human verification across CLI & phone
  const num = ((hash[0]! << 16) | (hash[1]! << 8) | hash[2]!) % 1_000_000;
  const str = num.toString().padStart(6, "0");
  return `${str.slice(0, 3)}-${str.slice(3)}`;
}

export function buildWalletPopTranscript(params: {
  worker_id: string;
  pairing_nonce: string;
  worker_challenge_nonce: string;
  device_id: string;
  pocket_address: string;
  pocket_mode: PocketMode;
  factory_address?: string;
  backup_owner?: string;
  recovery_delay?: number;
  account_salt?: string;
}): Uint8Array {
  // Matches `PairingPopTranscript` in `crates/postkey-types/src/wire.rs` & `fixtures/pairing.v1.json` byte-for-byte!
  const map: Record<string, CborValue> = {
    device_id: params.device_id,
    domain: "postkey/v1/pair-pop",
    pairing_nonce: params.pairing_nonce,
    pocket_address: params.pocket_address.toLowerCase(),
    pocket_mode: params.pocket_mode,
    worker_challenge_nonce: params.worker_challenge_nonce,
    worker_id: params.worker_id,
  };
  if (params.pocket_mode === "smart_account") {
    if (params.factory_address) map["factory_address"] = params.factory_address.toLowerCase();
    if (params.backup_owner) map["backup_owner"] = params.backup_owner.toLowerCase();
    if (params.recovery_delay !== undefined) map["recovery_delay"] = params.recovery_delay;
    if (params.account_salt) map["account_salt"] = params.account_salt.toLowerCase();
  }
  return encodeDeterministicCbor(map);
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = 0; i < bytes.length; i++) {
    result = (result << 8n) | BigInt(bytes[i]!);
  }
  return result;
}

export function deriveEvmAddressFromUncompressedPubKey(uncompressedPubKey: Uint8Array): string {
  if (uncompressedPubKey.length !== 65 || uncompressedPubKey[0] !== 0x04) {
    throw new Error("Expected 65-byte uncompressed secp256k1 public key");
  }
  const hash = keccak256(uncompressedPubKey.subarray(1));
  return `0x${bytesToHex(hash.subarray(12))}`;
}

/**
 * Verifies EIP-191 secp256k1 Wallet Proof-of-Possession signature (65 bytes: r||s||v),
 * enforces low-s anti-malleability, recovers address, and asserts match with pocket_address.
 */
export function verifySecp256k1Eip191Pop(
  transcriptCbor: Uint8Array,
  signature65: Uint8Array,
  expectedAddress: string
): boolean {
  if (signature65.length !== 65) return false;
  try {
    const rBytes = signature65.subarray(0, 32);
    const sBytes = signature65.subarray(32, 64);
    const vRaw = signature65[64]!;
    let recovery: number;
    if (vRaw === 0 || vRaw === 1) recovery = vRaw;
    else if (vRaw === 27 || vRaw === 28) recovery = vRaw - 27;
    else return false;

    const r = bytesToBigInt(rBytes);
    const s = bytesToBigInt(sBytes);
    if (r === 0n || s === 0n || s > SECP256K1_HALF_N) return false;

    const prefix = utf8ToBytes(`\x19Ethereum Signed Message:\n${transcriptCbor.length}`);
    const digest = keccak256(concatBytes(prefix, transcriptCbor));

    // @noble/curves secp256k1 expects recovered format: recovery(1) || r(32) || s(32)
    const recoveredSig = concatBytes(new Uint8Array([recovery]), rBytes, sBytes);
    const pubCompressed = secp256k1.recoverPublicKey(recoveredSig, digest, { prehash: false });
    const uncompressed = secp256k1.Point.fromBytes(pubCompressed).toBytes(false);
    const recoveredAddr = deriveEvmAddressFromUncompressedPubKey(uncompressed);
    return recoveredAddr.toLowerCase() === expectedAddress.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * Helper to create an EIP-191 secp256k1 PoP signature (used in tests and tooling).
 */
export function signSecp256k1Eip191Pop(
  transcriptCbor: Uint8Array,
  privateKey32: Uint8Array
): Uint8Array {
  const prefix = utf8ToBytes(`\x19Ethereum Signed Message:\n${transcriptCbor.length}`);
  const digest = keccak256(concatBytes(prefix, transcriptCbor));
  const recovered = secp256k1.sign(digest, privateKey32, {
    prehash: false,
    format: "recovered",
    lowS: true,
  });
  // Convert recovery(1)||r(32)||s(32) -> Ethereum r(32)||s(32)||v(27/28)
  const v = recovered[0]! + 27;
  return concatBytes(recovered.subarray(1, 65), new Uint8Array([v]));
}

/**
 * Verifies P-256 (secp256r1) Wallet PoP signature (64B raw r||s) against pocket_pub_key
 * (65B uncompressed 0x04||x||y OR 64B x||y) with strict low-s malleability check.
 */
export function verifyP256Pop(
  transcriptCbor: Uint8Array,
  signature64: Uint8Array,
  pocketPubKey: Uint8Array
): boolean {
  if (signature64.length !== 64) return false;
  let pub65: Uint8Array;
  if (pocketPubKey.length === 65 && pocketPubKey[0] === 0x04) {
    pub65 = pocketPubKey;
  } else if (pocketPubKey.length === 64) {
    pub65 = concatBytes(new Uint8Array([0x04]), pocketPubKey);
  } else {
    return false;
  }
  try {
    const r = bytesToBigInt(signature64.subarray(0, 32));
    const s = bytesToBigInt(signature64.subarray(32, 64));
    if (r === 0n || s === 0n || s > P256_HALF_N) return false;
    const digest = sha256(transcriptCbor);
    return p256.verify(signature64, digest, pub65, { prehash: false, lowS: true });
  } catch {
    return false;
  }
}

export function signP256Pop(transcriptCbor: Uint8Array, privateKey32: Uint8Array): Uint8Array {
  const digest = sha256(transcriptCbor);
  return p256.sign(digest, privateKey32, { prehash: false, lowS: true });
}
