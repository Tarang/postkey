import { sha256 as nobleSha256, sha512 as nobleSha512 } from "@noble/hashes/sha2.js";
import { sha3_256 as nobleSha3_256, keccak_256 as nobleKeccak256 } from "@noble/hashes/sha3.js";
import { hmac as nobleHmac } from "@noble/hashes/hmac.js";
import { hkdf as nobleHkdf, extract as nobleHkdfExtract, expand as nobleHkdfExpand } from "@noble/hashes/hkdf.js";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

export function utf8ToBytes(str: string): Uint8Array {
  return TEXT_ENCODER.encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return TEXT_DECODER.decode(bytes);
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(input: string): Uint8Array {
  const cleaned = input.trim();
  if (!/^[A-Za-z0-9_-]*$/.test(cleaned)) {
    throw new Error("Invalid base64url string");
  }
  const padLen = (4 - (cleaned.length % 4)) % 4;
  const b64 = cleaned.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array, prefix = false): string {
  let hex = prefix ? "0x" : "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

export function sha512(data: Uint8Array): Uint8Array {
  return nobleSha512(data);
}

export function sha3_256(data: Uint8Array): Uint8Array {
  return nobleSha3_256(data);
}

export function keccak256(data: Uint8Array): Uint8Array {
  return nobleKeccak256(data);
}

export function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return nobleHmac(nobleSha256, key, data);
}

export function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array | undefined,
  info: Uint8Array | undefined,
  length: number
): Uint8Array {
  return nobleHkdf(nobleSha256, ikm, salt, info, length);
}

export function hkdfSha256Extract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  return nobleHkdfExtract(nobleSha256, ikm, salt);
}

export function hkdfSha256Expand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  return nobleHkdfExpand(nobleSha256, prk, info, length);
}

export function randomId(prefix: string, byteLength = 16): string {
  const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  const now = BigInt(Date.now());
  // 48-bit timestamp prefix (10 Crockford base32 chars) + random suffix for ULID-like monotonicity
  let tsPart = "";
  let t = now;
  for (let i = 0; i < 10; i++) {
    tsPart = alphabet[Number(t & 31n)]! + tsPart;
    t >>= 5n;
  }
  const rnd = randomBytes(byteLength);
  let rndPart = "";
  for (let i = 0; i < rnd.length; i++) {
    rndPart += alphabet[rnd[i]! & 31]!;
  }
  return `${prefix}_${tsPart}${rndPart}`;
}

const REQUEST_CODE_WORDS = [
  "ANT", "ARC", "ASH", "BAY", "BEE", "BOX", "CAP", "COB",
  "DEW", "DOT", "ELK", "ELM", "FIG", "FIN", "FOX", "GEM",
  "ICE", "INK", "IVY", "JAW", "JET", "KEY", "KIT", "LAB",
  "LOG", "MAP", "MINT", "OAK", "OWL", "PAD", "PEA", "PIN",
  "RAY", "RED", "RIM", "SKY", "SUN", "TAG", "TEA", "TIN",
  "BLUE", "GOLD", "GRAY", "JADE", "LIME", "NAVY", "PLUM", "ROSE",
  "SAGE", "SAND", "TEAL", "ZINC", "PINE", "REED", "STAR", "WAVE",
  "WIND", "WREN", "FERN", "LAKE", "MESA", "PEAK", "RIFT", "VALE",
] as const;

/**
 * Plain human-readable Request Code for UX correlation between chat card and phone screen.
 * Makes ZERO security claims (never rendered with a green shield).
 */
export function generateRequestCode(): string {
  const r = randomBytes(4);
  const num = (r[0]! % 90) + 10; // 10..99
  const w1 = REQUEST_CODE_WORDS[r[1]! % REQUEST_CODE_WORDS.length]!;
  const w2 = REQUEST_CODE_WORDS[r[2]! % REQUEST_CODE_WORDS.length]!;
  return `${num}-${w1}-${w2}`;
}
