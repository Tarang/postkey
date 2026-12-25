import { bytesToUtf8, concatBytes, utf8ToBytes } from "./encoding.js";

export type CborValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | CborValue[]
  | { [key: string]: CborValue | undefined };

function encodeHead(majorType: number, value: bigint): Uint8Array {
  const mt = (majorType & 0x07) << 5;
  if (value < 0n) throw new Error("CBOR head value must be non-negative");
  if (value < 24n) {
    return new Uint8Array([mt | Number(value)]);
  }
  if (value <= 0xffn) {
    return new Uint8Array([mt | 24, Number(value)]);
  }
  if (value <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = mt | 25;
    out[1] = Number((value >> 8n) & 0xffn);
    out[2] = Number(value & 0xffn);
    return out;
  }
  if (value <= 0xffffffffn) {
    const out = new Uint8Array(5);
    out[0] = mt | 26;
    out[1] = Number((value >> 24n) & 0xffn);
    out[2] = Number((value >> 16n) & 0xffn);
    out[3] = Number((value >> 8n) & 0xffn);
    out[4] = Number(value & 0xffn);
    return out;
  }
  if (value <= 0xffffffffffffffffn) {
    const out = new Uint8Array(9);
    out[0] = mt | 27;
    for (let i = 0; i < 8; i++) {
      out[8 - i] = Number((value >> BigInt(i * 8)) & 0xffn);
    }
    return out;
  }
  throw new Error("CBOR integer exceeds 64-bit unsigned range");
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    const diff = a[i]! - b[i]!;
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

/**
 * Strict RFC 8949 §4.2 deterministic CBOR encoder:
 * - Shortest-length integer encodings
 * - Definite-length arrays and maps only
 * - Map keys sorted by bytewise lexicographical order of CBOR-encoded keys
 * - Rejects non-integer floating point numbers (zero floats in protocol/money transcripts!)
 */
export function encodeDeterministicCbor(value: CborValue): Uint8Array {
  if (value === null) {
    return new Uint8Array([0xf6]);
  }
  if (typeof value === "boolean") {
    return new Uint8Array([value ? 0xf5 : 0xf4]);
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new Error(`Non-integer or unsafe float rejected in deterministic CBOR: ${value}`);
    }
    const bi = BigInt(value);
    if (bi >= 0n) return encodeHead(0, bi);
    return encodeHead(1, -1n - bi);
  }
  if (typeof value === "bigint") {
    if (value >= 0n) return encodeHead(0, value);
    return encodeHead(1, -1n - value);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeHead(2, BigInt(value.length)), value);
  }
  if (typeof value === "string") {
    const bytes = utf8ToBytes(value);
    return concatBytes(encodeHead(3, BigInt(bytes.length)), bytes);
  }
  if (Array.isArray(value)) {
    const encodedItems = value.map((item) => encodeDeterministicCbor(item));
    return concatBytes(encodeHead(4, BigInt(value.length)), ...encodedItems);
  }
  if (typeof value === "object") {
    const entries: Array<{ keyBytes: Uint8Array; valBytes: Uint8Array }> = [];
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      entries.push({
        keyBytes: encodeDeterministicCbor(k),
        valBytes: encodeDeterministicCbor(v),
      });
    }
    entries.sort((a, b) => compareBytes(a.keyBytes, b.keyBytes));
    // Verify no duplicate keys
    for (let i = 1; i < entries.length; i++) {
      if (compareBytes(entries[i - 1]!.keyBytes, entries[i]!.keyBytes) === 0) {
        throw new Error("Duplicate map key in deterministic CBOR");
      }
    }
    const chunks: Uint8Array[] = [encodeHead(5, BigInt(entries.length))];
    for (const e of entries) {
      chunks.push(e.keyBytes, e.valBytes);
    }
    return concatBytes(...chunks);
  }
  throw new Error(`Unsupported value type in deterministic CBOR: ${typeof value}`);
}

/**
 * Strict RFC 8949 §4.2 deterministic CBOR decoder:
 * Rejects non-canonical integer widths, indefinite lengths, out-of-order/duplicate map keys,
 * floats, and trailing bytes.
 */
export function decodeDeterministicCbor(bytes: Uint8Array): CborValue {
  let offset = 0;

  function readArg(ai: number): bigint {
    if (ai < 24) return BigInt(ai);
    if (ai === 24) {
      if (offset + 1 > bytes.length) throw new Error("CBOR truncated");
      const v = BigInt(bytes[offset++]!);
      if (v < 24n) throw new Error("Non-canonical CBOR 1-byte integer");
      return v;
    }
    if (ai === 25) {
      if (offset + 2 > bytes.length) throw new Error("CBOR truncated");
      const v = (BigInt(bytes[offset]!) << 8n) | BigInt(bytes[offset + 1]!);
      offset += 2;
      if (v <= 0xffn) throw new Error("Non-canonical CBOR 2-byte integer");
      return v;
    }
    if (ai === 26) {
      if (offset + 4 > bytes.length) throw new Error("CBOR truncated");
      let v = 0n;
      for (let i = 0; i < 4; i++) v = (v << 8n) | BigInt(bytes[offset++]!);
      if (v <= 0xffffn) throw new Error("Non-canonical CBOR 4-byte integer");
      return v;
    }
    if (ai === 27) {
      if (offset + 8 > bytes.length) throw new Error("CBOR truncated");
      let v = 0n;
      for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(bytes[offset++]!);
      if (v <= 0xffffffffn) throw new Error("Non-canonical CBOR 8-byte integer");
      return v;
    }
    throw new Error(`Disallowed CBOR additional info: ${ai}`);
  }

  function decodeItem(): CborValue {
    if (offset >= bytes.length) throw new Error("CBOR unexpected EOF");
    const initial = bytes[offset++]!;
    const mt = initial >> 5;
    const ai = initial & 0x1f;

    switch (mt) {
      case 0: {
        const val = readArg(ai);
        return val <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(val) : val;
      }
      case 1: {
        const val = -1n - readArg(ai);
        return val >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(val) : val;
      }
      case 2: {
        const len = Number(readArg(ai));
        if (offset + len > bytes.length) throw new Error("CBOR byte string truncated");
        const slice = bytes.slice(offset, offset + len);
        offset += len;
        return slice;
      }
      case 3: {
        const len = Number(readArg(ai));
        if (offset + len > bytes.length) throw new Error("CBOR text string truncated");
        const slice = bytes.slice(offset, offset + len);
        offset += len;
        return bytesToUtf8(slice);
      }
      case 4: {
        const count = Number(readArg(ai));
        const arr: CborValue[] = [];
        for (let i = 0; i < count; i++) arr.push(decodeItem());
        return arr;
      }
      case 5: {
        const count = Number(readArg(ai));
        const obj: Record<string, CborValue> = {};
        let prevKeyBytes: Uint8Array | null = null;
        for (let i = 0; i < count; i++) {
          const keyStart = offset;
          const key = decodeItem();
          if (typeof key !== "string") {
            throw new Error("CBOR map key must be a text string in postkey/v1");
          }
          const keyBytes = bytes.slice(keyStart, offset);
          if (prevKeyBytes && compareBytes(prevKeyBytes, keyBytes) >= 0) {
            throw new Error("Non-canonical CBOR map key ordering or duplicate key");
          }
          prevKeyBytes = keyBytes;
          obj[key] = decodeItem();
        }
        return obj;
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22) return null;
        throw new Error(`Unsupported CBOR simple/float value: ${ai}`);
      }
      default:
        throw new Error(`Unsupported CBOR major type: ${mt}`);
    }
  }

  const result = decodeItem();
  if (offset !== bytes.length) {
    throw new Error("Trailing bytes after CBOR value");
  }
  return result;
}
