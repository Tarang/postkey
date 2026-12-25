import { describe, expect, it } from "vitest";
import { p256 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import pairingFixture from "../../fixtures/pairing.v1.json" with { type: "json" };
import xwingFixture from "../../fixtures/crypto_xwing_hpke.v1.json" with { type: "json" };
import intentsFixture from "../../fixtures/intents_and_txs.v1.json" with { type: "json" };
import swapGuardFixture from "../../fixtures/swap_guard_userops.v1.json" with { type: "json" };
import { decodeDeterministicCbor, encodeDeterministicCbor } from "../src/crypto/cbor.js";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  hexToBytes,
  randomBytes,
} from "../src/crypto/encoding.js";
import {
  computeCanonicalSmartAccountAddress,
  encodeErc20TransferCalldata,
  encodeSmartAccountExecuteGuardedSwap,
  encodeUnsignedEip1559Tx,
  requirePinnedFactoryAddress,
  requirePinnedSwapGuardAddress,
} from "../src/crypto/evm-tx.js";
import {
  buildWalletPopTranscript,
  computePairingBootstrapMac,
  computePairingCommitmentCode,
  computeWorkerPubFingerprint,
  deriveEvmAddressFromUncompressedPubKey,
  derivePairingMacKey,
  generateCompositeKeypair,
  generateXWingKeypair,
  LAMPS_SIG_LEN,
  openApprovalEnvelope,
  sealApprovalEnvelope,
  signCompositeTranscript,
  signP256Pop,
  signSecp256k1Eip191Pop,
  verifyCompositeTranscript,
  verifyP256Pop,
  verifySecp256k1Eip191Pop,
} from "../src/crypto/pq.js";
import { generateBootstrapBundle, generatePairingQrPayload } from "../scripts/postkey-admin.js";
import type { Env, SealedApprovalEnvelope } from "../src/types.js";

describe("Deterministic CBOR (RFC 8949 §4.2)", () => {
  it("sorts map keys strictly by CBOR-encoded key byte order (length-first then lex) and round-trips", () => {
    const encoded = encodeDeterministicCbor({
      zz: 1,
      a: 2,
      bb: 3,
      aa: 4,
      nested: { b: true, a: new Uint8Array([0xde, 0xad]) },
    });
    const decoded = decodeDeterministicCbor(encoded) as Record<string, unknown>;
    expect(Object.keys(decoded)).toEqual(["a", "aa", "bb", "zz", "nested"]);
  });

  it("rejects floats, non-canonical overlong integers, out-of-order keys, and trailing bytes", () => {
    expect(() => encodeDeterministicCbor({ amount: 1.5 })).toThrow(/float/i);
    // Non-canonical 1-byte uint for value 5 (0x18 0x05 instead of 0x05)
    expect(() => decodeDeterministicCbor(new Uint8Array([0x18, 0x05]))).toThrow(/Non-canonical/i);
    // Out-of-order map keys {"b": 1, "a": 2}
    const badMap = new Uint8Array([0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02]);
    expect(() => decodeDeterministicCbor(badMap)).toThrow(/Non-canonical/i);
    // Trailing bytes
    expect(() => decodeDeterministicCbor(new Uint8Array([0x01, 0x00]))).toThrow(/Trailing/i);
  });
});

describe("LAMPS Composite Signatures (Ed25519 + ML-DSA-65 AND-combiner)", () => {
  it("produces exact 3373-byte signatures and fails closed if EITHER Ed25519 or ML-DSA-65 is tampered", async () => {
    const kp = generateCompositeKeypair();
    const transcript = {
      domain: "postkey/v1/test",
      sequence: 1,
      worker_id: "worker-1",
    };
    const sig = await signCompositeTranscript(transcript, kp);
    expect(sig.length).toBe(LAMPS_SIG_LEN);
    expect(await verifyCompositeTranscript(transcript, sig, kp)).toBe(true);

    // Tamper 1 bit in Ed25519 half (byte 10) -> MUST FAIL
    const tamperEd = new Uint8Array(sig);
    tamperEd[10] = (tamperEd[10] ?? 0) ^ 0x01;
    expect(await verifyCompositeTranscript(transcript, tamperEd, kp)).toBe(false);

    // Tamper 1 bit in ML-DSA-65 half (byte 100) -> MUST FAIL
    const tamperDsa = new Uint8Array(sig);
    tamperDsa[100] = (tamperDsa[100] ?? 0) ^ 0x01;
    expect(await verifyCompositeTranscript(transcript, tamperDsa, kp)).toBe(false);

    // Truncated signature -> MUST FAIL
    expect(await verifyCompositeTranscript(transcript, sig.subarray(0, 64), kp)).toBe(false);

    // Different transcript -> MUST FAIL
    expect(
      await verifyCompositeTranscript({ ...transcript, sequence: 2 }, sig, kp)
    ).toBe(false);
  });
});

describe("X-Wing (X25519 + ML-KEM-768) + RFC 9180 HPKE Base Approval Envelope", () => {
  it("seals and opens unsigned EIP-1559 tx bytes and rejects any AAD or signature tampering", async () => {
    const workerKeys = generateCompositeKeypair();
    const deviceKem = generateXWingKeypair();

    const unsignedTx = encodeUnsignedEip1559Tx({
      chainId: 84532,
      nonce: 7n,
      maxPriorityFeePerGas: 100_000_000n,
      maxFeePerGas: 500_000_000n,
      gasLimit: 75_000n,
      to: "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
      value: 0n,
      data: encodeErc20TransferCalldata("0x3333333333333333333333333333333333333333", 50_000_000n),
    });
    expect(unsignedTx[0]).toBe(0x02);

    const envelope = await sealApprovalEnvelope({
      worker_id: "postkey-test",
      device_id: "dev_1",
      approval_id: "a_01TEST",
      chain_id: 84532,
      sequence: 1,
      expires_at: 1900000000,
      kem_key_version: 1,
      recipientX25519Pub: deviceKem.x25519PublicKey,
      recipientMlkem768Pub: deviceKem.mlkem768PublicKey,
      workerKeys,
      plaintextPayload: {
        quote_id: "q_01TEST",
        tx_kind: "eip1559",
        unsigned_tx_bytes: unsignedTx,
      },
    });

    const openedCbor = await openApprovalEnvelope({
      envelope,
      chain_id: 84532,
      recipientKeys: deviceKem,
      workerPubKeys: workerKeys,
    });
    const opened = decodeDeterministicCbor(openedCbor) as {
      quote_id: string;
      unsigned_tx_bytes: Uint8Array;
    };
    expect(opened.quote_id).toBe("q_01TEST");
    expect(bytesToHex(opened.unsigned_tx_bytes)).toBe(bytesToHex(unsignedTx));

    // Encrypt-then-Sign: mutating ciphertext/sequence fails Worker signature check BEFORE decapsulation/AEAD!
    await expect(
      openApprovalEnvelope({
        envelope: { ...envelope, sequence: 2 },
        chain_id: 84532,
        recipientKeys: deviceKem,
        workerPubKeys: workerKeys,
      })
    ).rejects.toThrow(/signature/i);

    await expect(
      openApprovalEnvelope({
        envelope: { ...envelope, ciphertext: envelope.ciphertext.slice(0, -2) + "AA" },
        chain_id: 84532,
        recipientKeys: deviceKem,
        workerPubKeys: workerKeys,
      })
    ).rejects.toThrow(/signature/i);

    // Wrong chain_id in envelope check -> MUST FAIL before decapsulation!
    await expect(
      openApprovalEnvelope({
        envelope,
        chain_id: 421614,
        recipientKeys: deviceKem,
        workerPubKeys: workerKeys,
      })
    ).rejects.toThrow(/chain_id/i);
  });
});

describe("Wallet Proof-of-Possession & postkey-admin bootstrap", () => {
  it("verifies secp256k1 EIP-191 PoP and rejects high-s malleability or wrong key", () => {
    const sk = secp256k1.utils.randomSecretKey();
    const pub = secp256k1.getPublicKey(sk, false);
    const addr = deriveEvmAddressFromUncompressedPubKey(pub);
    const transcript = buildWalletPopTranscript({
      worker_id: "w1",
      pairing_nonce: "nonce123456789012",
      worker_challenge_nonce: "wch123456789012",
      device_id: "dev1",
      pocket_address: addr,
      pocket_mode: "eoa",
    });
    const sig = signSecp256k1Eip191Pop(transcript, sk);
    expect(verifySecp256k1Eip191Pop(transcript, sig, addr)).toBe(true);
    expect(
      verifySecp256k1Eip191Pop(transcript, sig, "0x9999999999999999999999999999999999999999")
    ).toBe(false);

    // Malleate s -> n - s (high-s) MUST be rejected
    const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    let s = 0n;
    for (let i = 32; i < 64; i++) s = (s << 8n) | BigInt(sig[i]!);
    const highS = n - s;
    const malleated = new Uint8Array(sig);
    let tmp = highS;
    for (let i = 63; i >= 32; i--) {
      malleated[i] = Number(tmp & 0xffn);
      tmp >>= 8n;
    }
    malleated[64] = sig[64] === 27 ? 28 : 27;
    expect(verifySecp256k1Eip191Pop(transcript, malleated, addr)).toBe(false);
  });

  it("derives canonical PostkeySmartAccount initCodeHash & CREATE2 address strictly server-side matching #18 golden vector + executeGuardedSwap selector", () => {
    // Golden vector from contracts/abi/postkey-contracts.v1.json (NO caller-supplied init_code_hash!)
    const goldenQx = new Uint8Array(
      "f5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e"
        .match(/.{2}/g)!
        .map((h) => parseInt(h, 16))
    );
    const goldenQy = new Uint8Array(
      "fe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd"
        .match(/.{2}/g)!
        .map((h) => parseInt(h, 16))
    );
    const goldenPub64 = new Uint8Array(64);
    goldenPub64.set(goldenQx, 0);
    goldenPub64.set(goldenQy, 32);

    const derived = computeCanonicalSmartAccountAddress({
      factoryAddress: "0x1111111111111111111111111111111111111111",
      pocketPubKey64: goldenPub64,
      backupOwner: "0x1ED6e200000000000000000000000000000057a9",
      recoveryDelay: 0n,
      userSaltHex: "0x00",
    });
    expect(derived.create2Salt).toBe(
      "0x4d271253650435c767b3c8888365451b4fdcc1765bd12fb3a944a8ce2bb855db"
    );
    expect(derived.initCodeHash).toBe(
      "0xa67c6b8c28b3eae94ce1379b55d5276176c0457b41e38c278bd069318cd1060c"
    );
    expect(derived.address.toLowerCase()).toBe(
      "0x424e7f25d3a5c5ec64e979589afb46ecc98763c1"
    );

    // Verify PostkeySmartAccount.executeGuardedSwap selector matches 0xd9ef606a
    const guardedSwapData = encodeSmartAccountExecuteGuardedSwap(
      "0x5555555555555555555555555555555555555555",
      {
        deadline: 1900000000n,
        tokenIn: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        tokenOut: "0x0000000000000000000000000000000000000000",
        amountIn: 50_000_000n,
        maxSpend: 50_000_000n,
        minGain: 15_000_000_000_000_000n,
        router: "0x0000000000001ff3684f28c67538d4d072c22734",
        allowanceTarget: "0x0000000000001ff3684f28c67538d4d072c22734",
        routerCalldata: new Uint8Array([0x5c, 0x11, 0xd7, 0x95]),
      }
    );
    expect(bytesToHex(guardedSwapData.subarray(0, 4))).toBe("d9ef606a");

    const sk = p256.utils.randomSecretKey();
    const pub65 = p256.getPublicKey(sk, false);
    const factory = "0x1111111111111111111111111111111111111111";
    const backup = "0x2222222222222222222222222222222222222222";
    const salt = `0x${bytesToHex(randomBytes(32))}`;
    const addr = computeCanonicalSmartAccountAddress({
      factoryAddress: factory,
      pocketPubKey64: pub65.subarray(1, 65),
      backupOwner: backup,
      recoveryDelay: 0n,
      userSaltHex: salt,
    }).address;
    const transcript = buildWalletPopTranscript({
      worker_id: "w1",
      pairing_nonce: "nonce123456789012",
      worker_challenge_nonce: "wch123456789012",
      device_id: "dev1",
      pocket_address: addr,
      pocket_mode: "smart_account",
      factory_address: factory,
      backup_owner: backup,
      account_salt: salt,
    });
    const sig = signP256Pop(transcript, sk);
    expect(verifyP256Pop(transcript, sig, pub65)).toBe(true);

    const bundle = generateBootstrapBundle("postkey-prod-1");
    expect(bundle.wrangler_commands.some((c) => c.includes("wrangler secret put BOOTSTRAP_SECRET"))).toBe(true);
    // Every Cloudflare Workers secret must fit within Cloudflare's 5,120-byte text binding limit (code 10054)
    for (const [key, val] of Object.entries(bundle.secrets)) {
      expect(val.length, `${key} exceeds Cloudflare 5KB secret limit`).toBeLessThanOrEqual(5120);
    }
    expect(base64UrlToBytes(bundle.secrets.WORKER_SIGNING_KEY_MLDSA65).length).toBe(32);
    const qr = generatePairingQrPayload({
      workerUrl: "https://wallet.example.com",
      workerId: bundle.worker_id,
      bootstrapSecretB64: bundle.secrets.BOOTSTRAP_SECRET,
      workerPubFingerprint: bundle.worker_pub_fingerprint,
      ttlSeconds: 300,
    });
    expect(JSON.stringify(qr)).not.toContain(bundle.secrets.BOOTSTRAP_SECRET);
    expect(qr.mac_key).not.toBe(bundle.secrets.BOOTSTRAP_SECRET);

    // Fail-closed contract address configuration (never fall back to dummy 0x1111/0x5555!)
    expect(() => requirePinnedFactoryAddress({} as Env)).toThrow(/POSTKEY_ACCOUNT_FACTORY_ADDRESS/);
    expect(() => requirePinnedSwapGuardAddress({} as Env)).toThrow(/SWAP_GUARD_ADDRESS/);
  });
});

describe("Cross-Language Golden Fixture Parity (Worker TS <-> Rust postkey-core)", () => {
  it("matches fixtures/pairing.v1.json byte-for-byte (mac_key, bootstrap_mac, commitment, PoP CBOR + sig, worker_pub_fingerprint)", () => {
    const bootstrapSecret = hexToBytes(pairingFixture.bootstrap_secret_hex);
    const decodedBootstrap = decodeDeterministicCbor(
      hexToBytes(pairingFixture.bootstrap_payload_cbor_hex)
    ) as {
      worker_id: string;
      pairing_nonce: string;
      expires_at: number;
      device_id: string;
      device_auth_pub_ed25519: Uint8Array;
      device_auth_pub_mldsa65: Uint8Array;
      device_kem_pub_x25519: Uint8Array;
      device_kem_pub_mlkem768: Uint8Array;
      pocket_address: string;
      pocket_mode: "eoa" | "smart_account";
      pocket_pub_key: Uint8Array;
    };

    const macKey = derivePairingMacKey(bootstrapSecret, {
      worker_id: decodedBootstrap.worker_id,
      pairing_nonce: decodedBootstrap.pairing_nonce,
      expires_at: decodedBootstrap.expires_at,
    });
    expect(bytesToBase64Url(macKey)).toBe(pairingFixture.mac_key_b64u);

    const mac = computePairingBootstrapMac(macKey, {
      worker_id: decodedBootstrap.worker_id,
      pairing_nonce: decodedBootstrap.pairing_nonce,
      expires_at: decodedBootstrap.expires_at,
      device_id: decodedBootstrap.device_id,
      device_auth_pub_ed25519: decodedBootstrap.device_auth_pub_ed25519,
      device_auth_pub_mldsa65: decodedBootstrap.device_auth_pub_mldsa65,
      device_kem_pub_x25519: decodedBootstrap.device_kem_pub_x25519,
      device_kem_pub_mlkem768: decodedBootstrap.device_kem_pub_mlkem768,
      pocket_address: decodedBootstrap.pocket_address,
      pocket_mode: decodedBootstrap.pocket_mode,
      pocket_pub_key: decodedBootstrap.pocket_pub_key,
    });
    expect(bytesToBase64Url(mac)).toBe(pairingFixture.bootstrap_mac_b64u);

    const commitment = computePairingCommitmentCode({
      worker_id: pairingFixture.pop_transcript.worker_id,
      pairing_nonce: pairingFixture.pop_transcript.pairing_nonce,
      worker_challenge_nonce: pairingFixture.pop_transcript.worker_challenge_nonce,
      device_id: pairingFixture.pop_transcript.device_id,
      pocket_address: pairingFixture.pop_transcript.pocket_address,
    });
    expect(commitment).toBe(pairingFixture.pairing_commitment_code);

    const popCbor = buildWalletPopTranscript({
      worker_id: pairingFixture.pop_transcript.worker_id,
      pairing_nonce: pairingFixture.pop_transcript.pairing_nonce,
      worker_challenge_nonce: pairingFixture.pop_transcript.worker_challenge_nonce,
      device_id: pairingFixture.pop_transcript.device_id,
      pocket_address: pairingFixture.pop_transcript.pocket_address,
      pocket_mode: pairingFixture.pop_transcript.pocket_mode as "eoa",
    });
    expect(bytesToHex(popCbor)).toBe(pairingFixture.pop_transcript_cbor_hex);
    expect(
      verifySecp256k1Eip191Pop(
        popCbor,
        hexToBytes(pairingFixture.wallet_pop_sig_hex),
        pairingFixture.pop_transcript.pocket_address
      )
    ).toBe(true);

    const workerFp = computeWorkerPubFingerprint(
      hexToBytes(xwingFixture.worker_public_key.ed25519_hex),
      hexToBytes(xwingFixture.worker_public_key.ml_dsa_65_hex)
    );
    expect(workerFp).toBe(pairingFixture.worker_pub_fingerprint_b64u);
  });

  it("opens Rust-sealed X-Wing HPKE + LAMPS envelope from fixtures/crypto_xwing_hpke.v1.json byte-for-byte", async () => {
    const x25519Sk = hexToBytes(xwingFixture.recipient_x25519_secret_hex);
    const x25519Pk = x25519.getPublicKey(x25519Sk);
    const mlkemSeed = hexToBytes(xwingFixture.recipient_mlkem768_seed_hex);
    const mlkemKp = ml_kem768.keygen(mlkemSeed);

    expect(bytesToBase64Url(x25519Pk)).toBe(xwingFixture.recipient_public_key.x25519_b64u);
    expect(bytesToBase64Url(mlkemKp.publicKey)).toBe(
      xwingFixture.recipient_public_key.ml_kem_768_b64u
    );

    const openedCbor = await openApprovalEnvelope({
      envelope: xwingFixture.sealed_envelope as SealedApprovalEnvelope,
      chain_id: xwingFixture.sealed_envelope.chain_id,
      recipientKeys: {
        x25519PublicKey: x25519Pk,
        x25519PrivateKey: x25519Sk,
        mlkem768PublicKey: mlkemKp.publicKey,
        mlkem768PrivateKey: mlkemKp.secretKey,
      },
      workerPubKeys: {
        ed25519PublicKey: hexToBytes(xwingFixture.worker_public_key.ed25519_hex),
        mldsa65PublicKey: hexToBytes(xwingFixture.worker_public_key.ml_dsa_65_hex),
      },
    });
    const decoded = decodeDeterministicCbor(openedCbor);
    expect(decoded).toEqual(xwingFixture.expected_decrypted_payload);
  });

  it("matches fixtures/intents_and_txs.v1.json and fixtures/swap_guard_userops.v1.json calldata byte-for-byte", () => {
    // Unsigned EIP-1559 ERC-20 transfer RLP exact match
    const unsignedErc20 = encodeUnsignedEip1559Tx({
      chainId: 84532,
      nonce: 0n,
      maxPriorityFeePerGas: 1_000_000n,
      maxFeePerGas: 2_000_000n,
      gasLimit: 65_000n,
      to: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
      value: 0n,
      data: encodeErc20TransferCalldata("0x1111111111111111111111111111111111111111", 25_000_000n),
    });
    expect(`0x${bytesToHex(unsignedErc20)}`).toBe(
      intentsFixture.valid_erc20_transfer.unsigned_eip1559_rlp_hex
    );

    // PostkeySmartAccount.executeGuardedSwap calldata exact match
    const guardedSwap = encodeSmartAccountExecuteGuardedSwap(
      "0x5555555555555555555555555555555555555555",
      {
        deadline: 1_800_000_000n,
        tokenIn: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        tokenOut: "0x0000000000000000000000000000000000000000",
        amountIn: 100_000_000n,
        maxSpend: 100_000_000n,
        minGain: 25_000_000_000_000_000n,
        router: "0x0000000000001ff3684f28c67538d4d072c22734",
        allowanceTarget: "0x0000000000001ff3684f28c67538d4d072c22734",
        routerCalldata: hexToBytes("0xdeadbeef0102"),
      }
    );
    expect(`0x${bytesToHex(guardedSwap)}`).toBe(
      swapGuardFixture.valid_single_call_guarded_swap_calldata_hex
    );
  });
});
