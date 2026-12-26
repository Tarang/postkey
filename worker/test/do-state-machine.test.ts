import { describe, expect, it } from "vitest";
import { env as baseEnv, runInDurableObject } from "cloudflare:test";
import { decodeDeterministicCbor } from "../src/crypto/cbor.js";
import { base64UrlToBytes, bytesToHex, hexToBytes } from "../src/crypto/encoding.js";
import { openApprovalEnvelope, verifyCompositeTranscript } from "../src/crypto/pq.js";
import { getCoordinatorStub } from "../src/do/coordinator.js";
import { verifyEventLogChain, type EventLogRow } from "../src/do/state-machine.js";
import { EvmRpcClient } from "../src/providers/rpc.js";
import { fetchPendingNonceHintForQuote } from "../src/routes/agent.js";
import { PROTOCOL_VERSION, type Env, type SealedApprovalEnvelope } from "../src/types.js";
import {
  createTestDevice,
  createTestWorkerEnv,
  mintStaticToken,
  pairTestDevice,
  signedDeviceFetch,
  workerFetch,
} from "./helpers.js";

describe("WalletCoordinatorDO State Machine, Reservations, Idempotency & Event Log", () => {
  it("runs complete EOA transfer lifecycle, opens sealed X-Wing envelope with EIP-1559 tx bytes, and verifies hash-chained signed event log", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token } = await mintStaticToken(env, device);

    // 1. Quote requires Idempotency-Key
    const noIdemResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        action: "transfer",
        chain: "base-sepolia",
        token: "USDC",
        recipient: "0x3333333333333333333333333333333333333333",
        amount: "50.00",
      }),
    });
    expect(noIdemResp.status).toBe(400);

    const quoteBody = {
      action: "transfer",
      chain: "base-sepolia",
      token: "USDC",
      recipient: "0x3333333333333333333333333333333333333333",
      amount: "50.00",
    };

    const quoteResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "idem-q-1",
      },
      body: JSON.stringify(quoteBody),
    });
    expect(quoteResp.status).toBe(201);
    const quote = (await quoteResp.json()) as { quote_id: string; amount_in_atomic: string };
    expect(quote.quote_id).toMatch(/^q_/);
    expect(quote.amount_in_atomic).toBe("50000000");

    // Exact idempotency replay returns identical quote_id
    const replayQuoteResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "idem-q-1",
      },
      body: JSON.stringify(quoteBody),
    });
    expect(replayQuoteResp.status).toBe(201);
    expect(((await replayQuoteResp.json()) as { quote_id: string }).quote_id).toBe(quote.quote_id);

    // Rust CLI QuoteRequest wire parity: transfer accepts `asset_in` + `amount_in` aliases!
    const cliTransferQuoteResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "idem-q-cli-alias",
      },
      body: JSON.stringify({
        action: "transfer",
        chain: "base-sepolia",
        asset_in: "USDC",
        amount_in: "12.50",
        recipient: "0x3333333333333333333333333333333333333333",
      }),
    });
    expect(cliTransferQuoteResp.status).toBe(201);
    const cliQuote = (await cliTransferQuoteResp.json()) as {
      quote_id: string;
      amount_in_atomic: string;
      action: string;
    };
    expect(cliQuote.action).toBe("transfer");
    expect(cliQuote.amount_in_atomic).toBe("12500000");

    // Same idempotency key with DIFFERENT payload -> 409 IDEMPOTENCY_CONFLICT
    const conflictResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "idem-q-1",
      },
      body: JSON.stringify({ ...quoteBody, amount: "75.00" }),
    });
    expect(conflictResp.status).toBe(409);

    // 2. Request approval
    const approvalResp = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "idem-a-1",
      },
      body: JSON.stringify({ quote_id: quote.quote_id, reason: "Pay vendor invoice #42" }),
    });
    expect(approvalResp.status).toBe(201);
    const approval = (await approvalResp.json()) as {
      approval_id: string;
      request_code: string;
      state: string;
      poll_after_ms: number;
    };
    expect(approval.state).toBe("PENDING_APPROVAL");
    expect(approval.request_code).toMatch(/^\d{2}-[A-Z]+-[A-Z]+$/);

    // UNIQUE(quote_id): reusing quote_id with a different Idempotency-Key MUST fail 409
    const dupQuoteUse = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "idem-a-duplicate-quote",
      },
      body: JSON.stringify({ quote_id: quote.quote_id }),
    });
    expect(dupQuoteUse.status).toBe(409);

    // 3. Phone fetches push-independent inbox & decrypts X-Wing HPKE envelope + verifies Worker sig!
    const inboxResp = await signedDeviceFetch(env, device, "GET", "/v1/device/inbox");
    expect(inboxResp.status).toBe(200);
    const inbox = (await inboxResp.json()) as {
      frozen: boolean;
      pending_approvals: Array<{
        approval_id: string;
        sealed_envelope: SealedApprovalEnvelope;
      }>;
    };
    expect(inbox.frozen).toBe(false);
    expect(inbox.pending_approvals.length).toBe(1);

    const envelope = inbox.pending_approvals[0]!.sealed_envelope;
    expect(envelope.suite).toBe("xwing-hpke-sha256-aes256gcm-v1");
    const plaintextCbor = await openApprovalEnvelope({
      envelope,
      chain_id: 84532,
      recipientKeys: device.kemKeys,
      workerPubKeys: {
        ed25519PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_ED25519_PUBLIC_KEY),
        mldsa65PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY),
      },
    });
    const decoded = decodeDeterministicCbor(plaintextCbor) as {
      tx_kind: string;
      unsigned_tx_bytes_hex: string;
      quote_id: string;
      approval_id: string;
      chain_id: number;
    };
    expect(decoded.tx_kind).toBe("eip1559");
    expect(decoded.unsigned_tx_bytes_hex.startsWith("0x02")).toBe(true); // EIP-1559 type byte!
    expect(decoded.quote_id).toBe(quote.quote_id);
    expect(decoded.approval_id).toBe(approval.approval_id);
    expect(decoded.chain_id).toBe(84532);

    // 4. Phone transitions SIGNING -> SIGNED -> SUBMITTED -> INCLUDED -> CONFIRMED -> FINALIZED
    const signingResp = await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/approvals/${approval.approval_id}/decision`,
      { decision: "signing" }
    );
    expect(signingResp.status).toBe(200);
    expect(((await signingResp.json()) as { state: string }).state).toBe("SIGNING");

    // Agent cancel MUST FAIL once in SIGNING!
    const lateCancel = await workerFetch(env, `/v1/approvals/${approval.approval_id}/cancel`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(lateCancel.status).toBe(409);

    const txHash = "0x" + "ab".repeat(32);
    const subResp = await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/approvals/${approval.approval_id}/decision`,
      { decision: "submitted", tx_hash: txHash, nonce: 0 }
    );
    expect(subResp.status).toBe(200);
    const subBody = (await subResp.json()) as { state: string; explorer_url: string };
    expect(subBody.state).toBe("SUBMITTED");
    expect(subBody.explorer_url).toBe(`https://sepolia.basescan.org/tx/${txHash}`);

    const finResp = await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/approvals/${approval.approval_id}/reconcile`,
      { state: "FINALIZED", tx_hash: txHash, block_number: 123456, confirmations: 6 }
    );
    expect(finResp.status).toBe(200);
    expect(((await finResp.json()) as { state: string }).state).toBe("FINALIZED");

    // Illegal transition from terminal FINALIZED -> REJECTED must fail 409
    const illegal = await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/approvals/${approval.approval_id}/decision`,
      { decision: "rejected" }
    );
    expect(illegal.status).toBe(409);

    // 5. Hash-chained event log integrity + Worker composite signature on head
    const eventsResp = await signedDeviceFetch(env, device, "GET", "/v1/device/events?since_seq=0&limit=50");
    expect(eventsResp.status).toBe(200);
    const eventsData = (await eventsResp.json()) as {
      events: EventLogRow[];
      head: { seq: number; event_hash: string; worker_signature: string };
    };
    expect(eventsData.events.length).toBeGreaterThanOrEqual(4);
    expect(verifyEventLogChain(eventsData.events)).toBe(true);
    const headSigOk = await verifyCompositeTranscript(
      {
        domain: "postkey/v1/event-head",
        event_hash: eventsData.head.event_hash,
        seq: eventsData.head.seq,
        version: PROTOCOL_VERSION,
        worker_id: env.WORKER_ID,
      },
      base64UrlToBytes(eventsData.head.worker_signature),
      {
        ed25519PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_ED25519_PUBLIC_KEY),
        mldsa65PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY),
      }
    );
    expect(headSigOk).toBe(true);
  });

  it("enforces max 1 pending approval per pocket per chain, coalesces identical intent, enforces daily cap & alarm() expiry release", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env, {
      MAX_DAILY_USD_MICROS: "500000000", // $500 daily cap
    });
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token } = await mintStaticToken(env, device);

    // Quote 1: $400 USDC on base-sepolia
    const q1 = (await (
      await workerFetch(env, "/v1/quotes", {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "q1" },
        body: JSON.stringify({
          action: "transfer",
          chain: "base-sepolia",
          token: "USDC",
          recipient: "0x4444444444444444444444444444444444444444",
          amount: "400.00",
        }),
      })
    ).json()) as { quote_id: string };

    const a1 = (await (
      await workerFetch(env, "/v1/approvals", {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "a1" },
        body: JSON.stringify({ quote_id: q1.quote_id }),
      })
    ).json()) as { approval_id: string };

    // Identical duplicate intent quote -> coalesces onto a1!
    const q1Dup = (await (
      await workerFetch(env, "/v1/quotes", {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "q1-dup" },
        body: JSON.stringify({
          action: "transfer",
          chain: "base-sepolia",
          token: "USDC",
          recipient: "0x4444444444444444444444444444444444444444",
          amount: "400.00",
        }),
      })
    ).json()) as { quote_id: string };

    const coalescedResp = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "a1-dup" },
      body: JSON.stringify({ quote_id: q1Dup.quote_id }),
    });
    expect(coalescedResp.status).toBe(200);
    const coalesced = (await coalescedResp.json()) as { approval_id: string; coalesced: boolean };
    expect(coalesced.approval_id).toBe(a1.approval_id);
    expect(coalesced.coalesced).toBe(true);

    // Different transfer on SAME chain while a1 is pending -> 409 PENDING_APPROVAL_EXISTS!
    const q2SameChain = (await (
      await workerFetch(env, "/v1/quotes", {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "q2" },
        body: JSON.stringify({
          action: "transfer",
          chain: "base-sepolia",
          token: "USDC",
          recipient: "0x5555555555555555555555555555555555555555",
          amount: "10.00",
        }),
      })
    ).json()) as { quote_id: string };

    const blockedSameChain = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "a2" },
      body: JSON.stringify({ quote_id: q2SameChain.quote_id }),
    });
    expect(blockedSameChain.status).toBe(409);

    // Different chain (arbitrum-sepolia) for $200 exceeds $500 daily cap ($400 reserved + $200 = $600) -> 403 POLICY_BLOCKED!
    const qArbOverCap = (await (
      await workerFetch(env, "/v1/quotes", {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "q-arb-200" },
        body: JSON.stringify({
          action: "transfer",
          chain: "arbitrum-sepolia",
          token: "USDC",
          recipient: "0x5555555555555555555555555555555555555555",
          amount: "200.00",
        }),
      })
    ).json()) as { quote_id: string };

    const capBlocked = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "a-arb-200" },
      body: JSON.stringify({ quote_id: qArbOverCap.quote_id }),
    });
    expect(capBlocked.status).toBe(403);

    // Expire a1 via DO alarm() and verify reservation is released so $200 succeeds!
    const stub = getCoordinatorStub(env);
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec(
        "UPDATE approvals SET expires_at = ? WHERE approval_id = ?",
        Math.floor(Date.now() / 1000) - 10,
        a1.approval_id
      );
    });
    await stub.fetch("http://do/internal/alarm/run", { method: "POST" });

    const a1Status = (await (
      await workerFetch(env, `/v1/approvals/${a1.approval_id}`, {
        headers: { authorization: `Bearer ${token}` },
      })
    ).json()) as { state: string };
    expect(a1Status.state).toBe("EXPIRED_UNSIGNED");

    // Now $200 succeeds because a1's $400 reservation was released!
    const afterExpiry = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "a-arb-200-retry" },
      body: JSON.stringify({ quote_id: qArbOverCap.quote_id }),
    });
    expect(afterExpiry.status).toBe(201);
  });

  it("supports Smart Account P-256 pairing + exact-input swap producing ERC-4337 PackedUserOperation inside sealed envelope", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("smart_account");
    await pairTestDevice(env, bootstrap, device);
    const { token } = await mintStaticToken(env, device);

    // Reject swap attempting to send output to third-party recipient!
    const badRecipientSwap = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "bad-swap" },
      body: JSON.stringify({
        action: "swap",
        chain: "base-sepolia",
        asset_in: "USDC",
        asset_out: "ETH",
        amount_in: "100.00",
        recipient: "0x9999999999999999999999999999999999999999",
      }),
    });
    expect(badRecipientSwap.status).toBe(403);

    // Valid exact-input swap -> recipient forced to own smart account pocket
    const qResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "swap-1" },
      body: JSON.stringify({
        action: "swap",
        chain: "base-sepolia",
        asset_in: "USDC",
        asset_out: "ETH",
        amount_in: "100.00",
        slippage_bps: 50,
      }),
    });
    expect(qResp.status).toBe(201);
    const q = (await qResp.json()) as {
      quote_id: string;
      swap_adapter: string;
      intent: {
        recipient: string;
        adapter: {
          adapter_id: string;
          protocol: string;
          router_address: string;
          allowance_target: string;
          swap_guard: string | null;
        };
      };
    };
    expect(q.intent.recipient).toBe(device.pocket_address.toLowerCase());
    expect(q.swap_adapter).toBe("zeroex-v2-base-sepolia");
    expect(q.intent.adapter).toEqual({
      adapter_id: "zeroex-v2-base-sepolia",
      protocol: "zero_ex_v2",
      router_address: "0x0000000000001ff3684f28c67538d4d072c22734",
      allowance_target: "0x0000000000001ff3684f28c67538d4d072c22734",
      swap_guard: "0x5555555555555555555555555555555555555555",
    });

    const aResp = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "swap-a-1" },
      body: JSON.stringify({ quote_id: q.quote_id }),
    });
    expect(aResp.status).toBe(201);
    const swapA = (await aResp.json()) as { approval_id: string };

    const inbox = (await (
      await signedDeviceFetch(env, device, "GET", "/v1/device/inbox")
    ).json()) as {
      pending_approvals: Array<{ approval_id: string; sealed_envelope: SealedApprovalEnvelope }>;
    };
    const swapItem = inbox.pending_approvals.find((p) => p.approval_id === swapA.approval_id)!;
    expect(swapItem).toBeDefined();
    const pt = await openApprovalEnvelope({
      envelope: swapItem.sealed_envelope,
      chain_id: 84532,
      recipientKeys: device.kemKeys,
      workerPubKeys: {
        ed25519PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_ED25519_PUBLIC_KEY),
        mldsa65PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY),
      },
    });
    const decoded = decodeDeterministicCbor(pt) as {
      tx_kind: string;
      unsigned_tx_bytes_hex: string;
    };
    expect(decoded.tx_kind).toBe("erc4337_v07");
    const userOp = JSON.parse(
      new TextDecoder().decode(hexToBytes(decoded.unsigned_tx_bytes_hex))
    ) as {
      sender: string;
      entry_point: string;
      call_data_hex: string;
      chain_id: number;
    };
    expect(userOp.sender).toBe(device.pocket_address.toLowerCase());
    expect(userOp.entry_point).toBe("0x0000000071727de22e5e9d8baf0edac6f37da032");
    expect(userOp.chain_id).toBe(84532);
    // Smart Account swap MUST encode PostkeySmartAccount.executeGuardedSwap (0xd9ef606a) with SwapGuard!
    expect(userOp.call_data_hex.startsWith("0xd9ef606a")).toBe(true);

    // Cancel ERC-20 swap so we can verify native ETH Smart Account swap & Smart Account transfer fee cap
    await signedDeviceFetch(
      env,
      device,
      "POST",
      `/v1/device/approvals/${swapA.approval_id}/decision`,
      { decision: "cancelled" }
    );

    // Native ETH Smart Account swap MUST set allowanceTarget = address(0) (SwapGuard.sol invariant!)
    const ethSwapQResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "eth-swap-1",
      },
      body: JSON.stringify({
        action: "swap",
        chain: "base-sepolia",
        asset_in: "ETH",
        asset_out: "USDC",
        amount_in: "0.05",
        slippage_bps: 50,
      }),
    });
    expect(ethSwapQResp.status).toBe(201);
    const ethSwapQ = (await ethSwapQResp.json()) as {
      quote_id: string;
      intent: { adapter: { allowance_target: string; swap_guard: string | null } };
    };
    expect(ethSwapQ.intent.adapter.allowance_target).toBe(
      "0x0000000000000000000000000000000000000000"
    );
    expect(ethSwapQ.intent.adapter.swap_guard).toBe("0x5555555555555555555555555555555555555555");

    const ethSwapAResp = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "eth-swap-a-1",
      },
      body: JSON.stringify({ quote_id: ethSwapQ.quote_id }),
    });
    expect(ethSwapAResp.status).toBe(201);
    const ethSwapA = (await ethSwapAResp.json()) as { approval_id: string };

    const ethSwapInbox = (await (
      await signedDeviceFetch(env, device, "GET", `/v1/device/approvals/${ethSwapA.approval_id}`)
    ).json()) as { sealed_envelope: SealedApprovalEnvelope };
    const ethSwapPt = await openApprovalEnvelope({
      envelope: ethSwapInbox.sealed_envelope,
      chain_id: 84532,
      recipientKeys: device.kemKeys,
      workerPubKeys: {
        ed25519PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_ED25519_PUBLIC_KEY),
        mldsa65PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY),
      },
    });
    const ethSwapDecoded = decodeDeterministicCbor(ethSwapPt) as {
      unsigned_tx_bytes_hex: string;
    };
    const ethSwapOp = JSON.parse(
      new TextDecoder().decode(hexToBytes(ethSwapDecoded.unsigned_tx_bytes_hex))
    ) as { call_data_hex: string };
    const callDataBytes = hexToBytes(ethSwapOp.call_data_hex);
    expect(ethSwapOp.call_data_hex.startsWith("0xd9ef606a")).toBe(true);
    // Word 7 of GuardedSwapParams tuple (bytes 292..324) is allowanceTarget -> MUST be 32 zero bytes!
    expect(Array.from(callDataBytes.subarray(292, 324)).every((b) => b === 0)).toBe(true);

    // Smart Account transfer fee cap MUST cover callGasLimit (>=120k) + verificationGasLimit (350k) + preVerificationGas (60k)!
    const saXferQResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "sa-xfer-1",
      },
      body: JSON.stringify({
        action: "transfer",
        chain: "arbitrum-sepolia",
        token: "ETH",
        recipient: "0x3333333333333333333333333333333333333333",
        amount: "0.01",
      }),
    });
    expect(saXferQResp.status).toBe(201);
    const saXferQ = (await saXferQResp.json()) as {
      quote_id: string;
      max_total_fee_native_atomic: string;
    };
    const saXferAResp = await workerFetch(env, "/v1/approvals", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "sa-xfer-a-1",
      },
      body: JSON.stringify({ quote_id: saXferQ.quote_id }),
    });
    expect(saXferAResp.status).toBe(201);
    const saXferA = (await saXferAResp.json()) as { approval_id: string };
    const saXferDetail = (await (
      await signedDeviceFetch(env, device, "GET", `/v1/device/approvals/${saXferA.approval_id}`)
    ).json()) as { sealed_envelope: SealedApprovalEnvelope };
    const saXferPt = await openApprovalEnvelope({
      envelope: saXferDetail.sealed_envelope,
      chain_id: 421614,
      recipientKeys: device.kemKeys,
      workerPubKeys: {
        ed25519PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_ED25519_PUBLIC_KEY),
        mldsa65PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY),
      },
    });
    const saXferDecoded = decodeDeterministicCbor(saXferPt) as {
      unsigned_tx_bytes_hex: string;
      estimated_l1_data_fee_wei: string;
    };
    const saXferOp = JSON.parse(
      new TextDecoder().decode(hexToBytes(saXferDecoded.unsigned_tx_bytes_hex))
    ) as { account_gas_limits_hex: string; pre_verification_gas: string; gas_fees_hex: string };
    const aglBytes = hexToBytes(saXferOp.account_gas_limits_hex);
    const verificationGas = BigInt("0x" + Array.from(aglBytes.subarray(0, 16)).map((b) => b.toString(16).padStart(2, "0")).join(""));
    const callGas = BigInt("0x" + Array.from(aglBytes.subarray(16, 32)).map((b) => b.toString(16).padStart(2, "0")).join(""));
    const preVerGas = BigInt(saXferOp.pre_verification_gas);
    const gfBytes = hexToBytes(saXferOp.gas_fees_hex);
    const maxFeePerGas = BigInt("0x" + Array.from(gfBytes.subarray(16, 32)).map((b) => b.toString(16).padStart(2, "0")).join(""));
    expect(callGas).toBeGreaterThanOrEqual(120_000n);
    const totalUserOpFee =
      (verificationGas + callGas + preVerGas) * maxFeePerGas +
      BigInt(saXferDecoded.estimated_l1_data_fee_wei);
    expect(totalUserOpFee).toBeLessThanOrEqual(BigInt(saXferQ.max_total_fee_native_atomic));

    // Smart Account nonce hint MUST call EntryPoint v0.7 getNonce(sender, 0) (selector 0x35567e1a), NOT eth_getTransactionCount!
    let capturedRpcMethod = "";
    let capturedCallTo = "";
    let capturedCallData = "";
    const mockSmartRpc = new EvmRpcClient({
      fetchImpl: async (_url, init) => {
        const rpcReq = JSON.parse(String(init?.body ?? "{}")) as {
          method: string;
          params: Array<{ to?: string; data?: string }>;
        };
        capturedRpcMethod = rpcReq.method;
        capturedCallTo = String(rpcReq.params[0]?.to ?? "");
        capturedCallData = String(rpcReq.params[0]?.data ?? "");
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x07" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });
    const saNonceHint = await fetchPendingNonceHintForQuote(env, saXferQ.quote_id, mockSmartRpc);
    expect(capturedRpcMethod).toBe("eth_call");
    expect(capturedCallTo.toLowerCase()).toBe("0x0000000071727de22e5e9d8baf0edac6f37da032");
    expect(capturedCallData.startsWith("0x35567e1a")).toBe(true);
    expect(saNonceHint).toBe(7);

    // Malformed base64url in pairing challenge returns 400 INVALID_ENCODING (never 500!)
    const badB64Pair = await workerFetch(env, "/v1/device/pair/challenge", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        pairing_nonce: "nonce_1234567890abcdef",
        expires_at: Math.floor(Date.now() / 1000) + 120,
        bootstrap_mac: "!!!not_base64url!!!",
        device_id: "dev_bad_b64",
        platform: "ios",
        pocket_mode: "eoa",
        pocket_address: "0x3333333333333333333333333333333333333333",
        device_auth_pub_ed25519: "!!!bad!!!",
        device_auth_pub_mldsa65: "abc",
        device_kem_pub_x25519: "abc",
        device_kem_pub_mlkem768: "abc",
        pocket_pub_key: "",
      }),
    });
    expect(badB64Pair.status).toBe(400);
    expect(((await badB64Pair.json()) as { error: { code: string } }).error.code).toBe(
      "INVALID_ENCODING"
    );
  });

  it("encodes EOA exact-input swaps via SwapGuard.executeGuardedSwap (0x8eab9146) targeting SWAP_GUARD_ADDRESS (with allowanceTarget = 0x0 for ETH-in) and fails closed if unset", async () => {
    const { env, bootstrap } = createTestWorkerEnv(baseEnv as Env);
    const device = createTestDevice("eoa");
    await pairTestDevice(env, bootstrap, device);
    const { token } = await mintStaticToken(env, device);

    // Minimal EIP-1559 RLP field extractor for unsigned type-0x02 tx list
    function decodeUnsignedEip1559Fields(raw: Uint8Array): Uint8Array[] {
      expect(raw[0]).toBe(0x02);
      let pos = 1;
      const listPrefix = raw[pos++]!;
      expect(listPrefix).toBeGreaterThanOrEqual(0xc0);
      if (listPrefix > 0xf7) {
        pos += listPrefix - 0xf7;
      }
      const fields: Uint8Array[] = [];
      while (pos < raw.length) {
        const b = raw[pos++]!;
        if (b < 0x80) {
          fields.push(new Uint8Array([b]));
        } else if (b <= 0xb7) {
          const len = b - 0x80;
          fields.push(raw.subarray(pos, pos + len));
          pos += len;
        } else if (b <= 0xbf) {
          const lenOfLen = b - 0xb7;
          let len = 0;
          for (let i = 0; i < lenOfLen; i++) len = (len << 8) | raw[pos++]!;
          fields.push(raw.subarray(pos, pos + len));
          pos += len;
        } else {
          // accessList empty list (0xc0)
          const len = b <= 0xf7 ? b - 0xc0 : 0;
          fields.push(raw.subarray(pos, pos + len));
          pos += len;
        }
      }
      return fields;
    }

    // 1. EOA swap fails closed with 503 CONTRACTS_NOT_CONFIGURED when SWAP_GUARD_ADDRESS is unset!
    const noGuardResp = await workerFetch(
      { ...env, SWAP_GUARD_ADDRESS: "" },
      "/v1/quotes",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": "eoa-swap-no-guard",
        },
        body: JSON.stringify({
          action: "swap",
          chain: "base-sepolia",
          asset_in: "USDC",
          asset_out: "ETH",
          amount_in: "25.00",
        }),
      }
    );
    expect(noGuardResp.status).toBe(503);
    expect(((await noGuardResp.json()) as { error: { code: string } }).error.code).toBe(
      "CONTRACTS_NOT_CONFIGURED"
    );

    // 2. EOA ERC-20 swap (USDC -> ETH) emits SwapGuard.executeGuardedSwap (0x8eab9146) to SWAP_GUARD_ADDRESS, value=0
    const erc20SwapQResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "eoa-swap-erc20-q",
      },
      body: JSON.stringify({
        action: "swap",
        chain: "base-sepolia",
        asset_in: "USDC",
        asset_out: "ETH",
        amount_in: "25.00",
      }),
    });
    expect(erc20SwapQResp.status).toBe(201);
    const erc20SwapQ = (await erc20SwapQResp.json()) as {
      quote_id: string;
      intent: { adapter: { swap_guard: string | null; allowance_target: string } };
    };
    expect(erc20SwapQ.intent.adapter.swap_guard).toBe("0x5555555555555555555555555555555555555555");
    expect(erc20SwapQ.intent.adapter.allowance_target).toBe(
      "0x0000000000001ff3684f28c67538d4d072c22734"
    );

    const erc20SwapA = (await (
      await workerFetch(env, "/v1/approvals", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": "eoa-swap-erc20-a",
        },
        body: JSON.stringify({ quote_id: erc20SwapQ.quote_id }),
      })
    ).json()) as { approval_id: string };

    const erc20Detail = (await (
      await signedDeviceFetch(env, device, "GET", `/v1/device/approvals/${erc20SwapA.approval_id}`)
    ).json()) as { sealed_envelope: SealedApprovalEnvelope };
    const erc20Pt = await openApprovalEnvelope({
      envelope: erc20Detail.sealed_envelope,
      chain_id: 84532,
      recipientKeys: device.kemKeys,
      workerPubKeys: {
        ed25519PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_ED25519_PUBLIC_KEY),
        mldsa65PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY),
      },
    });
    const erc20Dec = decodeDeterministicCbor(erc20Pt) as {
      tx_kind: string;
      unsigned_tx_bytes_hex: string;
    };
    expect(erc20Dec.tx_kind).toBe("eip1559");
    const erc20Fields = decodeUnsignedEip1559Fields(hexToBytes(erc20Dec.unsigned_tx_bytes_hex));
    // EIP-1559 fields: [0:chainId, 1:nonce, 2:maxPrio, 3:maxFee, 4:gasLimit, 5:to, 6:value, 7:data, 8:accessList]
    expect(`0x${bytesToHex(erc20Fields[5]!)}`).toBe("0x5555555555555555555555555555555555555555");
    expect(erc20Fields[6]!.length).toBe(0); // value == 0 for ERC-20 swap!
    expect(bytesToHex(erc20Fields[7]!.subarray(0, 4))).toBe("8eab9146");
    // allowanceTarget word (bytes 260..292 of SwapGuard.executeGuardedSwap calldata) == 0x0000...2734
    expect(`0x${bytesToHex(erc20Fields[7]!.subarray(272, 292))}`).toBe(
      "0x0000000000001ff3684f28c67538d4d072c22734"
    );

    // 3. EOA native ETH swap (ETH -> USDC) on arbitrum-sepolia emits 0x8eab9146 to SWAP_GUARD_ADDRESS,
    //    value == amountIn, and allowanceTarget == address(0)!
    const ethSwapQResp = await workerFetch(env, "/v1/quotes", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "idempotency-key": "eoa-swap-eth-q",
      },
      body: JSON.stringify({
        action: "swap",
        chain: "arbitrum-sepolia",
        asset_in: "ETH",
        asset_out: "USDC",
        amount_in: "0.02",
      }),
    });
    expect(ethSwapQResp.status).toBe(201);
    const ethSwapQ = (await ethSwapQResp.json()) as {
      quote_id: string;
      amount_in_atomic: string;
      intent: { adapter: { swap_guard: string | null; allowance_target: string } };
    };
    expect(ethSwapQ.intent.adapter.swap_guard).toBe("0x5555555555555555555555555555555555555555");
    expect(ethSwapQ.intent.adapter.allowance_target).toBe(
      "0x0000000000000000000000000000000000000000"
    );

    const ethSwapA = (await (
      await workerFetch(env, "/v1/approvals", {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          "idempotency-key": "eoa-swap-eth-a",
        },
        body: JSON.stringify({ quote_id: ethSwapQ.quote_id }),
      })
    ).json()) as { approval_id: string };

    const ethDetail = (await (
      await signedDeviceFetch(env, device, "GET", `/v1/device/approvals/${ethSwapA.approval_id}`)
    ).json()) as { sealed_envelope: SealedApprovalEnvelope };
    const ethPt = await openApprovalEnvelope({
      envelope: ethDetail.sealed_envelope,
      chain_id: 421614,
      recipientKeys: device.kemKeys,
      workerPubKeys: {
        ed25519PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_ED25519_PUBLIC_KEY),
        mldsa65PublicKey: base64UrlToBytes(bootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY),
      },
    });
    const ethDec = decodeDeterministicCbor(ethPt) as {
      tx_kind: string;
      unsigned_tx_bytes_hex: string;
    };
    expect(ethDec.tx_kind).toBe("eip1559");
    const ethFields = decodeUnsignedEip1559Fields(hexToBytes(ethDec.unsigned_tx_bytes_hex));
    expect(`0x${bytesToHex(ethFields[5]!)}`).toBe("0x5555555555555555555555555555555555555555");
    expect(BigInt(`0x${bytesToHex(ethFields[6]!)}`)).toBe(BigInt(ethSwapQ.amount_in_atomic));
    expect(bytesToHex(ethFields[7]!.subarray(0, 4))).toBe("8eab9146");
    // Word 7 of GuardedSwapParams tuple (bytes 260..292) is allowanceTarget -> MUST be 32 zero bytes!
    expect(Array.from(ethFields[7]!.subarray(260, 292)).every((b) => b === 0)).toBe(true);
  });
});
