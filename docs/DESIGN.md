# Postkey — Final Architecture & Protocol Design (v1)

> **One-liner:** Postkey is a self-hosted, phone-authorized crypto wallet gateway (MCP + MCP Apps Widget + CLI + REST/WebSockets). AI agents propose bounded actions; a separately funded pocket wallet on your phone independently validates every constraint, signs with hardware-protected keys, and broadcasts directly—your Cloudflare Worker never holds spending keys.

*(Synthesized and hardened after independent adversarial design reviews by **Codex / GPT 6.3 Astra**, **Claude / Opus 5.6**, and **Gemini Helium**.)*

---

## 1. Security Posture & Honest Guarantees

Postkey makes **zero misleading security claims**. Every security boundary is explicitly documented:

| Layer | Actual v1 Guarantee | Non-Guarantee / Explicit Limit |
| :--- | :--- | :--- |
| **Custody & Blast Radius** | Postkey only holds a **separately funded Agent Pocket**. Your main vault stays completely outside Postkey (e.g., existing hardware/cold wallet). | A compromised unlocked phone can only spend what is inside the Agent Pocket. |
| **Coordinator / Worker** | **Non-custodial, privacy-sensitive transaction coordinator.** Cannot sign or authorize spending. | The Worker constructs quotes and sees request metadata; it is *not* an end-to-end confidentiality boundary against the operator. |
| **Post-Quantum Protection** | **PQ-enhanced transport & application auth:** Cloudflare hybrid TLS (`X25519MLKEM768` where negotiated), audited hybrid PQ envelope (**X-Wing / HPKE**) & composite device signatures (**Ed25519 + ML-DSA-65** via Cloudflare native `webcrypto_modern_algorithms` + Rust/CryptoKit), and Argon2id + AES-256-GCM offline recovery. | **On-chain custody today is classical** (`secp256k1` / `P-256` / `Ed25519`). On-chain PQ authorization is a tracked migration path, not a current guarantee. |
| **Hardware Key Protection** | **Option A (Smart Account P-256):** Hardware-isolated signing inside Secure Enclave / StrongBox (key never enters RAM). **Option B (EOA `secp256k1`):** Hardware-protected, software-executed signing inside Rust native boundary. | Hardware keystores do not render transaction UI; the signed mobile app is the trusted clear-signing TCB. |
| **Authorization Perimeter** | **Closed, typed intent adapters only** + phone-side independent validation + on-chain enforceable constraints (deadline, recipient, exact spend, minimum output). | No arbitrary calldata (`wallet_call` removed). Simulation is supporting evidence, never a substitute for enforceable constraints. |

---

## 2. System Architecture

```text
[Grok Bot / Claude / OpenClaw]     [CLI (`postkey`)]     [External Apps]
   │ Streamable HTTP MCP               │ REST + --wait       │ REST / WS
   │ (5 agent tools + 2 app-only       │                     │
   │  SEP-1865 `ui://` widget tools)   │                     │
   ▼                                   ▼                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Cloudflare Worker (Single Deployment: /mcp, /v1/*, /v1/ws)             │
│  ├── OAuth 2.1 + PKCE (`OAUTH_KV` + phone-approved `/authorize` login)  │
│  ├── Static Scoped Bearer Tokens (for headless bots & CLI)              │
│  ├── Typed Quote Builders (Transfers + 1 reviewed DEX adapter)          │
│  ├── Pre-Flight Risk & Inspection Helpers (bounded, sanitized enums)    │
│  ├── Push Dispatcher (generic visible APNs/FCM alert; optional)         │
│  └── Durable Object (`WalletCoordinatorDO` + SQLite + Alarm Scheduler)  │
│       • Strict approval state machine & idempotency (`Idempotency-Key`) │
│       • Atomic spend + nonce reservations (1 pending / pocket / chain)  │
│       • Synchronous revocation & coordinator freeze checks              │
│       • Optional WebSocket Hibernation (convenience; DO is truth)       │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │ 1. Generic visible alert push (optional)
                                   │    + pull-based pending inbox (always works)
                                   │ 2. Authenticated channel (PQ TLS + hybrid sig)
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Mobile Signer App (iOS SwiftUI / Android Compose + Shared Rust Core)   │
│  • Independent Policy Authority: signed canonical token registry,       │
│    local address book, cumulative limits, offline Panic Freeze & mute   │
│  • Closed Typed Decoder: rejects any unknown selector/mode/token/fee    │
│  • Fresh Re-Quote / Bounds Check + Independent RPC & Price Sanity Check │
│  • Biometric Hardware Auth (`Secure Enclave` / `StrongBox` CryptoObject)│
│  • Phone Broadcasts Directly to RPC/Bundler & Owns Nonce Reconciliation │
│  • Local Hash-Chained Authorization History                             │
└─────────────────────────────────────────────────────────────────────────┘
```

### Key Architectural Shifts From the Initial Draft
1. **No Main Vault inside Postkey:** Eliminates single-root RAM isolation failure. Postkey stores your external vault's *public address* locally purely to badge self-transfers.
2. **Phone broadcasts directly by default:** Eliminates signed-tx withholding and double-spend replay by a compromised Worker. Phone owns nonce reuse until finalized/replaced and reports the tx hash back to the Worker for independent reconciliation.
3. **Closed, typed intent adapters (no `wallet_call`):** The phone will only ever parse and sign explicitly supported, audited intent types. Unknown selectors, delegatecalls, module installations, `eth_sign`, and EIP-7702 delegations are hard-rejected.
4. **Push-independent inbox first:** Push notifications are an accelerator, never a single point of failure. No silent pushes (throttled/dropped by iOS & Android) and no 24 MB iOS Notification Service Extension.
5. **Receive/deposit addresses shown ONLY on the phone:** Never render deposit QR codes in the Worker-served MCP widget (prevents compromised-Worker address-swap theft).

---

## 3. Cryptography, Key Separation & Lifecycle

### 3.1 Strict Key Separation (Zero Catch-22, Zero Cross-Domain Leakage)

| Key Domain | Generation & Backup | Access Control | Purpose |
| :--- | :--- | :--- | :--- |
| **Pocket Spending Key** | Generated on device; backed up via offline Recovery Kit | **Fresh per-operation biometrics** (iOS SE P-256 or SE ECIES `VariableIVX963SHA256AESGCM` wrapper; Android StrongBox `BiometricPrompt.CryptoObject` with explicit TEE fallback policy—never silent downgrade) | Signs approved on-chain transactions only |
| **Device Transport Key (`device-kem`)** | Random per-device, **rotatable**, **never backed up** | Device-bound (`AfterFirstUnlockThisDeviceOnly` / OS keystore without biometry gate) | Decrypts inbox envelopes before biometric prompt; provides forward secrecy on rotation |
| **Device Auth Key (`device-auth`)** | Random per-device (`Ed25519 + ML-DSA-65`), **never backed up** | Device-bound (`AfterFirstUnlockThisDeviceOnly`) | Authenticates polling, Reject decisions, Agent Mute, and Panic Freeze without touching spending keys |
| **Recovery Secret** | Generated high-entropy passphrase / BIP-39 mnemonic + Argon2id (`m=64MiB, t=3, p=4`, KDF params authenticated in AAD) | Offline user storage; **mandatory restore verification before funding** | Recovers Pocket independently even if both phone and Worker are permanently lost |

**FFI Safety Rule:** Raw secret bytes **never cross UniFFI** into Swift `Data`/`String` or Kotlin `ByteArray`. All signing executes inside native/Rust opaque handles.

### 3.2 Standardized Post-Quantum Wire Profile (No Home-Grown Crypto)
- **Transport:** Cloudflare PQ TLS (`X25519MLKEM768` where negotiated; log negotiated group in telemetry).
- **Worker Runtime:** Use Cloudflare's native **`webcrypto_modern_algorithms`** compatibility flag (`ML-KEM-768`, `ML-DSA-65`, available since Sept 2026) — avoiding bloated WASM bundles on Workers. Require Workers Paid for predictable CPU ceilings when doing fan-out + crypto.
- **Canonical Serialization:** **Deterministic CBOR** (RFC 8949) with explicit protocol version (`postkey/v1`), domain separation tags, and typed fields — no informal `||` concatenation.
- **Composite Signatures:** Strict AND-combiner following `draft-ietf-lamps-pq-composite-sigs` (`Ed25519 + ML-DSA-65`), failing closed if either half fails. Every signed transcript includes `version, worker_id, device_id, approval_id, sequence, chain_id, expires_at, payload_sha256`.
- **Application Envelope:** **HPKE (RFC 9180) with X-Wing (`X25519 + ML-KEM-768`)** using library-managed AEAD nonces (never application-managed static zero nonces), binding `(version, worker_id, device_id, approval_id, sequence, expires_at)` in AAD. *(Keep application PQ envelope behind a clean versioned suite ID with cross-language test vectors.)*
- **Request Correlation Code:** Rename `74-FOX-BLUE` to **Request Code** (plain UX correlation between chat card and phone screen; zero security claims, no green shield).

### 3.3 Bootstrap, Pairing & Device Lifecycle
1. **Deployment identity.** The operator provisions signing keys and a bootstrap secret once. Distributed iOS builds can pin the public origin and fingerprint. The Worker never receives the wallet spending key.
2. **Browser connection.** After validated OAuth client and redirect discovery, a five-minute directory record binds client, redirect, scopes, PKCE, state, six digits and a hash of the browser’s polling secret. The page renders a single-use `postkey/link/v1` QR locally. It contains no OAuth credential or raw bootstrap secret. The comparison digits identify the request and do not grant access.
3. **Wallet selection.** A first scan creates an isolated coordinator named from the Worker and a random link ID. The Worker signs the device challenge. The device verifies the Worker, the user reviews the details and confirms wallet ownership, and the phone supplies device and wallet proofs. A previously registered phone instead claims a fresh QR by signed request. An atomic directory update selects exactly one wallet. A separate signed OAuth decision is required in both cases. The initiating browser alone can pick up the single-use code for PKCE exchange.
4. **Routing.** Wallet data, grants, revocations, approvals, event logs and freeze state live in the wallet coordinator. Device requests include a route bound into the signed Worker identifier. The public route in scoped OAuth codes, tokens and WebSocket tickets selects the coordinator that verifies the entire credential. Existing private admin pairings and unprefixed credentials continue to use the original coordinator. No new browser invitation grants membership in a prior wallet.
5. **Replacement.** Restoring wallet keys on a new installation does not import old app permissions or inbox history. Revoke old connections before replacing a phone.

---

## 4. Closed Transaction Semantics, Account Model & USDT/USDC

### 4.1 Closed Typed Authorization Model (`postkey-policy` in Rust)
Every signable request must decode into one of a closed enum—**anything unrecognized is refused with no Sign button**:

```rust
pub enum SupportedIntent {
    NativeTransfer {
        chain_id: ChainId,
        recipient: Address,
        amount: U256,
        max_total_fee_native: U256,
    },
    Erc20Transfer {
        chain_id: ChainId,
        asset_id: CanonicalAssetId, // pinned in signed app registry
        recipient: Address,
        amount: U256,
        max_total_fee_native: U256,
    },
    ExactInputSwap {
        chain_id: ChainId,
        asset_in: CanonicalAssetId,
        asset_out: CanonicalAssetId,
        amount_in: U256,
        minimum_out: U256,          // independently checked vs price oracle / phone quote
        recipient: Address,         // MUST equal own pocket address
        deadline: UnixTimestamp,    // enforced on-chain
        adapter: ApprovedSwapAdapter,
        max_total_fee_native: U256,
    },
}
```

### 4.2 Dual-Driver Account Architecture (Built Sequentially, Zero Compromises)
In `crates/postkey-evm` and `crates/postkey-signer`, a single strict `AccountDriver` interface powers the Worker, MCP server, Widget, CLI, and iOS/Android approval UI identically, while the user picks their pocket mode at onboarding:

* **Stage 1 — Standard Pocket (`EoaDriver`, Option B — Phantom/MetaMask compatible):**
  * Standard BIP-39 / BIP-44 (`m/44'/60'/0'/0/0`) `secp256k1` EOA on **Base & Arbitrum** (Base Sepolia / Arbitrum Sepolia first). Zero bundler dependency, universal 24-word offline recovery, native ETH gas, strict exact-amount ERC-20 handling (including USDT zero-reset & no-bool support), and full typed clear-signing + local policy enforcement.
* **Stage 2 — Smart Pocket (`SmartAccountDriver`, Option A — Mini-Ledger + Swap Guard):**
  * Audited native **P-256 Smart Account** (e.g., Coinbase Smart Wallet / EIP-7951 P-256 precompile) with the signing key created *inside* iOS Secure Enclave / Android StrongBox (never enters RAM) and an offline hardware wallet (e.g., **Ledger Stax**) configured as backup recovery owner.
  * **On-Chain Swap Guard (`contracts/SwapGuard.sol`, EIP-1153 `tstore`/`tload`):** Atomic `executeBatch`:
    ```solidity
    Guard.open(deadline, tokenIn, tokenOut);
    SafeToken.forceApprove(tokenIn, allowanceTarget, exactIn); // handles USDT zero-reset + no-bool return!
    router.call(opaqueSwapData);                               // CALL only; target cannot be a token/self/EntryPoint
    SafeToken.forceApprove(tokenIn, allowanceTarget, 0);       // residual allowance guaranteed 0
    Guard.close(maxSpend, minGain);                            // reverts ENTIRE batch if violated or expired
    ```
  * **Strict Smart-Account Decoder Rules:** Reject any `delegatecall`, `installModule`, upgrade, owner change, unknown EntryPoint, unknown execution mode, or EIP-7702 authorization. Enforce hard native + USD gas ceilings across `preVerificationGas`, `verificationGasLimit`, `callGasLimit`, and L1 rollup data fee estimates.

### 4.3 Canonical Token Registry & USDT / USDC Safety
- Ship a **versioned, signed Canonical Token Registry** bundled inside the mobile app (with authenticated updates).
- Each entry specifies `(asset_id, chain_id, contract, decimals, symbol, issuer, representation: native|bridged|omnichain, transfer_profile: standard|usdt_legacy)`.
  - Explicitly distinguishes **USDC** vs **USDC.e**, **USDT** vs **USDT0** vs **USDT.e**, and exact per-chain decimals (e.g., 6 on Base/Arbitrum/Ethereum/Polygon/Solana, 18 on BNB Chain).
  - Never resolves an ambiguous ticker dynamically or trusts decimals from an untrusted quote.
  - Unknown tokens are blocked from agent spending by default.

---

## 5. Phone-Authoritative Safety, Policy & Anti-Fatigue Engine

### 5.1 Three-Section Clear-Signing Display (Generated Strictly on the Phone)
The approval screen strictly separates:
1. **Guaranteed On-Chain Constraints** *(derived solely from decoded transaction bytes)*: Exact token & amount leaving, recipient address/label, minimum output (swaps), on-chain deadline, maximum total fee (L2 + estimated L1 data fee).
2. **Estimated Outcome & Independent Checks** *(re-verified on phone)*: Simulation balance diff (block-pinned via EIP-1898 where supported), independent price-feed sanity check vs `minimum_out`, counterparty age/contract status, warning flags (`NEW_RECIPIENT`, `UNVERIFIED_CONTRACT`, `PRICE_UNAVAILABLE`).
3. **Untrusted Context** *(collapsed & visually muted at bottom)*: Agent name and `stated_reason` (never allowed to mimic alerts).

### 5.2 Authority-First Policy & Anti-Poisoning Controls
- **Authority-First Rules (Not Just USD Thresholds):**
  - Unknown contract / unsupported selector / persistent delegation / approval `> exactIn` / `setApprovalForAll` → **Hard Blocked**.
  - Unpriced or illiquid token → **Fails closed to highest friction**.
  - **Rolling Cumulative Caps:** Enforced locally on the phone in **native asset units** (+ supplementary USD cap) to prevent `$49 x 20` smurfing.
- **Anti-Address-Poisoning (Fixed!):**
  - Compare new recipients ONLY against **local Address Book + own external Vault + outbound transfer history** (never incoming dust spam!), plus Unicode/homoglyph/punycode checks on ENS/SNS.
  - For new recipients, display the **full chunked address highlighting the MIDDLE characters** (never ask the user to confirm only the last 6 characters, which poisoners grind!).
- **Anti-Fatigue & Local Controls:**
  - **Max 1 pending spending approval per pocket per chain**; duplicate proposals coalesce.
  - Exponential cooldown + auto-suspend client after consecutive rejections.
  - **Three-Layer Freeze:**
    1. **Local Phone Signer Freeze** (works 100% offline—refuses all signing immediately, plus per-agent local mute).
    2. **Coordinator Freeze** (synchronously enforced in `WalletCoordinatorDO` on every read/write, bypassing `OAUTH_KV` lag).
    3. **Residual Risk Warning** (explicitly displays any already-broadcast pending tx that cannot be recalled without on-chain nonce replacement).

---

## 6. Durable State Machine & Cloudflare Worker Design

### 6.1 Cloudflare Resources (Honest Inventory)
- **1 Cloudflare Worker** (Workers Paid recommended for reliable CPU + `webcrypto_modern_algorithms`)
- **1 SQLite-backed Durable Object namespace (`WalletCoordinatorDO`), with a root directory and separate wallet instances** with earliest-due-job `alarm()` scheduler + transactional outbox
- **1 KV Namespace (`OAUTH_KV`)** for `@cloudflare/workers-oauth-provider` *(revocation and freeze are ALWAYS checked synchronously in `WalletCoordinatorDO`!)*
- **1–2 RPC Providers** + **1 DEX Aggregator** (0x v2 for v1) + **1 Optional Risk Provider** (GoPlus / Alchemy — no enterprise-gated Blockaid/Blowfish hard dependency!)

### 6.2 Strict Approval State Machine & Idempotency
```text
QUOTED ──► PENDING_APPROVAL ──► REJECTED | CANCELLED | EXPIRED_UNSIGNED
                  │
                  ▼
               SIGNING ──► SIGNED ──► SUBMITTED ──► SUBMISSION_UNKNOWN
                                          │
                                          ▼
                                      INCLUDED ──► REVERTED
                                          │
                                          ▼
                                      CONFIRMED ──► FINALIZED
```
- **Idempotency:** Mandatory `Idempotency-Key` header on `POST /v1/quotes` and `POST /v1/approvals` + `UNIQUE(quote_id)` DB constraint.
- **Atomic Reservations:** Entering `PENDING_APPROVAL` atomically reserves daily spend budget (and nonce slot) inside DO SQLite; `REJECTED`/`CANCELLED`/`EXPIRED_UNSIGNED` releases it via DO `alarm()`.
- **Re-Quote on Phone Open:** Quotes carry tight economic TTLs (e.g., 30–60s). When the user opens a pending request, the phone can confirm the user's bounds (`spend <= X, receive >= Y`) and verify fresh execution bytes before biometric signing—never silently mutating reviewed constraints.
- **Unknown Submission Handling:** `SUBMISSION_UNKNOWN` triggers automatic chain reconciliation; agents/CLI **never** auto-retry a payment in unknown status.
- **Hash-Chained Operational Event Log:** DO stores a hash-chained event log whose latest signed head is synced and verified on the phone (exportable receipts).

---

## 7. Context-Clean MCP Server, SEP-1865 Widget & CLI

### 7.1 MCP Protocol (2026-07-28 Compliant) & Cross-Host Compatibility
- **Stateless Streamable HTTP (`POST /mcp`):** Workflows never depend on MCP session lifetimes; durable `approval_id` survives disconnects, host restarts, and context resets.
- **Owner-Authenticated OAuth 2.1 + PKCE:** `/authorize` requires **phone-approved OAuth consent** (showing client name, redirect host, and exact scopes) or Passkey login. Supports CIMD + rate-limited/toggleable DCR + **phone-minted scoped Bearer tokens** for headless agents (OpenClaw / scripts / CLI).
- **Minimal Model-Facing Tool Surface (5 Tools Only):**
  1. `wallet_portfolio(chain?)` returns the connected address, coverage, and exact amounts for listed assets. Check `available` on each row before interpreting `balance` and `balance_atomic`. Failed reads carry the string `unavailable` and missing wallets have no chain rows. The default covers Base and Arbitrum plus their Sepolia networks. An explicit `polygon` or `137` filter checks POL and USDT0 via read-only RPC, without extending transaction support.
  2. `wallet_inspect(chain, target)` — Normalized, bounded enum flags (`recipient_type`, `in_address_book`, `contract_verified`, `warnings: [...]`) — **strips/sanitizes all hostile on-chain text** (token names, ENS records, descriptions) to prevent indirect prompt injection!
  3. `wallet_quote(action, chain, ...)` — Typed `transfer | swap` only. Returns `quote_id`, `amount_in`, `expected_out`, `minimum_out`, `estimated_fee_native`, `estimated_fee_usd`, `expires_in`, `warnings`.
  4. `wallet_request_approval(quote_id, reason?)` — Enqueues approval, notifies phone, returns `approval_id`, `request_code`, `state`, `expires_in`. Declares `_meta.ui.resourceUri: "ui://postkey/approval"` on the **tool definition**.
  5. `wallet_status(approval_id)` — **Immediate non-blocking response** (`state`, `poll_after_ms`, `tx_hash?`, `explorer_url?`). No 25s hanging default that breaks host RPC bridges or burns LLM turns.
- **App-Only Widget Tools (Required for Grok Bot & Clean Isolation):**
  - `ui_approval_status` (`readOnlyHint: true`, `_meta.ui.visibility: ["app"]`) — polled by the widget with backoff.
  - `ui_cancel_approval` (`readOnlyHint: false`, `_meta.ui.visibility: ["app"]`) — hidden from the LLM (prevents cancel-thrash push fatigue), triggered only by user click inside the widget.
- **Deliberately Boring, Safe SEP-1865 Widget (`ui://postkey/approval`):**
  - Single self-contained HTML/JS bundle (`text/html;profile=mcp-app`), strict `connect-src 'none'`, zero external scripts/fonts, zero bearer tokens, zero raw calldata, **zero deposit QR**, **zero Approve button**.
  - Uses `app.openLink({ url })` for explorer links; full **plain-text fallback** for OpenClaw (where Apps are off by default) and text-only hosts.

### 7.2 CLI (`postkey`, Rust)
```bash
postkey login                              # OS keychain storage; never tokens in CLI args
postkey balance [--chain base] [--json]
postkey inspect base 0x...
postkey quote send 50 USDT --chain arb --to 0x...
postkey request q_01K...
postkey status a_01K... --wait             # local polling / reconnectable WS
postkey cancel a_01K...
postkey send 50 USDT 0x... --chain arb --wait
postkey swap 100 USDT ETH --chain base --wait
postkey --agent-help                       # ~20-line cheat sheet (~150 tokens)
```
- `--json` writes machine-readable JSON strictly to `stdout`, diagnostics to `stderr`.
- **Safe Non-Colliding Exit Codes** *(avoiding `clap` usage exit code `2`!)*:
  - `0` confirmed/success | `1` transport/internal error | `2` CLI usage error (`clap`)
  - `10` rejected by user | `11` expired unsigned | `12` blocked by policy | `13` wallet frozen
  - `14` still pending / wait timeout | `15` on-chain reverted | `16` **submission unknown (DO NOT AUTO-RETRY)** | `17` auth required | `18` unsupported operation

---

## 8. Mobile Apps & Self-Hosted Push Reality

### 8.1 Shared Rust Core + Thin Native UI
- **Rust (`crates/postkey-*`):** Intent types, deterministic CBOR protocol, X-Wing/HPKE + composite sigs, EVM codec + policy engine, display-model builder, signing interface, UniFFI bindings, cross-platform test fixtures.
- **Native Shell (SwiftUI iOS / Jetpack Compose Android):** Hardware keystore access, biometric prompt (`CryptoObject` / `LAContext`), trusted Clear-Signing UI, local encrypted store, push registration, Android 16 KB page-size compliant NDK builds.

### 8.2 Solving the Self-Hosted Push Paradox
- **Push-Independent First:** Polling/foreground WebSocket pending inbox works 100% reliably with zero push setup (great for free local dev installs).
- **Visible Generic Alerts Only:** `{ title: "Postkey", body: "New approval request ready to review" }` (`apns-push-type: alert`, `interruption-level: time-sensitive`; FCM high-priority user-visible notification). Zero transaction data sent through Apple/Google; no NSE extension in v1.
- **Distribution Paths:**
  1. *Self-builder with Apple Developer account ($99/yr)* / *Android Firebase project*: Direct APNs (`.p8` with 30-min cached ES256 JWT + explicit sandbox/prod host config) & FCM v1 from your own Worker.
  2. *Open-source community release (later)*: Official signed mobile app connecting to arbitrary user self-hosted Workers, with optional stateless blind push relay + push-free inbox fallback.

---

## 9. Phased Delivery Roadmap (Actually Shippable)

| Milestone | Scope | Release Gate |
| :--- | :--- | :--- |
| **Stage 1 (v0.1–v0.2) — Full EOA Stack (iOS + Android + Worker + MCP/Widget + CLI)** | Base Sepolia + Arbitrum Sepolia (config-ready for Base + Arbitrum Mainnet), **Standard Pocket (`EoaDriver`)**, Rust core (`postkey-types`/`policy`/`evm`/`signer`/`ffi`), Worker + `WalletCoordinatorDO` + `OAUTH_KV`, Streamable HTTP MCP (5 agent tools + 2 app-only widget tools), SEP-1865 approval widget, REST + WS, `postkey` CLI, **both iOS (SwiftUI + APNs) and Android (Jetpack Compose + FCM)** apps, push-independent live inbox, native ETH + USDC + USDT transfers + 0x v2 exact-input swap adapter, offline recovery + local freeze. | All adversarial unit/integration acceptance tests pass; iOS & Android builds green; Worker & MCP tested end-to-end. |
| **Stage 2 (v1.0) — Smart Pocket (`SmartAccountDriver`) + `SwapGuard.sol`** | Audited P-256 Smart Account (Secure Enclave / StrongBox hardware-isolated signing + **Ledger Stax** backup recovery owner), Foundry-tested EIP-1153 `contracts/SwapGuard.sol`, 1-tap atomic USDT/USDC swaps, ERC-4337 bundler support, GitHub open-source release + Cloudflare production deploy + phone installation. | Foundry fuzz/invariant suite + decoder adversarial tests pass; verified offline/Ledger recovery before funding mainnet pocket. |
| **Stage 3 (v1.5) — Solana & Expanded EVM** | **Solana** (`SOL` + SPL `USDC`/`USDT` transfers with full ALT & Token-2022 checks, Jupiter swaps with `lastValidBlockHeight`), Ethereum Mainnet + Polygon + Optimism, reviewed PQ application messaging suite. | Cross-platform shared fixture parity across iOS & Android. |
| **Stage 4 (v2.0) — Advanced DeFi & On-Chain PQ** | ERC-20 gas paymasters (USDC/USDT gas), typed bridge adapters (CCTP / USDT0 `send`), CoW Swap EIP-712/ERC-1271 adapter, audited DeFi adapters (Aave/staking), on-chain PQ validator modules & Solana PQ Key Registry enrollment. | Audited adapters + on-chain PQ test vectors. |

---

## 10. Monorepo Layout (Strict Privilege Separation)

```text
postkey/
├── crates/
│   ├── postkey-types/        # Shared canonical intents, CBOR wire types, registry schema
│   ├── postkey-policy/       # Deterministic policy & anti-poisoning engine (pure Rust)
│   ├── postkey-evm/          # EVM tx/UserOp codecs, Swap Guard builder & strict decoder
│   ├── postkey-signer/       # Key management & signing (NEVER imported by worker or CLI)
│   ├── postkey-ffi/          # UniFFI bindings for Swift & Kotlin
│   └── postkey-cli/          # Rust CLI (`postkey`, zero private key handling)
├── contracts/                # Audited transient-storage SwapGuard.sol + Foundry tests (if Option A)
├── worker/                   # Cloudflare Worker (OAuth, DO state machine, MCP, REST, WS, push)
├── widget/                   # Self-contained SEP-1865 MCP App bundle (`ui://postkey/approval`)
├── apps/
│   ├── ios/                  # SwiftUI + PostkeyCore XCFramework
│   └── android/              # Jetpack Compose + PostkeyCore JNI (16 KB page-size tested)
├── registry/                 # Versioned, signed canonical token & chain registry
├── fixtures/                 # Shared cross-language crypto, intent, tx & adversarial vectors
└── docs/
    ├── DESIGN.md             # This specification
    ├── SECURITY_MODEL.md     # Honest threat model & limitations matrix
    └── RECOVERY.md           # Offline recovery procedure
```
