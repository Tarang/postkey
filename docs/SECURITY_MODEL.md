# Postkey security model

## What an iPhone approval allows

Connecting Grok gives it the permissions shown on the phone. The QR code identifies a connection request. Compare the digits and check the selected wallet, app and return address before approving. An app with portfolio access can read the connected address and supported balances. A payment request still needs a separate phone signature. Neither Grok nor the Worker receives a spending key.

| | Standard wallet | Ledger-controlled wallet (v2) |
| --- | --- | --- |
| Address | Existing account, with its own backup | New smart wallet on one configured chain. Funds and connections stay with the original wallet until you act. |
| Signing | The iPhone unlocks the wrapped wallet secret for local signing. A restored copy of the wallet can also sign. | A device key separate from the Ledger signs each payment on the iPhone. The Ledger recovery account sets the permission and can withdraw funds itself. |
| Limits | The app checks local spending history, amounts and fees. These settings cannot constrain another copy of the key. | The contract additionally enforces native USDC only, the amount per transfer, a rolling 24-hour total, expiration and a separate ETH fee budget. Phone payments start disabled. |
| Lost phone | Follow [backup and recovery](RECOVERY.md). A local freeze only affects devices that observe it. | Use [Ledger controls](../ledger/README.md) to freeze and recover assets. Wait for confirmation on the network. Unfreezing alone leaves spending disabled. |

The iPhone dollar limits depend on prices. Enable **Require USD estimates** to block a payment if either its value or its fee cannot be priced. Price estimates can change. The contract measures limits in token units and ETH, independently of those estimates.

### Multiple Standard wallets

Each additional wallet has an independent device identity, spending vault, policy file, activity log and pending payment records. Selecting a different wallet changes the active iPhone profile. Existing remote grants remain bound to their original wallet and must be explicitly revoked to end access. Only the active wallet runs foreground sync. Archive is reversible and retains keys.

Importing an existing account gives Postkey signing authority for that entire address. For a separate spending allowance, keep a dedicated account. Import is local and passes the entered words from the iPhone interface to the native code. Swift strings and keyboard buffers cannot be guaranteed to disappear immediately. Only the selected account key goes into the encrypted vault and any resulting Postkey export. The original wallet retains its own signing authority.

### Ledger authority and release conditions

The recovery account has full withdrawal authority even during a freeze. Anyone with control of that account can change permissions or recover the wallet's assets. Verify the recovery address on the Ledger itself. Selecting an address in a browser wallet cannot establish where the key is stored. Never enter a Ledger backup phrase into Postkey. The phone and browser exchange public setup data only.

Grants last at most 30 days. Changing the policy preserves the prior 24 hours of USDC spending and advances the EntryPoint nonce. A new grant refreshes a separate 0.03 ETH fee budget, capped at 0.01 ETH per operation. Validation reserves the full signed maximum, even if execution later fails. Actual network fees may be lower. An already included payment cannot be undone by revoking the grant.

The Worker, app and Ledger controls require matching chain and factory settings. The [release checks](LEDGER_DEPLOYMENT.md) describe the local rehearsal and the remaining hardware and public network steps. Automated checks do not constitute an independent audit. The following v1 design describes the original accounts.

---

## 1. Original account design (v1)

| Layer | Actual v1 Guarantee | Non-Guarantee / Explicit Limit |
| :--- | :--- | :--- |
| **Custody & Blast Radius** | Postkey only holds a **separately funded Agent Pocket**. Your main vault stays completely outside Postkey (e.g., an external hardware/cold wallet); Postkey stores only your vault's *public address* locally to badge self-transfers. | A compromised unlocked phone can spend up to what is funded inside the Agent Pocket (subject to local policy caps if the OS/app itself is intact). |
| **Coordinator / Worker** | **Non-custodial, privacy-sensitive transaction coordinator.** Cannot sign transactions, cannot modify locally decoded clear-signing bounds without detection, and cannot withhold/double-broadcast signed transactions (the phone broadcasts directly to RPC/Bundler). | The Worker builds quotes and observes request metadata (chains, tokens, recipients, timing). It is *not* an end-to-end confidentiality boundary against the Worker operator. |
| **Post-Quantum Protection** | **PQ-enhanced transport & application auth:** Cloudflare hybrid TLS (`X25519MLKEM768` where negotiated), RFC 9180 HPKE with **X-Wing (`X25519 + ML-KEM-768`)** approval envelopes, LAMPS composite **`Ed25519 + ML-DSA-65`** strict AND-combiner signatures, and Argon2id + AES-256-GCM offline recovery kits. | **On-chain custody today is classical** (`secp256k1` EOA or `P-256` Smart Account + ECDSA recovery owner). On-chain PQ signature verification is a future Stage 4 migration path, not a v1 guarantee. |
| **Hardware Key Protection** | **Stage 2 Smart Pocket (Option A):** Non-extractable P-256 key generated inside iOS Secure Enclave / Android StrongBox (never enters RAM) + offline hardware backup owner (e.g., Ledger Stax).<br>**Stage 1 Standard Pocket (Option B):** Master entropy wrapped by Secure Enclave ECIES / StrongBox `BiometricPrompt.CryptoObject` (with explicit persistent TEE fallback badge if StrongBox is unavailable—never silent downgrade); signing runs inside the opaque Rust `postkey-signer` boundary (zero raw key bytes cross UniFFI). | Mobile hardware keystores do not possess trusted display screens. The signed Postkey mobile app is the trusted clear-signing TCB. |
| **Authorization Perimeter** | **Closed, typed intent adapters only** (`NativeTransfer`, `Erc20Transfer`, `ExactInputSwap`) + independent phone-side byte decoding, RPC/price sanity checks, and on-chain enforceable constraints (`SwapGuard.sol`: `deadline`, `maxSpend`, `minGain`, zero residual allowance). | No arbitrary contract calls (`wallet_call` is forbidden). Pre-flight simulation is supporting evidence only, never a substitute for enforceable on-chain bounds. |
| **Push Notifications** | Push-independent pending inbox works with zero push configuration. Optional APNs / FCM v1 alerts carry **generic visible text only** (`"New Postkey approval request"`), zero tx fields, no silent pushes, and no iOS Notification Service Extension. | Apple/Google observe push delivery timestamps and device push tokens when optional push alerts are enabled. |

---

## 2. Threat Model & Adversaries Considered

### A. Malicious or Prompt-Injected AI Agent
- **Threat:** An AI agent tries to drain the pocket via hidden calldata, infinite ERC-20 approvals, prompt-injected token names/ENS records, cancel-thrash notification fatigue, or replaying a stale quote.
- **Mitigations:**
  - **5-tool minimal MCP surface** with no `wallet_call` and no approval-cancellation tool exposed to the LLM (`ui_cancel_approval` is app-only via `_meta.ui.visibility: ["app"]`).
  - **`wallet_inspect` & `wallet_portfolio` sanitization:** strips control characters, bounds string lengths, and emits strict enum flags rather than raw on-chain text.
  - **Max 1 pending spending approval per pocket per chain**, atomic spend & nonce reservation in `WalletCoordinatorDO`, exponential cooldown on repeated rejections.
  - **Untrusted context isolation:** `stated_reason` and agent name are collapsed and visually muted at the bottom of the phone approval sheet, strictly separated from locally decoded on-chain constraints.

### B. Compromised Cloudflare Worker / Bundler / MCP Widget
- **Threat:** A compromised Worker tries to swap deposit addresses in the MCP widget, display fake transaction summaries, withhold a signed transaction to replay later, tamper with an approval envelope, or mint rogue approvals after a user freezes the wallet.
- **Mitigations:**
  - **Zero deposit QR & zero Approve button in the SEP-1865 widget** (`connect-src 'none'`). Receive/deposit addresses are shown exclusively on the phone.
  - **Direct phone broadcast:** The phone signs and broadcasts directly to the user-configured EVM RPC / ERC-4337 Bundler, never returning raw signed tx bytes to the Worker.
  - **Local byte-level decoding:** The phone decrypts the X-Wing/HPKE envelope, verifies the Worker composite signature, and decodes the raw unsigned EIP-1559 RLP / ERC-4337 `PackedUserOperation` bytes locally in Rust (`postkey-evm` + `postkey-policy`). Worker-supplied summary text is never trusted for clear-signing guarantees.
  - **Synchronous DO state checks:** `frozen` state and token revocation are checked synchronously inside `WalletCoordinatorDO` on every read/write, never relying on eventually consistent `OAUTH_KV`.
  - **Offline local Panic Freeze:** The phone can refuse all signing immediately even if the Worker is unreachable or hostile.
  - **Hash-chained audit logs:** Both the DO and phone maintain hash-chained operational/authorization logs with signed head verification.

### C. Hostile DEX Router, MEV Sandwich, or Legacy USDT Quirks (`contracts/`)
- **Threat:** During a swap, a hostile router attempts to drain more than `maxSpend`, sandwich the swap to deliver `minGain - 1`, retain leftover ERC-20 allowance, re-enter the smart account or swap guard, execute a `delegatecall`, or exploit Ethereum Mainnet USDT's missing `bool` return and non-zero-to-non-zero `approve` revert.
- **Mitigations (`SwapGuard.sol` + `PostkeySmartAccount.sol` + `SafeToken.sol`):**
  - **EIP-1153 transient-storage (`tstore`/`tload`) swap bodyguard** keyed per `msg.sender` with a 3-state reentrancy lock (`IDLE` / `OPEN` / `LOCKED`), zeroed completely on `close()`.
  - Enforces `block.timestamp <= deadline`, `spent <= maxSpend`, `received >= minGain`, and `allowance(account, allowanceTarget) == 0` (plus `allowance(account, router) == 0` when distinct) before allowing the transaction to succeed.
  - Unconditionally rejects `router` equal to `address(0)`, `tokenIn`, `tokenOut`, `msg.sender`, `ENTRY_POINT`, `SwapGuard`, or an EOA (`code.length == 0`).
  - `SafeToken.safeForceApprove` handles empty 0-byte returns (Mainnet USDT), non-zero-to-non-zero allowance resets (`approve(0)` then `approve(amount)`), non-reverting `return false` ERC-20s, and EOA token rejection.
  - `PostkeySmartAccount` is **non-upgradeable**, has **zero `DELEGATECALL` and zero `SELFDESTRUCT` opcodes** in compiled bytecode (asserted in tests), pins ERC-4337 v0.7 EntryPoint, forbids self-calls and EntryPoint calls in `execute`/`executeBatch`/`executeGuardedSwap`, and enforces strict **low-`s` P-256 signature malleability rejection** (`1 <= s <= N/2`) with domain separation (`"postkey.userop.v1"` vs `"postkey.erc1271.v1"`).

### D. Address Poisoning & Human Approval Errors
- **Threat:** An attacker sends zero-value or dust transfers from a vanity address matching the first 4 and last 6 characters of a known recipient, or registers a Unicode homoglyph ENS name.
- **Mitigations (`postkey-policy`):**
  - New recipient comparison checks **ONLY** local Address Book, external Vault address, and verified **outbound** transfer history—never incoming dust spam.
  - Unicode/homoglyph/punycode checks flag suspicious ENS names.
  - For new recipients, the full address is displayed in chunks highlighting the **MIDDLE characters** (never asking the user to verify only the last 6 hex digits).
  - Rolling cumulative spend caps are enforced locally in **native asset units** plus supplementary USD caps to block smurfing (`$49 x 20`).

### E. Lost or Stolen Phone
- **Threat:** A phone is lost or stolen while holding an active Agent Pocket.
- **Mitigations:**
  - **Strict key separation:** Spending keys require fresh per-operation biometrics (`biometryCurrentSet` / `AUTH_BIOMETRIC_STRONG`). `device-kem` and `device-auth` are random, rotatable, non-backed-up device credentials—revoking a lost device never reuses its keys on a replacement phone.
  - **Smart Pocket (Option A):** Your offline **Ledger Stax** (`recoveryOwner`) can immediately call `freeze()`, `recoverNative()`, `recoverErc20()`, and `recoverEntryPointDeposit()` directly on L2 with zero bundler dependency, and rotate the P-256 device key (`rotateOwner` or timelocked `initiateOwnerRotation`/`finalizeOwnerRotation`). The phone P-256 key can **never** change or remove `recoveryOwner`.
  - **Standard Pocket (Option B):** Restore the BIP-39 / Argon2id offline recovery kit on a clean device or standard EOA wallet and sweep funds out immediately.

---

## 3. Privilege Separation in the Monorepo

| Component | Holds Spending Keys? | Can Sign On-Chain Tx? | Can Enforce Policy? |
| :--- | :---: | :---: | :---: |
| `crates/postkey-signer` | Yes (opaque handles only) | Yes | Invokes `postkey-policy` & `postkey-evm` |
| `crates/postkey-cli` | **No** (zero dep on `postkey-signer`, enforced in CI) | **No** | Display / client UX only |
| `worker/` (`WalletCoordinatorDO`) | **No** (holds Worker auth keys in Secrets only) | **No** | Server-side reservations, rate limits, freeze |
| `widget/` (`ui://postkey/approval`) | **No** (`connect-src 'none'`, no Approve button) | **No** | Read-only status + user cancel |
| `apps/ios` & `apps/android` | Hardware-isolated / hardware-wrapped via FFI | Yes (with per-op biometric) | **Authoritative local policy engine** |
| `contracts/` (`PostkeySmartAccount` + `SwapGuard`) | On-chain authorization verifier | N/A | **On-chain final enforcement** |

---

## 4. Cryptography Specification Summary

- **Canonical Serialization:** Deterministic CBOR (RFC 8949 §4.2); non-canonical CBOR is rejected on decode; no floating-point types for monetary amounts.
- **Composite Signatures (`lamps-ed25519-mldsa65-v1`):** `Ed25519 (64B) || ML-DSA-65 (3309B)` = 3373 bytes. Strict AND-combiner failing closed if either half fails.
- **Application Envelope (`xwing-hpke-sha256-aes256gcm-v1`):** RFC 9180 Base HPKE with X-Wing KEM (`X25519 + ML-KEM-768`), HKDF-SHA256, AES-256-GCM, library-derived `base_nonce` (never static zero), and canonical CBOR AAD binding `(version, worker_id, device_id, approval_id, sequence, expires_at)`.
- **Legacy private pairing:** Explicit CLI admin bootstrap (`BOOTSTRAP_SECRET` in Cloudflare Worker Secrets); QR carries HKDF-derived `mac_key` binding `(pairing_nonce, expires_at, worker_id)`—never the raw secret; single-use `pairing_nonce`; mutual Worker challenge-response + wallet-key proof-of-possession + counterfactual CREATE2 verification for Smart Accounts.
- **Offline Recovery Kit (`postkey-recovery/v1`):** Argon2id (`m=64 MiB, t=3, p=4`), 32-byte salt, 12-byte CSPRNG nonce, AES-256-GCM with KDF parameters authenticated in canonical CBOR AAD.
- **Smart Account P-256 Signing:** `SHA-256("postkey.userop.v1" || chainId(32B) || account(20B) || entryPoint(20B) || userOpHash(32B))` (121-byte preimage compatible with Secure Enclave & StrongBox `SHA256withECDSA`), wire signature `0x01 || r(32B) || s(32B)` with strict low-`s` (`1 <= s <= N/2`).


### Wallet-scoped browser links

Each browser link expires in five minutes and can bind to one wallet. A new phone proves possession of its wallet and device keys in a fresh coordinator. Only a signed request from an already registered device can attach a link to an existing wallet. A separate signed consent gates OAuth, followed by browser session verification and PKCE exchange. The QR is private. Only scan a page you opened yourself and compare the code and return address before approving. Pin the public Worker host and fingerprint in deployed iPhone builds. The six digits are a comparison aid, never a password or proof of identity.
