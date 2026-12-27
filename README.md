# Postkey

**Postkey** is a self-hosted, phone-authorized crypto wallet gateway (Streamable HTTP MCP + SEP-1865 MCP Apps Widget + Rust CLI + REST/WebSockets).

AI agents propose bounded actions (`transfer` or `swap`); a separately funded **Agent Pocket** on your phone independently decodes the raw transaction bytes, enforces local spending & anti-poisoning policies, signs with hardware-protected keys, and broadcasts directly to your RPC/Bundler. **Your Cloudflare Worker never holds spending keys.**

---

## Get started on iPhone

Open [the iPhone guide](docs/IPHONE.md) to switch wallets, import a Phantom account, connect Grok Bot, compare Polygon balances and manage payments. An imported account gives this iPhone signing access to that account. For balance checks alone, use a public address. The iPhone uses a Cloudflare Worker. You do not need a Mac app.

**Ledger-controlled wallets** use separate v2 contracts. The recovery account creates a new wallet and sets the USDC amount per payment, the rolling 24-hour total and an expiry of up to 30 days. The phone signs individual payments. This feature requires a configured deployment. Existing wallets keep their addresses and permissions.

- [Ledger controls and recovery](ledger/README.md)
- [Deployment, local rehearsal and hardware checklist](docs/LEDGER_DEPLOYMENT.md)

## Security model

The original wallet designs are described below. See the full threat model in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

| Layer | Actual v1 Guarantee | Non-Guarantee / Explicit Limit |
| :--- | :--- | :--- |
| **Custody & Blast Radius** | Holds **only a separately funded Agent Pocket**. Your main vault stays completely outside Postkey (e.g., Ledger Stax). | A compromised unlocked phone can only spend what is inside the Agent Pocket. |
| **Coordinator / Worker** | **Non-custodial, privacy-sensitive transaction coordinator.** Cannot sign, forge locally decoded bounds, or withhold signed transactions (phone broadcasts directly). | The Worker constructs quotes and sees request metadata; it is *not* an end-to-end confidentiality boundary against the operator. |
| **Post-Quantum Protection** | Cloudflare hybrid TLS (`X25519MLKEM768`), RFC 9180 HPKE with **X-Wing (`X25519 + ML-KEM-768`)**, LAMPS composite **`Ed25519 + ML-DSA-65`** signatures, and Argon2id + AES-256-GCM recovery kits. | **On-chain custody today is classical** (`secp256k1` EOA / `P-256` Smart Account + ECDSA recovery). On-chain PQ verification is a future migration path. |
| **Hardware Key Protection** | **Smart Pocket (Option A):** Non-extractable P-256 key inside Secure Enclave / StrongBox + Ledger Stax backup owner.<br>**Standard Pocket (Option B):** Hardware-wrapped `secp256k1` entropy signed inside the opaque Rust boundary (zero raw secrets cross UniFFI). | Mobile hardware keystores have no trusted display; the signed Postkey mobile app is the trusted clear-signing TCB. |
| **Authorization Perimeter** | **Closed, typed intent adapters only** (`NativeTransfer`, `Erc20Transfer`, `ExactInputSwap`) + on-chain `SwapGuard.sol` (`deadline`, `maxSpend`, `minGain`, zero residual allowance). | No arbitrary calldata (`wallet_call` removed), no `delegatecall`, no module installs, no `eth_sign`, no EIP-7702. |

---

## Architecture

```text
[Claude / Grok Bot / OpenClaw]     [postkey CLI (Rust)]     [External Apps]
   │ Streamable HTTP MCP               │ REST + --wait         │ REST / WS
   │ (5 agent tools + 2 app-only       │ (zero signer dep)     │
   │  SEP-1865 ui:// widget tools)     │                       │
   ▼                                   ▼                       ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Self-Hosted Cloudflare Worker (/mcp, /v1/*, /v1/ws)                    │
│  • OAuth 2.1 + PKCE (phone-approved /authorize) + scoped Bearer tokens  │
│  • WalletCoordinatorDO (SQLite state machine, atomic reservations,      │
│    synchronous freeze/revocation checks, alarm() cleanup, event log)    │
│  • Typed quote builders (Transfer + 0x v2 Swap) + sanitized inspection  │
│  • Optional generic visible push alerts (APNs / FCM v1; inbox first)    │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │ X-Wing/HPKE + Ed25519+ML-DSA-65
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Postkey Mobile App (iOS SwiftUI / Android Compose + Rust PostkeyCore)  │
│  • Local byte-level tx/UserOp decoder & 3-section clear-signing UI      │
│  • Canonical signed token registry (USDC / USDC.e / USDT / USDT0)       │
│  • Anti-address-poisoning (middle-char highlight) & offline Panic Freeze│
│  • Biometric hardware signing -> Direct broadcast to RPC / Bundler      │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  On-Chain Settlement (Base / Arbitrum / Sepolia Testnets)               │
│  • Stage 1 Standard Pocket: BIP-39/BIP-44 EOA                           │
│  • Stage 2 Smart Pocket: PostkeySmartAccount (ERC-4337 v0.7 P-256 +     │
│    Ledger Stax Recovery) + EIP-1153 SwapGuard.sol                       │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Monorepo Layout (Strict Privilege Separation)

```text
├── crates/
│   ├── postkey-types/        # Closed SupportedIntent enum, deterministic CBOR, registry schema
│   ├── postkey-policy/       # Phone-authoritative policy, rolling caps, anti-poisoning, display model
│   ├── postkey-evm/          # EIP-1559 EoaDriver + ERC-4337 v0.7 SmartAccountDriver & SwapGuard codec
│   ├── postkey-signer/       # Opaque signing handles, X-Wing/HPKE, Ed25519+ML-DSA-65, Argon2id recovery
│   ├── postkey-ffi/          # UniFFI Swift & Kotlin bindings (zero raw secret bytes across FFI)
│   └── postkey-cli/          # Rust CLI (`postkey`, ZERO dependency on postkey-signer)
├── contracts/                # Audited EIP-1153 SwapGuard.sol + P-256 PostkeySmartAccount.sol + Foundry tests
├── worker/                   # Cloudflare Worker (WalletCoordinatorDO, OAuth 2.1, MCP, REST, WS, APNs/FCM)
├── widget/                   # Self-contained SEP-1865 MCP App (`ui://postkey/approval`, connect-src 'none')
├── apps/
│   ├── ios/                  # SwiftUI + Secure Enclave + APNs + PostkeyCore XCFramework
│   └── android/              # Jetpack Compose + StrongBox + FCM v1 + 16 KB page-size compliant JNI
├── registry/                 # Versioned, signed canonical token & chain registry (`tokens.v1.json`)
├── fixtures/                 # Shared cross-language CBOR, PQ crypto, EVM, and adversarial test vectors
└── docs/
    ├── DESIGN.md             # Full architecture & wire specification
    ├── SECURITY_MODEL.md     # Honest threat model & guarantees
    ├── RECOVERY.md           # Offline recovery (Argon2id + Ledger Stax)
    └── SELF_HOSTING.md       # Cloudflare, APNs ($99/yr), FCM v1 & contract deployment guide
```

---

## Quickstart

### 1. Rust Core & CLI
```bash
cargo test --workspace
cargo clippy --workspace --all-targets
cargo run -p postkey-cli -- --agent-help
```

### 2. Smart Contracts (`contracts/` — Foundry, Solidity 0.8.28, EIP-1153 & EIP-7951)
```bash
cd contracts
forge build --sizes
forge test --hardfork osaka -vv    # Tests live EIP-7951 (0x0100) P-256 precompile
forge test --hardfork cancun -vv   # Tests pure-Solidity P-256 fallback automatically
```

### 3. SEP-1865 Widget & Cloudflare Worker (Local / Testnet)
```bash
pnpm --dir widget install && pnpm --dir widget build
pnpm --dir worker install && pnpm --dir worker test
pnpm --dir worker exec tsc --noEmit
```
For full production deployment on Cloudflare Workers (`OAUTH_KV`, `WalletCoordinatorDO`, explicit `postkey-admin` bootstrap, APNs/FCM push setup), see [`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md).

### 4. Mobile Apps (iOS & Android)
- **Generate FFI bindings:** On an Apple Silicon build machine, install both iOS Rust targets with `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`, then run `./scripts/build-mobile-bindings.sh` from the repository root.
- **iOS (`apps/ios/`):**
  ```bash
  cd apps/ios
  xcodegen generate --spec project.linked.yml
  open Postkey.xcodeproj
  ```
  The linked project includes the signing core. The default project is used for syntax checks. After building the widget and installing Worker dependencies, run `node scripts/test-ios-worker.mjs <simulator-UDID>` from the repository root against a disposable iOS simulator. The test creates a temporary wallet, connects the Grok client fixture twice and checks Polygon balances through a local Worker with simulated network replies. See [signed archive checks](docs/SELF_HOSTING.md#check-the-signed-iphone-archive) before distributing a build.
- **Android (`apps/android/`):**
  ```bash
  cd apps/android
  ./gradlew testDebugUnitTest
  ```

---

## Documentation
- [Architecture & Protocol Design (`docs/DESIGN.md`)](docs/DESIGN.md)
- [Security Model & Threat Matrix (`docs/SECURITY_MODEL.md`)](docs/SECURITY_MODEL.md)
- [Offline Recovery Runbook (`docs/RECOVERY.md`)](docs/RECOVERY.md)
- [Self-Hosting, Push & Deployment Guide (`docs/SELF_HOSTING.md`)](docs/SELF_HOSTING.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)

## License
Licensed under the [MIT License](LICENSE).
