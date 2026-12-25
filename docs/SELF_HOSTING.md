# Self-Hosting Postkey

Postkey is designed to run on a **single self-hosted Cloudflare Worker** with **1 SQLite-backed Durable Object (`WalletCoordinatorDO`)** and **1 KV namespace (`OAUTH_KV`)**. Your Cloudflare Worker **never holds spending keys**; it only coordinates quotes, approvals, OAuth consent, and optional generic push notifications.

---

## 1. Prerequisites & Honest Cost Inventory

| Resource | Requirement | Notes |
| :--- | :--- | :--- |
| **Cloudflare Account** | **Workers Paid ($5/mo)** recommended | Needed for SQLite Durable Objects (`WalletCoordinatorDO`), predictable CPU budgets with native `webcrypto_modern_algorithms` (`ML-KEM-768` / `ML-DSA-65`), and WebSocket Hibernation. |
| **EVM RPC Providers** | 1–2 standard JSON-RPC endpoints | Base / Arbitrum (or Base Sepolia / Arbitrum Sepolia for testing). Alchemy, QuickNode, Infura, or self-hosted node. Phone also configures its own direct broadcast RPC! |
| **DEX Quote Provider** | 0x Swap API v2 key | Used for typed `ExactInputSwap` quotes (1 reviewed adapter in v1). |
| **Optional Risk Helper** | GoPlus API (optional) | Bounded, sanitized pre-flight hints only; never a hard dependency or substitute for on-chain bounds. |
| **Push Notifications (Optional)** | **Zero setup required for inbox!** | Polling + foreground WebSocket pending inbox works out-of-the-box with zero push credentials. For background push alerts, see Section 4 (Apple Developer `$99/yr` for iOS APNs; free Firebase project for Android FCM v1). |

---

## 2. Deploy the Cloudflare Worker (`worker/` + `widget/`)

### Step 1: Build the Self-Contained SEP-1865 Widget & Worker
```bash
pnpm --dir widget install && pnpm --dir widget build
pnpm --dir worker install && pnpm --dir worker test
```

### Step 2: Create `OAUTH_KV` Namespace
```bash
cd worker
npx wrangler kv namespace create OAUTH_KV
```
Copy the returned namespace ID into `worker/wrangler.toml` under `[[kv_namespaces]]` (`binding = "OAUTH_KV"`).

> [!NOTE]
> `OAUTH_KV` is used by the OAuth 2.1 + PKCE token store, while **token revocation and wallet freeze are ALWAYS checked synchronously in `WalletCoordinatorDO`** on every read and write—never trusting eventually consistent KV reads.

### Step 3: Explicit Admin Bootstrap (No TOFU, No Private Keys in DO SQLite)
Postkey never lazily generates Worker identity keys inside Durable Object SQLite. Generate the Worker's hybrid identity keypair (`Ed25519 + ML-DSA-65`) and one-time bootstrap secret locally via the admin script, then upload them as **Cloudflare Worker Secrets**:

```bash
cd worker
pnpm run postkey-admin -- init --worker-id postkey-prod-1
```
Follow the script's output to store every generated secret via `wrangler secret put` (and set `WORKER_ID` in `worker/wrangler.toml`):
- `WORKER_ID` — Unique canonical worker identifier in `wrangler.toml` (e.g., `postkey-prod-1`)
- `WORKER_ED25519_PRIVATE_KEY` — Worker Ed25519 32-byte seed (base64url)
- `WORKER_MLDSA65_PRIVATE_KEY` — Worker ML-DSA-65 private key (base64url)
- `WORKER_ED25519_PUBLIC_KEY` — Worker Ed25519 public key (base64url)
- `WORKER_MLDSA65_PUBLIC_KEY` — Worker ML-DSA-65 public key (base64url)
- `BOOTSTRAP_SECRET` — High-entropy 32-byte bootstrap secret used to derive time-bound pairing QR MAC keys (raw secret is **never** placed in the QR code)
- `BASE_MAINNET_RPC_URL`, `ARBITRUM_MAINNET_RPC_URL`, `BASE_SEPOLIA_RPC_URL`, `ARBITRUM_SEPOLIA_RPC_URL` — Upstream RPC URLs (`wrangler.toml` `[vars]` or secrets if containing API keys)
- `ZEROX_API_KEY` — 0x v2 API key (for swaps)
- `GOPLUS_API_KEY` *(optional)* — Pre-flight token/address inspection hints

### Step 4: Deploy
```bash
cd worker
npx wrangler deploy
```
Verify `https://<your-worker-domain>/.well-known/oauth-protected-resource` returns valid OAuth 2.1 metadata.

---

## 3. Pairing Your Phone (Mutually Authenticated, Zero TOFU)

1. Generate a short-lived pairing QR on your trusted workstation using your local `BOOTSTRAP_SECRET` and `worker_pub_fingerprint` from `init`:
   ```bash
   cd worker
   pnpm run postkey-admin -- pair-qr \
     --worker-url https://<your-worker-domain> \
     --worker-id postkey-prod-1 \
     --bootstrap-secret "$BOOTSTRAP_SECRET" \
     --worker-pub-fingerprint "$WORKER_PUB_FINGERPRINT" \
     --ttl 300
   ```
   - The QR encodes `{ v: "postkey/v1", worker_url, worker_id, pairing_nonce, expires_at, worker_pub_fingerprint, mac_key }`, where `mac_key = HKDF-SHA256(BOOTSTRAP_SECRET, salt=cbor_det({ expires_at, pairing_nonce, worker_id }), info="postkey/v1/pair-mac")`.
2. Open the Postkey iOS or Android app, complete Pocket onboarding (and mandatory Recovery Kit restore verification for Standard Pocket), and scan the QR.
3. Verify the **Pairing Commitment Code** displayed on both the CLI and your phone matches before tapping **Confirm Pairing**.
4. During pairing, your phone proves possession of your Pocket key (and for Smart Pocket, the Worker verifies the counterfactual `CREATE2` address against `PostkeyAccountFactory`).

---

## 4. Optional Push Notifications (APNs & FCM v1)

> [!IMPORTANT]
> **Push-Independent First:** Postkey's pending inbox works reliably via pull polling and foreground WebSockets with zero push configuration. Push notifications are strictly an optional accelerator that send a **generic visible alert only**:
> `title: "Postkey"`, `body: "New approval request ready to review"`.
> Zero transaction amounts, recipients, or tokens are ever transmitted through Apple or Google. Postkey intentionally uses **no silent pushes** and **no iOS Notification Service Extension (NSE)**.

### iOS Push Setup (Apple Developer Program — $99/yr)
1. Enroll in the **Apple Developer Program ($99/year)** (free Apple ID provisioning profiles do not support the Push Notifications entitlement).
2. In **Apple Developer Portal -> Certificates, Identifiers & Profiles -> Keys**:
   - Create a new Key with **Apple Push Notifications service (APNs)** enabled.
   - Download the `.p8` private key file (keep it strictly outside Git; `.gitignore` blocks `*.p8`).
   - Record your **Key ID** (10 chars) and **Team ID** (10 chars), and your App Bundle ID (e.g., `com.yourname.postkey`).
3. Upload APNs secrets to your Cloudflare Worker:
   ```bash
   npx wrangler secret put APNS_PRIVATE_KEY_PEM  # full PEM contents of AuthKey_XXXXXXXXXX.p8
   npx wrangler secret put APNS_KEY_ID
   npx wrangler secret put APNS_TEAM_ID
   npx wrangler secret put APNS_BUNDLE_ID
   ```
4. **Sandbox vs. Production APNs Environment (Critical!):**
   - **Xcode direct USB / Debug builds** receive APNs **Sandbox** device tokens -> must hit `api.sandbox.push.apple.com` (`APNS_USE_SANDBOX="true"` or per-device `sandbox: true` reported by the iOS build).
   - **TestFlight / App Store / Ad-Hoc Release builds** receive APNs **Production** device tokens -> must hit `api.push.apple.com` (`APNS_USE_SANDBOX="false"`).
   - Postkey caches the signed ES256 APNs provider JWT for **30 minutes** (safely within Apple's 60-minute limit) and sets `apns-push-type: alert` and `interruption-level: time-sensitive`.

### Android Push Setup (Firebase Cloud Messaging HTTP v1)
1. Create a Firebase project and register your Android application ID (`com.postkey.app`).
2. Download `google-services.json` into `apps/android/app/` (gitignored).
3. In **Firebase Console -> Project Settings -> Service Accounts**, generate a private key JSON for the Firebase Admin SDK (gitignored).
4. Upload FCM v1 secrets to your Cloudflare Worker:
   ```bash
   npx wrangler secret put FCM_PROJECT_ID
   npx wrangler secret put FCM_CLIENT_EMAIL
   npx wrangler secret put FCM_PRIVATE_KEY_PEM    # RSA private key PEM from service account JSON
   ```
5. Android's `PostkeyFirebaseMessagingService` always displays a user-visible high-priority notification with zero sensitive details and zero notification-level Approve action.

---

## 5. Connecting AI Agents (MCP) & CLI (`postkey`)

### Option A: Interactive MCP Hosts (Claude Desktop, Grok Bot, MCP Apps Hosts)
Point your MCP client to:
```text
https://<your-worker-domain>/mcp
```
- Uses **Stateless Streamable HTTP** (`MCP 2026-07-28`) with **OAuth 2.1 + PKCE (`S256`)**.
- When an agent opens `/authorize`, Postkey queues an **OAuth Agent Consent request** on your phone displaying the client name, redirect host, and exact scopes (`portfolio:read`, `inspect:read`, `quote:create`, `approval:request`, `approval:read`, `approval:cancel` — never signing or policy scopes).
- Hosts supporting **SEP-1865 MCP Apps** (e.g., Grok Bot) automatically render the sandboxed `ui://postkey/approval` status card (`connect-src 'none'`, zero deposit QR, zero Approve button).
- Text-only hosts (e.g., **OpenClaw** default config) receive full plain-text fallbacks on every tool response.

### Option B: Headless Bots & `postkey` CLI
1. On your phone, mint a scoped static Bearer token under **Settings -> Agent Tokens** (revocable instantly in `WalletCoordinatorDO`).
2. Authenticate the Rust CLI (stores the token in macOS Keychain / OS credential store — never passed in CLI flags):
   ```bash
   postkey login --worker-url https://<your-worker-domain>
   postkey balance --chain base-sepolia
   postkey send 5 USDC 0xYourTestRecipient --chain base-sepolia --wait
   ```

---

## 6. Deploying Stage 2 Smart Pocket Contracts (`contracts/`)

Canonical ERC-4337 v0.7 EntryPoint (Base, Arbitrum, Base Sepolia, Arbitrum Sepolia, Ethereum):
`0x0000000071727De22E5E9d8BAf0edAc6f37da032`

Deploy `SwapGuard` and `PostkeyAccountFactory` with Foundry:
```bash
cd contracts
forge test --hardfork osaka
forge test --hardfork cancun

forge create src/SwapGuard.sol:SwapGuard \
  --rpc-url "$BASE_SEPOLIA_RPC_URL" \
  --constructor-args 0x0000000071727De22E5E9d8BAf0edAc6f37da032 \
  --ledger

forge create src/PostkeyAccountFactory.sol:PostkeyAccountFactory \
  --rpc-url "$BASE_SEPOLIA_RPC_URL" \
  --constructor-args 0x0000000071727De22E5E9d8BAf0edAc6f37da032 \
  --ledger
```
Record the deployed `SwapGuard` and `PostkeyAccountFactory` addresses in your Worker and mobile app configuration, then verify both contracts on BaseScan / Arbiscan before funding.
