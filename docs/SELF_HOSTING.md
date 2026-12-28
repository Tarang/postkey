# Self-Hosting Postkey

Postkey is designed to run on a **single self-hosted Cloudflare Worker** with **one SQLite-backed Durable Object namespace (`WalletCoordinatorDO`) with an instance per linked wallet** and **1 KV namespace (`OAUTH_KV`)**. Your Cloudflare Worker **never holds spending keys**; it only coordinates quotes, approvals, OAuth consent, and optional generic push notifications.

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

### Step 3: Set up a new server identity

For a **new server only**, run these commands in `worker/`. Keep the original setup file on your trusted computer. The browser handles new iPhone connections without that file. Never share it or commit it. If you have already deployed your server, skip ahead to [Pair your phone](#3-pair-your-phone).

```bash
mkdir -p "$HOME/.postkey"
pnpm build:admin
(umask 077; set -C; node dist/postkey-admin.mjs init --worker-id postkey-prod-1 > "$HOME/.postkey/init.json")
```

The file contains the server keys, setup secret, and public fingerprint. Set `WORKER_ID` in `worker/wrangler.toml` to match `worker_id`. After confirming you’re deploying to the intended new server, upload the five required values as Cloudflare Worker secrets.

```bash
for key in WORKER_SIGNING_KEY_ED25519 WORKER_SIGNING_KEY_MLDSA65 WORKER_ED25519_PUBLIC_KEY WORKER_MLDSA65_PUBLIC_KEY BOOTSTRAP_SECRET; do
  value=$(node -e 'process.stdout.write(require(process.argv[1]).secrets[process.argv[2]])' "$HOME/.postkey/init.json" "$key") || break
  printf '%s' "$value" | npx wrangler secret put "$key" || break
done
unset value
```

#### Server settings and keys
- `WORKER_ID` — Unique canonical worker identifier in `wrangler.toml` (e.g., `postkey-prod-1`)
- `WORKER_SIGNING_KEY_ED25519` — Worker Ed25519 32-byte seed (base64url)
- `WORKER_SIGNING_KEY_MLDSA65` — Worker ML-DSA-65 seed (base64url)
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

## 3. Pair your phone

Grok Bot opens the QR page itself. The public MCP address can be shared. The QR on the resulting page is private and expires after five minutes.

1. Install the updated iOS app (build 4 or newer). Create or restore a wallet and verify its backup.
2. In Grok Bot, add `https://<your-worker-domain>/mcp` and select **Authorize**. Keep the connection page open.
3. In Postkey, tap **Scan QR code**. If the browser is on the same iPhone, take a screenshot of the code and tap **Choose a screenshot**. Keep it private. Compare the six digits, app, return address, and permissions with the browser. Only continue if you initiated the request and the details match.
4. On the first connection, confirm wallet ownership with Face ID or Touch ID. The browser returns to Grok Bot after you approve. A payment always requires a separate review.
5. To test the connection without moving funds, ask Grok Bot to show your wallet balances. For another app, scan the new code and review that app’s permissions.

**Deploying iOS against your own Worker** — Set `POSTKEY_HOST` (hostname only) and `POSTKEY_WORKER_FINGERPRINT` (the public `worker_pub_fingerprint` from deployment) in your local signing configuration to prefill the MCP URL and pin the Worker identity. Never put deployment keys or the bootstrap secret into the build.

**Existing users** — Existing device registrations and credentials keep their original coordinator. New browser scans can’t enroll phones into that coordinator. A new installation creates a separate workspace even when restoring the same wallet keys. Existing approvals and grants do not transfer. Revoke previous grants before replacing your phone. Legacy private administrator setup codes remain separate from browser authorization.

**Operator note** — Anyone who knows this MCP URL can register their own wallet and consume Worker and provider resources. Set account limits and rate limits appropriate to your deployment before advertising it. The Worker can see connection metadata and public addresses.

### Check an existing balance

The iPhone app can check balances without a deposit, a connection to another app or a spending signature.

- In **Wallet**, tap **Check balances** to query the Postkey public address on Ethereum, Base, Arbitrum and Polygon. It checks native coins and selected stablecoins. An unavailable balance means a lookup failed. A zero applies only to the listed asset on that network.
- For an address from another app, copy its public Polygon address. Tap **Check a Polygon address** on the welcome screen or in **Wallet**, then paste the address. If a Postkey wallet is open, the comparison happens on the phone. **Check Polygon balance** sends the pasted address to the Polygon RPC provider only. This check never imports keys, replaces the wallet or changes the account used by Grok Bot.
- To check the connected account in Grok Bot, ask it to call `wallet_portfolio` with `chain` set to `polygon` and show the full address, POL and USDT0. Compare the address with the one in the original wallet. The default tool call checks only Base, Arbitrum and their Sepolia networks. The explicit Polygon request checks chain 137 and queries the connected public address via the [Polygon RPC provider](https://docs.polygon.technology/pos/reference/rpc-endpoints).

Polygon is read-only. Polygon USDT and USDT0 [share a contract](https://blog.usdt0.to/polygon-usdt-now-upgraded-to-usdt0-1-3b-in-usdt-liquidity-available-natively-omnichain) and appear once. There is no support for sending, quoting or signing on Polygon. A Postkey backup password protects a Postkey backup file. To import an existing EVM account in build 7, follow the separate [account import steps](IPHONE.md#use-an-existing-phantom-account).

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

## 5. Connect an app

### Option A: Interactive MCP Hosts (Claude Desktop, Grok Bot, MCP Apps Hosts)
1. In Postkey, open **Apps** and copy your server link, which looks like `https://your-server.example/mcp`.
2. In [Grok Bot](https://docs.grok.com/grok-bot/computer-and-apps), ask the bot to add the public `/mcp` link as a remote MCP server, then tap **Authorize** on the connection card. If Postkey is already listed, authorize it again. You can also use **Connect apps → Add a custom connector → Remote HTTPS**. No API key is needed. For another app, use its remote MCP connector settings. Leave the browser open.
3. Tap **Scan QR code** and scan the page in your browser. Review the app name, return address, verification code and permissions. Grok Bot uses [OAuth metadata registered as Cursor](https://cursor.com/oauth/mcp-client.json). Only the bot-specific callback is labeled Grok Bot alongside the registered name. Only approve if you initiated the request and recognize the return address, and the details match your browser. Return to the browser to finish. You can repeat this with other apps with a fresh QR for each connection.

- Uses **Stateless Streamable HTTP** (`MCP 2026-07-28`) with **OAuth 2.1 + PKCE (`S256`)**.
- When an app opens `/oauth/authorize`, the browser gets a one-time QR code. After you scan it, Postkey shows the client name, return address and exact permissions. Disconnecting a new app connection in **Apps** revokes its access and refresh credentials together. Older credentials issued before this change retain their original revocation behavior.
- Hosts supporting **SEP-1865 MCP Apps** (e.g., Grok Bot) automatically render the sandboxed `ui://postkey/approval` status card (`connect-src 'none'`, zero deposit QR, zero Approve button).
- Text-only hosts (e.g., **OpenClaw** default config) receive full plain-text fallbacks on every tool response.

### Option B: Headless Bots & `postkey` CLI
1. On your phone, create a key in **Apps → Advanced · API keys** (revocable instantly in `WalletCoordinatorDO`).
2. Authenticate the Rust CLI (stores the token in macOS Keychain / OS credential store — never passed in CLI flags):
   ```bash
   postkey login --url https://<your-worker-domain>
   postkey balance --chain base-sepolia
   postkey send 5 USDC 0xYourTestRecipient --chain base-sepolia --wait
   ```

---

## 6. Deploying Stage 2 Smart Pocket Contracts (`contracts/`)

For a new Ledger-controlled wallet with on-chain USDC spending limits, use the [v2 deployment guide](LEDGER_DEPLOYMENT.md). The instructions in this section are for existing v1 deployments.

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

## Check the signed iPhone archive

Use the source revision that produced the archive. Export the intended public `POSTKEY_HOST` and `POSTKEY_WORKER_FINGERPRINT` from the release configuration independently of the archived app. For a build with Ledger disabled, leave `POSTKEY_LEDGER_CHAIN_ID` and `POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS` unset. For a configured Ledger build, use the values confirmed in the [factory verification step](LEDGER_DEPLOYMENT.md#4-verify-and-pin-the-release).

Run the offline check on the build machine from the repository root with the expected bundle identifier and build number.

```sh
python3 scripts/check-ios-archive.py "$ARCHIVE_PATH" \
  --bundle-id "$PRODUCT_BUNDLE_IDENTIFIER" --build "$CURRENT_PROJECT_VERSION"
```

This verifies the app signature integrity, public connection settings, absence of the simulator networking flags and both account artifacts. It does not contact the network, upload the build, establish App Store acceptance or confirm a hardware signing operation.
