# Ledger controls

A single static page for the owner of a Postkey V2 smart wallet. It works with a Ledger-backed account selected in a browser wallet. No Postkey desktop app, server, tracking, externally loaded scripts or private key input is involved.

## Using the page

1. On your Ledger, verify the recovery address you chose in Postkey. In your browser wallet select that Ledger account and the same network as your iPhone.
2. Open the trusted copy of Ledger controls for your deployment. Paste the public setup from Postkey and choose **Connect & verify**. Never enter recovery words. If the wallet is already deployed, you can paste its address instead.
3. Compare the smart wallet and recovery addresses with the iPhone and Ledger. Choose **Review wallet creation**. Check the transaction in the wallet and on your Ledger. Decline if you cannot verify it. The recovery account pays network fees in ETH.
4. After creation confirms, choose the USDC amount allowed per payment, the total allowed in any 24 hours, and an expiry up to 30 days. Review and confirm the second transaction separately. Each phone payment still requires approval on the iPhone.
5. Use **Check status** until the transaction confirms. If the wallet disconnects, check its transaction history before trying again.

A browser provider reports the account address and network. It cannot prove that an account lives on a physical Ledger. This page does not supply Ledger clear-signing plugins or require blind signing. Use only a trusted wallet, browser, provider and page. The wallet provider learns the public addresses and read requests.

**Renewal** preserves the last 24 hours of USDC spending. It replaces the old permission and resets the phone's separate ETH fee budget, up to 0.01 ETH per request and 0.03 ETH in total per permission. The budget deducts the maximum fee commitment. It is separate from both actual balances and fees the Ledger pays to manage the wallet.

**Lost phone** — Open the page with the saved smart wallet address and your Ledger account. Freeze spending, then use **Recover funds** to move USDC, ETH or any ETH left in the EntryPoint fee deposit to that recovery account. Each action requires a new confirmation. Unfreezing leaves phone spending off until you approve fresh limits.

The page supports the original phone and recovery owner on accounts created by the iPhone setup with zero salt and zero recovery delay. If either owner has since been rotated manually, use the verified contract's recovery functions directly after checking the current recovery address. This page does not support V1 accounts, Standard wallets, Polygon, swaps or phone-key rotation.

## Building for a deployment

Use Node 24 and pnpm. The build reads trusted network configuration plus the repository's approved USDC registry and compiled V2 creation code. Choose the same verified V2 factory and network configured on the Worker and iPhone. Supported network IDs are 84532, 421614, 8453 and 42161.

```sh
cd ledger
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
POSTKEY_LEDGER_CHAIN_ID=84532 \
POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS="$VERIFIED_FACTORY_ADDRESS" \
pnpm build
```

The output is `dist/index.html`. Its scripts, styles and artwork are embedded. Open it locally if the browser wallet supports local files, or serve the unchanged file at a trusted HTTPS origin. For a hosted copy set `Content-Security-Policy: frame-ancestors 'none'` as an HTTP response header. Changes to the inline script or stylesheet require a fresh build because the page pins their content hashes. A build with neither variable set displays deployment guidance and disables wallet requests.

The page checks the network, recovery address, factory creation code hash, EntryPoint, and expected CREATE2 address before displaying controls. It compares the local address calculation with the factory's own result. For existing wallets it also checks contract version, phone key, recovery address and delay. Transactions are simulated before review, then checked again before asking the browser wallet to sign.

## Local integration check

With Foundry installed and on PATH, run from this folder.

```sh
(cd ../contracts && forge build)
pnpm run test:anvil
```

The test starts a temporary local chain with simulated USDC and EntryPoint contracts and deploys the actual V2 factory from the checked-in manifest. It exercises setup, spending limits, renewal, revocation, freeze, all three recovery paths and unfreeze. It uses Anvil accounts only. It does not verify a physical Ledger or public network deployment.
