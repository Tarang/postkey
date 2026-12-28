# Postkey on iPhone

## Add or switch a wallet in build 7

Tap the wallet name on the cover display, or select a wallet in the list when the Duo is open. **Settings → Manage wallets** works on either screen. The checkmark shows which wallet you’re using. Each wallet has separate app permissions, activity, spending limits and keys.

1. Tap **Add wallet** and give it a name. Leaving the name blank accepts the suggestion.
2. Choose **Create a new wallet**, **Restore a Postkey backup** or **Import recovery phrase**. You can return to your previous wallet without completing setup.
3. Verify the public address before connecting an app. To rename a wallet or archive an inactive Standard wallet, use the menu beside it. **Archived wallets** lets you bring it back.

Archiving leaves the keys and history on your iPhone. It does not revoke an app or cancel a pending payment. Use **Apps → Revoke access** on the original wallet if you want to disconnect it. **Settings → Wallet backup → Restore from backup** accepts only a backup for that same address. Save a separate backup for each Standard wallet.

### Use an existing Phantom account

For balances alone, use **Check a Polygon address**. No recovery words are needed. Import only if you want this iPhone to sign for that account on supported networks. Keep your original backup. Never enter a Ledger recovery phrase into Postkey, chat, a browser or a QR page.

In the iPhone app, **Import recovery phrase** accepts 12 or 24 English BIP-39 words. Enter the account number, starting with 1. **Review address** shows the selected account before saving. Compare it with the full public Ethereum or Polygon address in Phantom. If they match, confirm and tap **Add this account**. If they differ, check the account number. The app supports [Phantom’s default Ethereum path](https://help.phantom.com/articles/12988493966227) with no extra BIP-39 passphrase. Legacy paths, Solana, Bitcoin and private-key-only imports are outside this flow.

Your recovery words are processed locally. Postkey stores the selected Ethereum account key in its protected vault. An encrypted Postkey backup of that account cannot recover your other accounts. Anyone with a separate copy of that key can sign outside Postkey’s local limits.

## Link Grok Bot

1. Open Postkey and finish wallet setup. If this is a new wallet, save and verify the encrypted Postkey backup before using it.
2. Add the Postkey MCP address in Grok Bot and choose **Authorize**. Leave the page open.
3. Tap **Scan QR code** on the iPhone. If Grok is on the same phone, take a screenshot of the authorization page and choose the screenshot in Postkey.
4. Compare the six digits and the wallet address. Review the permissions. Approve only the request you started. Return to the browser for the connection to finish.

Switching wallets in Postkey leaves Grok connected to the original address. To use a different wallet, select it first and reconnect the Postkey MCP in Grok. Compare the address on the consent screen. A new code replaces an expired one. The registered client may appear as Cursor. Postkey identifies the Grok Bot callback on the review screen. The code and screenshot are temporary and should stay private.

You can connect without a deposit. Linking lets Grok make requests within the granted permissions. Every payment still requires a separate approval on the phone.

## Check an account

Tap **Wallet → Check balances**. For an existing wallet in another app, copy its public Polygon address and select **Check a Polygon address**. The phone compares addresses locally. Checking its balance sends the public address to a Polygon provider. Saving a label is optional. A saved address is view-only and can be removed without moving funds or changing the connected wallet.

The USD estimate covers the listed assets with available balances and prices. The app requests [public USD rates from Coinbase](https://docs.cdp.coinbase.com/coinbase-app/track-apis/exchange-rates) without including your address or holdings. USDT0 uses USDT as a reference and USDC.e uses USDC. A partial estimate leaves out unavailable rows. The app shows a positive amount below one cent as **< $0.01**. Prices are for display only.

Ask Grok to "Check Polygon with wallet_portfolio and show the full connected address, POL and USDT0." A zero applies to the particular asset, address and network checked. An unavailable result means a read failed. Polygon transfers are disabled. A Postkey backup restores a Postkey wallet using its encrypted file and password.

## Set limits

In **Settings → Spending limits**, review the daily spending total and maximum fee. The daily total looks back 24 hours across connected apps. Dollar limits depend on price estimates. Turn on **Require USD estimates** to block payments when the amount or fee cannot be priced. With this off, payments missing a dollar estimate are excluded from that total. Raising limits requires biometric approval. Device limits apply in Postkey and do not restrict transactions made with a separate copy of a standard wallet key.

## Resolve a pending payment

Check **Activity** for the payment status and hash. A submitted payment is still waiting for a network result. If submission was uncertain, don't send a second payment. Reopen the wallet with a connection so the iPhone can check the receipt. For an older entry without a hash, check the sender's history on the correct network before deciding whether to try again. A smart wallet operation may share a network transaction with other operations.

## Use Ledger controls

Only builds configured for Ledger v2 can activate new Ledger wallets. On a configured build, select **Settings → Set up a Ledger wallet**, or use the menu on the welcome screen. This creates a separate wallet profile. Your original app connections stay with your original wallet. Switch back through Settings. Only the active profile receives foreground updates.

Confirm your Ledger recovery address on the device. Paste the public address into Postkey, prepare the wallet and copy the public setup details to [Ledger controls](../ledger/README.md). Choose the Ledger-backed account in the browser wallet. Compare addresses, review wallet creation and set spending limits. These steps require Ledger confirmations and network fees. Return to the iPhone, tap **Check activation**, review the verified limits and open the wallet. Connect apps separately for this wallet.

The iPhone can send USDC on the configured network. ETH pays network fees. The Ledger can lower or revoke limits, freeze phone spending, and recover funds without the iPhone. Review [what each wallet can sign](SECURITY_MODEL.md) before funding it. Save the network, smart wallet address and recovery address for use if you lose the phone. Never paste a Ledger recovery phrase into Postkey.
