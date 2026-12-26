# Postkey on iPhone

## Link Grok Bot

1. Open Postkey and finish wallet setup. If this is a new wallet, save and verify the encrypted Postkey backup before using it.
2. Add the Postkey MCP address in Grok Bot and choose **Authorize**. Leave the page open.
3. Tap **Scan QR code** on the iPhone. If Grok is on the same phone, take a screenshot of the authorization page and choose the screenshot in Postkey.
4. Compare the six digits and the wallet address. Review the permissions. Approve only the request you started. Return to the browser for the connection to finish.

A new code replaces an expired one. The registered client may appear as Cursor. Postkey identifies the Grok Bot callback on the review screen. The code and screenshot are temporary and should stay private.

You can connect without a deposit. Linking lets Grok make requests within the granted permissions. Every payment still requires a separate approval on the phone.

## Check an account

Tap **Wallet → Check balances**. For an existing wallet in another app, copy its public Polygon address and select **Check a Polygon address**. The phone compares addresses locally. Checking its balance sends the public address to a Polygon provider. Saving a label is optional. A saved address is view-only and can be removed without moving funds or changing the connected wallet.

Ask Grok to "Check Polygon with wallet_portfolio and show the full connected address, POL and USDT0." A zero applies to the particular asset, address and network checked. An unavailable result means a read failed. Polygon transfers are disabled. A Postkey backup restores a Postkey wallet using its encrypted file and password.

## Set limits

In **Settings → Spending limits**, review the daily spending total and maximum fee. The daily total looks back 24 hours across connected apps. Dollar limits depend on price estimates. Turn on **Require USD estimates** to block payments when the amount or fee cannot be priced. With this off, payments missing a dollar estimate are excluded from that total. Raising limits requires biometric approval. Device limits apply in Postkey and do not restrict transactions made with a separate copy of a standard wallet key.

## Resolve a pending payment

Check **Activity** for the payment status and hash. A submitted payment is still waiting for a network result. If submission was uncertain, don't send a second payment. Reopen the wallet with a connection so the iPhone can check the receipt. For an older entry without a hash, check the sender's history on the correct network before deciding whether to try again. A smart wallet operation may share a network transaction with other operations.

## Use Ledger controls

Only builds configured for Ledger v2 can activate new Ledger wallets. On a configured build, select **Settings → Set up a Ledger wallet**, or use the menu on the welcome screen. This creates a separate wallet profile. Your original app connections stay with your original wallet. Switch back through Settings. Only the active profile receives foreground updates.

Confirm your Ledger recovery address on the device. Paste the public address into Postkey, prepare the wallet and copy the public setup details to [Ledger controls](../ledger/README.md). Choose the Ledger-backed account in the browser wallet. Compare addresses, review wallet creation and set spending limits. These steps require Ledger confirmations and network fees. Return to the iPhone, tap **Check activation**, review the verified limits and open the wallet. Connect apps separately for this wallet.

The iPhone can send USDC on the configured network. ETH pays network fees. The Ledger can lower or revoke limits, freeze phone spending, and recover funds without the iPhone. Review [what each wallet can sign](SECURITY_MODEL.md) before funding it. Save the network, smart wallet address and recovery address for use if you lose the phone. Never paste a Ledger recovery phrase into Postkey.
