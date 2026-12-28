# Release a Ledger-controlled Postkey wallet

This guide is for the operator who publishes the app and Worker. People connecting Grok need only the browser and their phone. A Ledger is required to administer the separate V2 smart wallet. Keep existing wallet addresses, balances and recovery backups in place. V2 creates a new address.

The release is for **native USDC transfers on one configured network**. Use Base Sepolia first. Arbitrum Sepolia is also supported. Each chain has independent account state and spending history. Polygon balance checks stay read-only.

## 1. Verify the exact release on an isolated chain

Run these commands from the repository root with Node.js 24, Python 3, Foundry 1.11.0 and Solidity 0.8.28 installed. Keep the compiler profile in [foundry.toml](../contracts/foundry.toml). An initial `forge build` from `contracts/` can install the compiler if absent.

```sh
export PATH="$HOME/.foundry/bin:$PATH"
(cd contracts && forge build --offline && forge test --offline)
python3 scripts/sync-ledger-contracts.py --check
node --test scripts/ledger-preflight.test.mjs
node scripts/ledger-rehearsal.mjs
```

The rehearsal verifies both creation bytecodes against the [V2 manifest](../contracts/abi/postkey-contracts.v2.json). It starts a fresh local Anvil process on a random loopback port, creates a factory and account, checks the initial disabled policy, sets limits, revokes them, verifies nonce changes, freezes the account and recovers one mock USDC. It also checks that unfreezing leaves spending disabled. Anvil stops when the command finishes.

The rehearsal uses a simulated Base Sepolia chain, mock EntryPoint, mock USDC, a mock bundler capability response and an ephemeral recovery signer. No Ledger or user wallet is involved. An operator must still confirm real hardware signing, transaction inclusion and recovery on Sepolia.

If the artifact check fails, stop and reconcile compiler settings, source revisions and generated files. An existing factory cannot be updated in place. An intentional contract change needs a reviewed manifest and fresh release pins before use. Keep older deployed wallet records and controls available for recovery.

## 2. Check the network without a wallet

```sh
export POSTKEY_LEDGER_CHAIN_ID=84532
export POSTKEY_LEDGER_RPC_URL=https://sepolia.base.org
export POSTKEY_LEDGER_BUNDLER_URL=https://public.pimlico.io/v2/84532/rpc
node scripts/ledger-preflight.mjs --network-only
```

Use an operator-controlled endpoint for sustained traffic. Keep credentials out of the app, portal, logs and repository. The preflight reads the network and bundler chain IDs and [supported EntryPoints](https://eips.ethereum.org/EIPS/eip-7769). At a single chain block it checks code and nonce access at the [v0.7 EntryPoint](https://docs.erc4337.io/smart-accounts/entrypoint-explainer.html), checks the [registered USDC](https://developers.circle.com/stablecoins/usdc-contract-addresses) contract and its six decimals, and verifies a known P-256 signature using [the native verifier](https://eips.ethereum.org/EIPS/eip-7951). The hardware signature verification budget depends on that verifier. A network-only pass leaves the factory unchecked.

| Network | Chain ID | Public RPC for a first check |
| --- | ---: | --- |
| Base Sepolia | 84532 | https://sepolia.base.org |
| Arbitrum Sepolia | 421614 | https://sepolia-rollup.arbitrum.io/rpc |
| Base | 8453 | https://mainnet.base.org |
| Arbitrum One | 42161 | https://arb1.arbitrum.io/rpc |

If switching networks, set all three variables together. The app's public bundler URL is `https://public.pimlico.io/v2/<chain-id>/rpc`. Rerun the checks for each release. A matching chain ID and contract response only describe what the configured provider reported at that block.

## 3. Deploy a reviewed factory on Sepolia

Skip deployment if the intended V2 factory already exists. Go to step 4 and verify its address. The factory deployer and the individual wallet's recovery owner have distinct roles. A factory deployment never chooses the user's Ledger address.

For a new test deployment, connect a dedicated test Ledger with the Ethereum app open. Confirm the selected address on the Ledger. Use the same hardware account and derivation path throughout. The example uses the Foundry default account. Do not put any recovery words or private keys into these commands.

```sh
export ENTRY_POINT_V07=0x0000000071727De22E5E9d8BAf0edAc6f37da032
export DEPLOYER="$(cast wallet address --ledger)"
printf '%s\n' "$DEPLOYER"
```

Check the address, then inspect the deployment plan. This example omits the broadcast flag.

```sh
(
  cd contracts &&
  forge create src/PostkeyAccountFactoryV2.sol:PostkeyAccountFactoryV2 \
    --offline --rpc-url "$POSTKEY_LEDGER_RPC_URL" --chain "$POSTKEY_LEDGER_CHAIN_ID" \
    --ledger --from "$DEPLOYER" --constructor-args "$ENTRY_POINT_V07"
)
```

Only after reviewing the destination chain, the contract creation bytes, the EntryPoint constructor argument, zero payment value, sender and maximum fee, repeat that command with `--broadcast` immediately **before** `--constructor-args`. This sends a public transaction and costs network gas. Confirm it on the Ledger only when the details can be verified. Save the finalized transaction hash, factory address, chain ID and release revision. Publish verified source on the chain's explorer. For mainnet, obtain independent review of the contracts and deployment and explicit authorization of the expenditure first.

## 4. Verify and pin the release

Take the factory address from the finalized deployment receipt. Replace the placeholder with that full public address.

```sh
export POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS='REPLACE_WITH_VERIFIED_FACTORY_ADDRESS'
node scripts/ledger-preflight.mjs
```

A full pass also matches every deployed factory byte against the local Solidity output with the immutable EntryPoint filled in, calls `ENTRY_POINT()`, and compares `accountCreationCodeHash()` with the release manifest. The manifest pins the account and factory creation code. The check never asks for a signature.

Set the **same** `POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS` and decimal `POSTKEY_LEDGER_CHAIN_ID` in each place below. A shell export alone does not configure a running Worker or a shipped iPhone app.

- Set both Worker variables under `[vars]` in the private Wrangler configuration. Keep the existing V1 address separate. Leave the original `POSTKEY_ACCOUNT_FACTORY_ADDRESS` unchanged.
- Set both iOS build settings in the local signing configuration before building. Verify the resulting app's `PostkeyLedgerFactory` and `PostkeyLedgerChainID` properties.
- Build the Ledger page with the two exported variables. Serve the single `ledger/dist/index.html` from the trusted HTTPS origin selected for this release. Use a browser where the owner can select the intended Ledger-backed wallet.

```sh
pnpm -C ledger install --frozen-lockfile
pnpm -C ledger run typecheck
pnpm -C ledger test
pnpm -C ledger build
```

Keep the staging and production origins, deployment pins, and wallet state separate. Recheck the release after switching RPCs or bundlers.

## 5. Complete a real hardware test before accepting funds

Use a test phone and a dedicated test Ledger account. Keep the existing personal wallet intact.

1. Create a new V2 wallet on the test phone. Enter only the public recovery address confirmed on the Ledger. Transfer the phone's public setup data to the Ledger controls. Verify the recovery owner, network and account address agree across both screens.
2. Review and sign account creation on the Ledger. Wait for inclusion, then confirm the account version, phone public key, EntryPoint and recovery owner. Confirm phone spending starts disabled.
3. Set a small per-transfer amount, rolling 24-hour amount and expiry on the Ledger. A policy authorizes one native USDC contract for up to 30 days. Gas is a separate ETH budget. Renewal retains recent spend. Read back the actual limits.
4. Use only test ETH for network fees and test USDC for the payment. Connect through the normal QR approval, make a small transfer to a test recipient, and confirm the amount and recipient on the phone before using biometrics. Check the included receipt, recipient balance, fee budget, activity after relaunch and remaining 24-hour limit.
5. Revoke the policy and confirm new payments are unavailable. Freeze the account from the Ledger and recover test USDC to the recovery address. Confirm the receipt and balance. Unfreeze and verify that a new policy is still required. Record the test evidence without QR codes, tokens, personal addresses or recovery material.

If validation fails, stop funding or onboarding. Keep the Ledger controls and prior deployment record available. Revoke or freeze an affected test wallet from its recovery address. Rolling back a Worker or app cannot undo an on-chain transaction or change a deployed account's owners.
