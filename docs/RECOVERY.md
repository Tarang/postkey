# Postkey Offline Recovery Guide

> **Ledger-controlled v2 wallets** — Start with [Ledger controls](../ledger/README.md) for freeze and recovery. The smart-account instructions below describe the original v1 contract. A v2 owner change clears phone spending permission.

Recovery depends on keeping the right backup for each wallet. On iPhone, switching or archiving a wallet leaves its keys on the same device. Neither action creates a backup. See [Add or switch a wallet](IPHONE.md#add-or-switch-a-wallet-in-build-7).

> [!IMPORTANT]
> **Always fund Postkey ONLY as an Agent Pocket.** Keep your main crypto vault outside Postkey on an external cold wallet (e.g., Ledger Stax), and **always verify your recovery kit before funding** a new pocket.

---

## Mode 1: Standard Pocket (Option B — `secp256k1` EOA)

Standard Pocket uses a standard BIP-39 / BIP-44 (`m/44'/60'/0'/0/0`) EVM account wrapped locally by iOS Secure Enclave / Android StrongBox and backed up via an offline **Argon2id Recovery Kit** (`postkey-recovery/v1`).

### Imported accounts on iPhone

For accounts imported using recovery words, the selected address follows `m/44'/60'/0'/0/index`. Account 1 corresponds to index 0. Only that account key is backed up by Postkey. Keep the original recovery words separately for the other accounts and record which account you selected. When recovering, compare the full public address before enabling the account. Restore a different address through **Add wallet**. A matching backup can refresh the current wallet without losing its app connections.

### Recovery Kit Format (`postkey-recovery/v1`)
- **KDF:** Argon2id (`m = 65536 KiB / 64 MiB`, `t = 3`, `p = 4`), 32-byte random salt.
- **Cipher:** AES-256-GCM with 12-byte CSPRNG nonce.
- **AAD:** Canonical CBOR binding `{ format: "postkey-recovery/v1", kdf: "argon2id", m_cost_kib: 65536, p_cost: 4, pocket_address, pocket_mode, salt, t_cost: 3 }` so KDF parameters cannot be downgraded offline.

### Step-by-Step Recovery (Phone Lost or Destroyed)
1. **Immediate Containment (if stolen):**
   - If you still have another trusted device or CLI access to your Worker, freeze the Coordinator (`POST /v1/device/freeze` or revoke the lost device via admin bootstrap).
   - Remember: if the phone is unlocked and compromised, **sweeping funds on-chain is the only final guarantee**.
2. **Decrypt & Verify Offline Recovery Kit:**
   - Install Postkey on a clean iPhone and choose **Restore from backup**. Import your recovery kit and enter its password.
   - Alternatively, recover completely independently of Postkey by importing your BIP-39 mnemonic (derivation path `m/44'/60'/0'/0/0`) into any standard audited EVM hardware/software wallet (MetaMask, Rabby, Frame, Ledger) on Base / Arbitrum / Ethereum.
3. **Sweep Pocket Funds:**
   - Transfer ETH, USDC, and USDT to your external vault or a newly generated pocket.
4. **Reconnect your apps on the replacement iPhone**
   - Start a new connection in Grok Bot or your other MCP client. In Postkey, tap **Scan QR code**. Compare the six digits on both screens and review the requested permissions before approving.
   - A new installation creates a separate connection. Restoring your wallet does not transfer app permissions or history, and does not revoke the old phone. Handle the lost device separately.

---

## Mode 2: Smart Pocket (Option A — P-256 Smart Account + Ledger Stax Backup)

Smart Pocket (`contracts/src/PostkeySmartAccount.sol`) separates daily hardware-isolated signing (phone Secure Enclave / StrongBox P-256 key) from sovereign backup recovery (**offline ECDSA hardware wallet**, e.g., **Ledger Stax** as `recoveryOwner`).

**Zero Bundler Dependency:** Every recovery action below is a normal L2 transaction submitted directly from your `recoveryOwner` (Ledger Stax) to your `PostkeySmartAccount` contract on Base or Arbitrum. It works even if every ERC-4337 bundler and your Cloudflare Worker are completely offline.

### Scenario A: Phone Lost or Stolen — Immediate Freeze & Fund Sweep
Connect your **Ledger Stax** (`recoveryOwner`) via any direct EVM interface (`cast`, Rabby/MetaMask + Ledger, or block explorer Write Contract on Base/Arbitrum):

1. **Freeze the stolen phone on-chain (immediate):**
   ```bash
   cast send <SMART_ACCOUNT> "freeze()" --ledger --rpc-url <L2_RPC>
   ```
   - Immediately causes `validateUserOp` to return `SIG_VALIDATION_FAILED (1)` and ERC-1271 `isValidSignature` to return `0xffffffff` for all signatures from the stolen phone.
2. **Sweep native ETH (immediate, zero timelock):**
   ```bash
   cast send <SMART_ACCOUNT> "recoverNative(address,uint256)" <SAFE_VAULT> <AMOUNT_WEI> --ledger --rpc-url <L2_RPC>
   ```
3. **Sweep ERC-20 tokens including USDC and legacy Mainnet USDT (immediate, zero timelock):**
   ```bash
   cast send <SMART_ACCOUNT> "recoverErc20(address,address,uint256)" <TOKEN_ADDR> <SAFE_VAULT> <AMOUNT_ATOMIC> --ledger --rpc-url <L2_RPC>
   ```
   - Uses `SafeToken.safeTransfer`, safely handling Ethereum Mainnet USDT's empty return value.
4. **Sweep EntryPoint v0.7 gas deposit (if funded):**
   ```bash
   cast send <SMART_ACCOUNT> "recoverEntryPointDeposit(address,uint256)" <SAFE_VAULT> <AMOUNT_WEI> --ledger --rpc-url <L2_RPC>
   ```

### Scenario B: Replace Phone & Rotate P-256 Owner Key
On your replacement iPhone or Android device, create a new Secure Enclave / StrongBox P-256 keypair in Postkey onboarding and copy the uncompressed public key coordinates `(newQx, newQy)` (two 32-byte hex values).

- **If deployed with `RECOVERY_DELAY == 0` (Direct Ledger Stax Recovery):**
  ```bash
  cast send <SMART_ACCOUNT> "rotateOwner(bytes32,bytes32)" <NEW_QX> <NEW_QY> --ledger --rpc-url <L2_RPC>
  ```
  - If you previously froze the account, call `unfreeze()` once rotation is verified:
    ```bash
    cast send <SMART_ACCOUNT> "unfreeze()" --ledger --rpc-url <L2_RPC>
    ```

- **If deployed with `RECOVERY_DELAY > 0` (Timelocked Rotation, e.g., 48 hours):**
  1. Initiate rotation from your Ledger Stax:
     ```bash
     cast send <SMART_ACCOUNT> "initiateOwnerRotation(bytes32,bytes32)" <NEW_QX> <NEW_QY> --ledger --rpc-url <L2_RPC>
     ```
     *(Note: while the timelock is pending, an active non-frozen phone can call `cancelOwnerRotation()` via EntryPoint if a rotation was unauthorized.)*
  2. After `RECOVERY_DELAY` has elapsed, finalize rotation from your Ledger Stax:
     ```bash
     cast send <SMART_ACCOUNT> "finalizeOwnerRotation()" --ledger --rpc-url <L2_RPC>
     ```

### Scenario C: Rotating Your Backup Hardware Wallet (2-Step Safe Transfer)
To move backup recovery ownership to a new hardware wallet without risk of typo lockout:
1. From your **current** Ledger Stax (`recoveryOwner`):
   ```bash
   cast send <SMART_ACCOUNT> "proposeRecoveryOwner(address)" <NEW_LEDGER_ADDR> --ledger --rpc-url <L2_RPC>
   ```
   *(If you realize you proposed the wrong address or the candidate device is lost/compromised, cancel immediately from your current `recoveryOwner`: `cast send <SMART_ACCOUNT> "cancelRecoveryOwnerProposal()" --ledger --rpc-url <L2_RPC>`.)*
2. From your **new** hardware wallet (`pendingRecoveryOwner`):
   ```bash
   cast send <SMART_ACCOUNT> "acceptRecoveryOwner()" --ledger --rpc-url <L2_RPC>
   ```
*(The phone's P-256 key can **never** call `proposeRecoveryOwner`, `cancelRecoveryOwnerProposal`, `acceptRecoveryOwner`, `freeze`, `recoverNative`, or `recoverErc20`.)*

---

## Pre-Funding Recovery Drill Checklist

Before depositing real funds into a new Pocket:
- [ ] **Standard Pocket:** Export Argon2id Recovery Kit, store passphrase and kit separately offline, run **Verify Recovery Restore** in the mobile app (confirms decrypted address matches pocket address).
- [ ] **Smart Pocket:** Verify `recoveryOwner()` on-chain matches your Ledger Stax address, verify `ENTRY_POINT()` is `0x0000000071727De22E5E9d8BAf0edAc6f37da032`, and run a `$1` testnet sweep + rotation drill on Base Sepolia / Arbitrum Sepolia.
- [ ] **External Vault Badge:** Add your external vault address to the mobile app's local Address Book so self-transfers are clearly badged.
