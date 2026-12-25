# Security Policy

## Reporting a Vulnerability

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately using **GitHub Security Advisories** (Repository -> **Security** -> **Report a vulnerability**) or via the maintainer security contact published in the repository release metadata.

Include:
- Affected component(s) (`crates/`, `contracts/`, `worker/`, `widget/`, `apps/ios/`, `apps/android/`, or protocol specification).
- Minimal reproduction steps, proof-of-concept test vector, or Foundry/Cargo/Vitest test case.
- Concrete security impact and any suggested remediation.

### Response Targets
- Initial acknowledgement: within **48 hours**.
- Triage & severity classification: within **5 business days**.
- Coordinated disclosure: we aim to ship fixes and credit reporters (if desired) promptly after validation.

## Security Architecture Summary

Postkey is designed around **blast-radius containment** and **phone-authoritative verification**, with explicit, honest limits documented in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md):

1. **Agent Pocket Only:** Never put your main crypto vault inside Postkey. Keep long-term holdings in an external cold wallet (e.g., Ledger Stax) and fund your Postkey Pocket only with what you are comfortable authorizing on a phone.
2. **Non-Custodial Coordinator:** The Cloudflare Worker constructs quotes, tracks approval state, and relays signed/encrypted requests, but never holds spending keys and cannot sign or withhold broadcast transactions.
3. **Closed, Typed Intents Only:** Arbitrary calldata (`wallet_call`), `delegatecall`, module installations, `eth_sign`, persistent approvals (`> exactIn`), `setApprovalForAll`, and EIP-7702 delegations are hard-rejected by the phone decoder and smart contracts.
4. **Honest Post-Quantum Scope:** Transport (Cloudflare hybrid TLS) and Worker-to-Phone application messaging/auth use standardized hybrid PQ primitives (**X-Wing / HPKE** and **LAMPS Ed25519 + ML-DSA-65**). **On-chain custody today is classical** (`secp256k1` for Standard Pocket; `P-256` + ECDSA backup recovery owner for Smart Pocket).
5. **Independent Recovery:** Both Pocket modes support full fund recovery even if both your phone and Cloudflare Worker are permanently lost. See [`docs/RECOVERY.md`](docs/RECOVERY.md).

## Out-of-Scope / Known Non-Guarantees

Before filing a report, please review the explicit non-guarantees in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md):
- Compromise of an unlocked mobile OS / rootkit capable of tampering with the signed Postkey mobile binary itself.
- Metadata confidentiality against the self-hosted Cloudflare Worker operator (the Worker sees quote requests and approval metadata).
- Classical on-chain signature algorithms (`secp256k1` / `P-256`) on current EVM networks.
- Gas/price volatility or DEX execution reversion within the user-approved `maxSpend` and `minGain` bounds.
