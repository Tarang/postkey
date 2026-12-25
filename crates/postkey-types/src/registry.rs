use crate::{
    domain, to_canonical_cbor, Address, AtomicAmount, CanonicalAssetId, ChainId, SwapProtocol,
    TypesError, PROTOCOL_VERSION, REGISTRY_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetRepresentation {
    Native,
    Bridged,
    Omnichain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferProfile {
    /// Native EVM gas currency (ETH).
    Native,
    /// Standard ERC-20 returning `bool` and supporting direct `approve`.
    Standard,
    /// Legacy USDT profile (Ethereum Mainnet USDT): missing `bool` return value
    /// AND reverts on non-zero-to-non-zero `approve` (requires zero-reset / `forceApprove`).
    UsdtLegacy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainEntry {
    pub chain_id: ChainId,
    pub slug: String,
    pub name: String,
    pub is_testnet: bool,
    pub native_asset_id: CanonicalAssetId,
    pub explorer_tx_url_template: String,
    pub entry_point_v07: Address,
    /// Hard native gas fee cap ceiling for this chain (L2 execution + L1 data fee).
    pub max_total_fee_native_wei: AtomicAmount,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenEntry {
    pub asset_id: CanonicalAssetId,
    pub chain_id: ChainId,
    pub contract: Option<Address>,
    pub decimals: u8,
    pub symbol: String,
    pub name: String,
    pub issuer: String,
    pub representation: AssetRepresentation,
    pub transfer_profile: TransferProfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedSwapAdapterEntry {
    pub adapter_id: String,
    pub protocol: SwapProtocol,
    pub chain_id: ChainId,
    pub router_address: Address,
    pub allowance_target: Address,
    pub swap_guard: Option<Address>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrySignerPublicKey {
    pub ed25519_hex: String,
    pub ml_dsa_65_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrySignature {
    pub suite: String,
    /// Base64url (no pad) of `ed25519_sig(64B) || mldsa65_sig(3309B)` = 3373 bytes.
    pub composite_sig_b64u: String,
}

/// Unsigned canonical payload of the token & chain registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalRegistryPayload {
    pub schema_version: String,
    pub registry_version: u64,
    pub issued_at: u64,
    pub chains: Vec<ChainEntry>,
    pub tokens: Vec<TokenEntry>,
    pub approved_swap_adapters: Vec<ApprovedSwapAdapterEntry>,
}

/// Signed canonical token, chain, and swap-adapter registry bundled in the mobile app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalTokenRegistry {
    pub schema_version: String,
    pub registry_version: u64,
    pub issued_at: u64,
    pub chains: Vec<ChainEntry>,
    pub tokens: Vec<TokenEntry>,
    pub approved_swap_adapters: Vec<ApprovedSwapAdapterEntry>,
    pub signer_public_key: RegistrySignerPublicKey,
    pub signature: RegistrySignature,
}

#[derive(Debug, Serialize)]
struct RegistrySigningTranscript<'a> {
    domain: &'a str,
    payload_sha256: &'a [u8],
    registry_version: u64,
    schema_version: &'a str,
    version: &'a str,
}

impl CanonicalTokenRegistry {
    pub fn payload(&self) -> CanonicalRegistryPayload {
        CanonicalRegistryPayload {
            schema_version: self.schema_version.clone(),
            registry_version: self.registry_version,
            issued_at: self.issued_at,
            chains: self.chains.clone(),
            tokens: self.tokens.clone(),
            approved_swap_adapters: self.approved_swap_adapters.clone(),
        }
    }

    /// Canonical CBOR transcript bytes that `self.signature` signs.
    pub fn signing_transcript_cbor(&self) -> Result<Vec<u8>, TypesError> {
        if self.schema_version != REGISTRY_SCHEMA_VERSION {
            return Err(TypesError::CborEncode(format!(
                "unexpected registry schema_version: {}",
                self.schema_version
            )));
        }
        let payload_cbor = to_canonical_cbor(&self.payload())?;
        let digest = Sha256::digest(&payload_cbor);
        let transcript = RegistrySigningTranscript {
            domain: domain::REGISTRY_SIG,
            payload_sha256: digest.as_slice(),
            registry_version: self.registry_version,
            schema_version: &self.schema_version,
            version: PROTOCOL_VERSION,
        };
        to_canonical_cbor(&transcript)
    }

    pub fn find_chain(&self, chain_id: ChainId) -> Option<&ChainEntry> {
        self.chains.iter().find(|c| c.chain_id == chain_id)
    }

    pub fn find_token_by_asset_id(&self, asset_id: &CanonicalAssetId) -> Option<&TokenEntry> {
        self.tokens.iter().find(|t| &t.asset_id == asset_id)
    }

    pub fn find_erc20(&self, chain_id: ChainId, contract: Address) -> Option<&TokenEntry> {
        self.tokens
            .iter()
            .find(|t| t.chain_id == chain_id && t.contract == Some(contract))
    }

    pub fn find_native(&self, chain_id: ChainId) -> Option<&TokenEntry> {
        self.tokens
            .iter()
            .find(|t| t.chain_id == chain_id && t.contract.is_none())
    }

    pub fn find_swap_adapter(
        &self,
        chain_id: ChainId,
        router: Address,
    ) -> Option<&ApprovedSwapAdapterEntry> {
        self.approved_swap_adapters
            .iter()
            .find(|a| a.chain_id == chain_id && a.router_address == router)
    }

    pub fn find_swap_adapter_by_allowance_target(
        &self,
        chain_id: ChainId,
        allowance_target: Address,
    ) -> Option<&ApprovedSwapAdapterEntry> {
        self.approved_swap_adapters
            .iter()
            .find(|a| a.chain_id == chain_id && a.allowance_target == allowance_target)
    }

    /// Resolve a token strictly by chain + exact canonical symbol (case-insensitive only when unambiguous).
    /// Returns `None` if ambiguous or missing.
    pub fn find_token_by_symbol(&self, chain_id: ChainId, symbol: &str) -> Option<&TokenEntry> {
        let upper = symbol.trim().to_ascii_uppercase();
        let matches: Vec<&TokenEntry> = self
            .tokens
            .iter()
            .filter(|t| t.chain_id == chain_id && t.symbol.to_ascii_uppercase() == upper)
            .collect();
        if matches.len() == 1 {
            Some(matches[0])
        } else {
            None
        }
    }
}
