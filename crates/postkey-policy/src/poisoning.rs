//! Anti-address-poisoning engine & full chunked middle-character address formatter.
//!
//! SECURITY INVARIANTS (DESIGN.md §5.2):
//! 1. Compare new recipients ONLY against:
//!    - Local Address Book
//!    - Own External Vault
//!    - Confirmed Outbound Transfer History
//!
//!    NEVER compare against incoming dust transactions!
//! 2. Check ENS / SNS names for Unicode homoglyphs, UTS #39 confusables, punycode (`xn--`),
//!    invisible zero-width chars, and BiDi override control characters.
//! 3. For new recipients, display the FULL chunked address highlighting the MIDDLE
//!    characters (chars 8..32), NEVER asking the user to confirm only the last 6 chars!

use crate::{AddressBookEntry, OutboundHistoryEntry};
use postkey_types::Address;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use unicode_skeleton::confusable;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustedAddressSource {
    AddressBook,
    ExternalVault,
    OutboundHistory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PoisoningSeverity {
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressPoisoningAlert {
    pub severity: PoisoningSeverity,
    pub matched_trusted_address: Address,
    pub matched_source: TrustedAddressSource,
    pub matched_label: Option<String>,
    pub matching_prefix_nibbles: usize,
    pub matching_suffix_nibbles: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressPoisoningReport {
    pub candidate: Address,
    pub is_known_trusted: bool,
    pub is_new_recipient: bool,
    pub trusted_label: Option<String>,
    pub trusted_source: Option<TrustedAddressSource>,
    pub poisoning_alert: Option<AddressPoisoningAlert>,
    pub homoglyph_or_confusable_name: bool,
    pub name_issues: Vec<String>,
    pub chunked_address: ChunkedAddress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressChunk {
    pub index: usize,
    pub text: String,
    /// True strictly for the interior MIDDLE chunks (chunks 2..8 = hex chars 8..32)
    /// that address poisoners cannot cheaply grind!
    pub highlighted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkedAddress {
    pub full_checksum_address: String,
    pub prefix: String, // "0x"
    pub chunks: Vec<AddressChunk>,
    pub middle_highlight_range_start: usize,
    pub middle_highlight_range_end: usize,
    pub verification_hint: String,
}

/// Split an EVM address into 10 chunks of 4 hex chars (`0x` + 10 x 4) and highlight
/// strictly the MIDDLE 6 chunks (indices `2..8`, i.e., characters `8..32` of the 40 hex chars).
pub fn format_middle_highlight_address(address: Address) -> ChunkedAddress {
    let full = address.to_checksum_hex();
    let hex_body = &full[2..]; // 40 ASCII hex characters
    let mut chunks = Vec::with_capacity(10);
    for idx in 0..10 {
        let start = idx * 4;
        let end = start + 4;
        let highlighted = (2..8).contains(&idx);
        chunks.push(AddressChunk {
            index: idx,
            text: hex_body[start..end].to_string(),
            highlighted,
        });
    }
    ChunkedAddress {
        full_checksum_address: full,
        prefix: "0x".to_string(),
        chunks,
        middle_highlight_range_start: 8,
        middle_highlight_range_end: 32,
        verification_hint:
            "Verify the highlighted MIDDLE characters of the full address — attackers grind matching first and last digits."
                .to_string(),
    }
}

/// Evaluate a candidate recipient address (and optional ENS/SNS name) strictly against
/// local Address Book, External Vault, and confirmed Outbound Transfer History.
pub fn check_address_poisoning(
    candidate: Address,
    ens_name: Option<&str>,
    address_book: &[AddressBookEntry],
    external_vault: Option<Address>,
    outbound_history: &[OutboundHistoryEntry],
) -> AddressPoisoningReport {
    let chunked = format_middle_highlight_address(candidate);

    // 1. Check exact match against trusted sources first
    let mut exact_match: Option<(TrustedAddressSource, Option<String>)> = None;
    if let Some(entry) = address_book.iter().find(|e| e.address == candidate) {
        exact_match = Some((TrustedAddressSource::AddressBook, Some(entry.label.clone())));
    } else if external_vault == Some(candidate) {
        exact_match = Some((
            TrustedAddressSource::ExternalVault,
            Some("Own External Vault".to_string()),
        ));
    } else if outbound_history.iter().any(|h| h.recipient == candidate) {
        exact_match = Some((
            TrustedAddressSource::OutboundHistory,
            Some("Previous Outbound Recipient".to_string()),
        ));
    }

    // 2. Check ENS / SNS name for Unicode / homoglyph / punycode / invisible / confusable attacks
    let name_issues = ens_name
        .map(|name| inspect_name_for_confusables(name, address_book))
        .unwrap_or_default();
    let homoglyph_or_confusable_name = !name_issues.is_empty();

    if let Some((src, label)) = exact_match {
        return AddressPoisoningReport {
            candidate,
            is_known_trusted: true,
            is_new_recipient: false,
            trusted_label: label,
            trusted_source: Some(src),
            poisoning_alert: None,
            homoglyph_or_confusable_name,
            name_issues,
            chunked_address: chunked,
        };
    }

    // 3. Candidate is NOT an exact trusted address: compare ONLY against trusted sources
    //    (Address Book + External Vault + Outbound History) for vanity lookalike poisoning!
    let cand_hex = hex::encode(candidate.as_bytes());
    let mut best_alert: Option<(usize, AddressPoisoningAlert)> = None;

    let mut trusted_candidates: Vec<(Address, TrustedAddressSource, Option<String>)> = Vec::new();
    for entry in address_book {
        trusted_candidates.push((
            entry.address,
            TrustedAddressSource::AddressBook,
            Some(entry.label.clone()),
        ));
    }
    if let Some(vault) = external_vault {
        trusted_candidates.push((
            vault,
            TrustedAddressSource::ExternalVault,
            Some("Own External Vault".to_string()),
        ));
    }
    for hist in outbound_history {
        trusted_candidates.push((hist.recipient, TrustedAddressSource::OutboundHistory, None));
    }

    for (trusted_addr, src, label) in trusted_candidates {
        if trusted_addr == candidate {
            continue;
        }
        let trusted_hex = hex::encode(trusted_addr.as_bytes());
        let prefix_match = common_prefix_len(&cand_hex, &trusted_hex);
        let suffix_match = common_suffix_len(&cand_hex, &trusted_hex);

        // Vanity poisoning typically grinds 3-6 matching leading AND trailing hex nibbles
        let is_lookalike =
            (prefix_match >= 3 && suffix_match >= 3) || prefix_match >= 6 || suffix_match >= 6;
        if is_lookalike {
            let score = prefix_match + suffix_match;
            let severity = if (prefix_match >= 4 && suffix_match >= 4) || score >= 8 {
                PoisoningSeverity::High
            } else {
                PoisoningSeverity::Medium
            };
            let label_desc = label
                .as_deref()
                .map(|l| format!(" ({l})"))
                .unwrap_or_default();
            let alert = AddressPoisoningAlert {
                severity,
                matched_trusted_address: trusted_addr,
                matched_source: src,
                matched_label: label,
                matching_prefix_nibbles: prefix_match,
                matching_suffix_nibbles: suffix_match,
                message: format!(
                    "POSSIBLE ADDRESS POISONING: matches first {prefix_match} and last {suffix_match} hex chars of trusted address {}{label_desc}, but MIDDLE characters differ!",
                    trusted_addr.to_checksum_hex()
                ),
            };
            if best_alert.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best_alert = Some((score, alert));
            }
        }
    }

    AddressPoisoningReport {
        candidate,
        is_known_trusted: false,
        is_new_recipient: true,
        trusted_label: None,
        trusted_source: None,
        poisoning_alert: best_alert.map(|(_, a)| a),
        homoglyph_or_confusable_name,
        name_issues,
        chunked_address: chunked,
    }
}

/// Inspect an ENS/SNS name for punycode, zero-width/invisible/BiDi control characters,
/// non-ASCII homoglyphs, and UTS #39 confusable skeleton collisions against saved labels.
pub fn inspect_name_for_confusables(name: &str, address_book: &[AddressBookEntry]) -> Vec<String> {
    let mut issues = Vec::new();
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return issues;
    }

    // 1. Check punycode labels (`xn--`)
    if trimmed
        .split('.')
        .any(|label| label.to_ascii_lowercase().starts_with("xn--"))
    {
        issues.push("Contains punycode (`xn--`) internationalized label".to_string());
    }

    // 2. Check invisible / zero-width / BiDi override / control characters
    for ch in trimmed.chars() {
        if is_invisible_or_bidi(ch) {
            issues.push(format!(
                "Contains invisible or BiDi control character U+{:04X}",
                ch as u32
            ));
            break;
        }
    }

    // 3. Check NFKC normalization instability or non-ASCII homoglyph characters
    let nfkc: String = trimmed.nfkc().collect();
    if nfkc != trimmed {
        issues.push("Name changes under Unicode NFKC normalization".to_string());
    }
    if !trimmed.is_ascii() {
        issues.push("Contains non-ASCII Unicode characters (homoglyph spoofing risk)".to_string());
    }

    // 4. UTS #39 confusable skeleton check against saved address book ENS names / labels
    let cand_lower = nfkc.to_lowercase();
    for entry in address_book {
        if let Some(saved_ens) = &entry.ens_name {
            let saved_lower = saved_ens.nfkc().collect::<String>().to_lowercase();
            if cand_lower != saved_lower && confusable(cand_lower.as_str(), saved_lower.as_str()) {
                issues.push(format!(
                    "Unicode confusable lookalike of saved contact ENS `{saved_ens}`"
                ));
            }
        }
    }

    issues
}

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{00AD}' // soft hyphen
            | '\u{034F}' // combining grapheme joiner
            | '\u{200B}'..='\u{200F}' // ZWSP, ZWNJ, ZWJ, LRM, RLM
            | '\u{202A}'..='\u{202E}' // BiDi embeddings & overrides (RLO!)
            | '\u{2060}'..='\u{206F}' // Word joiner, invisible ops, BiDi isolates
            | '\u{FE00}'..='\u{FE0F}' // Variation selectors
            | '\u{FEFF}' // BOM / ZWNBSP
            | '\u{E0000}'..='\u{E007F}' // Unicode Tag smuggling block
            | '\u{E0100}'..='\u{E01EF}' // Variation selectors supplement
    )
}

fn common_prefix_len(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

fn common_suffix_len(a: &str, b: &str) -> usize {
    a.bytes()
        .rev()
        .zip(b.bytes().rev())
        .take_while(|(x, y)| x == y)
        .count()
}
