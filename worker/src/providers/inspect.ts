import {
  getTokensForChain,
  normalizeEvmAddress,
  resolveChain,
} from "../registry.js";
import { normalizeWarnings, sanitizeUntrustedString } from "../sanitize.js";
import type { Env, RecipientStatus, WarningFlag } from "../types.js";
import { EvmRpcClient, getRpcUrlForChain } from "./rpc.js";

export interface InspectResult {
  chain: string;
  chain_id: number;
  target: string;
  recipient_type: "eoa" | "contract" | "unknown";
  recipient_status: RecipientStatus;
  in_address_book: boolean;
  is_external_vault: boolean;
  is_self_pocket: boolean;
  contract_verified: "verified" | "unverified" | "unknown" | "not_applicable";
  canonical_token_symbol?: string;
  sanitized_label?: string;
  warnings: WarningFlag[];
}

export interface LocalAddressContext {
  pocketAddress?: string;
  externalVaultAddress?: string;
  addressBook: Record<string, string>; // lowercase address -> owner-authored label
}

/**
 * Inspects a target address/contract on-chain + optional GoPlus security API.
 * Strictly sanitizes ALL external/on-chain text and emits ONLY bounded normalized enum flags
 * to defend against indirect prompt injection!
 */
export async function inspectTarget(
  env: Env,
  chainInput: string,
  targetInput: string,
  localCtx: LocalAddressContext,
  opts?: { fetchImpl?: typeof fetch; rpcClient?: EvmRpcClient }
): Promise<InspectResult> {
  const chain = resolveChain(chainInput);
  const target = normalizeEvmAddress(targetInput);
  const fetchImpl = opts?.fetchImpl ?? fetch;
  const rpc = opts?.rpcClient ?? new EvmRpcClient({ fetchImpl });

  const isSelfPocket =
    Boolean(localCtx.pocketAddress) &&
    localCtx.pocketAddress!.toLowerCase() === target;
  const isExternalVault =
    Boolean(localCtx.externalVaultAddress) &&
    localCtx.externalVaultAddress!.toLowerCase() === target;
  const rawBookLabel = localCtx.addressBook[target];
  const inAddressBook = typeof rawBookLabel === "string" && rawBookLabel.length > 0;
  const sanitizedLabel = inAddressBook
    ? sanitizeUntrustedString(rawBookLabel, 40, { asciiOnly: true })
    : undefined;

  const canonicalToken = getTokensForChain(chain.chain_id).find(
    (t) => t.contract?.toLowerCase() === target
  );

  const warnings: string[] = [];
  let recipientType: "eoa" | "contract" | "unknown" = "unknown";
  let contractVerified: "verified" | "unverified" | "unknown" | "not_applicable" = "unknown";

  // 1. Check on-chain bytecode via RPC (strict timeout)
  try {
    const rpcUrl = getRpcUrlForChain(env, chain);
    const code = await rpc.getCode(rpcUrl, target);
    if (code && code !== "0x" && code.length > 2) {
      recipientType = "contract";
    } else {
      recipientType = "eoa";
      contractVerified = "not_applicable";
    }
  } catch {
    recipientType = canonicalToken ? "contract" : "unknown";
    warnings.push("INSPECT_PROVIDER_UNAVAILABLE");
  }

  // 2. Optional GoPlus security check (strict timeout, bounded enum extraction ONLY — never forward raw text!)
  if (!chain.is_testnet && env.GOPLUS_API_BASE_URL) {
    try {
      const base = env.GOPLUS_API_BASE_URL.replace(/\/+$/, "");
      const url = `${base}/api/v1/address_security/${target}?chain_id=${chain.chain_id}`;
      const headers: Record<string, string> = { accept: "application/json" };
      if (env.GOPLUS_API_KEY) headers["Authorization"] = env.GOPLUS_API_KEY;
      const resp = await fetchImpl(url, {
        method: "GET",
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(3000),
      });
      if (resp.status >= 300 && resp.status < 400) {
        await resp.body?.cancel().catch(() => undefined);
        warnings.push("INSPECT_PROVIDER_UNAVAILABLE");
      } else if (resp.ok) {
        const json = (await resp.json()) as {
          result?: Record<string, string | undefined>;
        };
        const r = json.result ?? {};
        if (
          r["cybercrime"] === "1" ||
          r["money_laundering"] === "1" ||
          r["sanctioned"] === "1" ||
          r["phishing_activities"] === "1" ||
          r["stealing_attack"] === "1" ||
          r["blacklist_doubt"] === "1"
        ) {
          warnings.push("SANCTIONED_OR_MALICIOUS");
        }
        if (r["honeypot_related_address"] === "1") {
          warnings.push("HONEYPOT_SUSPECTED");
        }
        if (recipientType === "contract") {
          if (r["is_open_source"] === "1") contractVerified = "verified";
          else if (r["is_open_source"] === "0") {
            contractVerified = "unverified";
            warnings.push("UNVERIFIED_CONTRACT");
          }
        }
      } else {
        await resp.body?.cancel().catch(() => undefined);
      }
    } catch {
      warnings.push("INSPECT_PROVIDER_UNAVAILABLE");
    }
  }

  if (canonicalToken) {
    contractVerified = "verified";
    if (canonicalToken.transfer_profile === "usdt_legacy") {
      warnings.push("LEGACY_USDT_PROFILE");
    }
  } else if (recipientType === "contract" && contractVerified !== "verified") {
    contractVerified = "unverified";
    warnings.push("UNVERIFIED_CONTRACT");
  }

  if (!inAddressBook && !isExternalVault && !isSelfPocket) {
    warnings.push("NEW_RECIPIENT");
  }

  let recipientStatus: RecipientStatus;
  if (isSelfPocket) recipientStatus = "SELF_POCKET";
  else if (isExternalVault) recipientStatus = "EXTERNAL_VAULT";
  else if (inAddressBook) recipientStatus = "ADDRESS_BOOK";
  else if (recipientType === "contract" && contractVerified === "verified") {
    recipientStatus = "VERIFIED_CONTRACT";
  } else if (recipientType === "contract") {
    recipientStatus = "UNVERIFIED_CONTRACT";
  } else if (recipientType === "eoa") {
    recipientStatus = "NEW_RECIPIENT";
  } else {
    recipientStatus = "NEW_RECIPIENT";
  }

  return {
    chain: chain.slug,
    chain_id: chain.chain_id,
    target,
    recipient_type: recipientType,
    recipient_status: recipientStatus,
    in_address_book: inAddressBook,
    is_external_vault: isExternalVault,
    is_self_pocket: isSelfPocket,
    contract_verified: contractVerified,
    ...(canonicalToken ? { canonical_token_symbol: canonicalToken.symbol } : {}),
    ...(sanitizedLabel ? { sanitized_label: sanitizedLabel } : {}),
    warnings: normalizeWarnings(warnings),
  };
}
