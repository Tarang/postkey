import { PostkeyError } from "./types.js";

export type ChainSlug = "base" | "arbitrum" | "base-sepolia" | "arbitrum-sepolia";

export interface ChainConfig {
  slug: ChainSlug;
  aliases: readonly string[];
  chain_id: number;
  label: string;
  is_testnet: boolean;
  native_symbol: "ETH";
  native_asset_id: string;
  explorer_tx_prefix: string;
  default_rpc_url: string;
  rpc_env_key:
    | "BASE_MAINNET_RPC_URL"
    | "ARBITRUM_MAINNET_RPC_URL"
    | "BASE_SEPOLIA_RPC_URL"
    | "ARBITRUM_SEPOLIA_RPC_URL";
}

export interface CanonicalToken {
  asset_id: string;
  chain_id: number;
  chain: ChainSlug;
  contract: string | null; // null for native ETH
  decimals: number;
  symbol: string;
  name: string;
  issuer: string;
  representation: "native" | "bridged" | "omnichain";
  transfer_profile: "native" | "standard" | "usdt_legacy";
  reference_usd_micros: bigint; // 1 USD = 1_000_000n (fallback reference for coordinator cap check)
}

export const CHAINS: readonly ChainConfig[] = [
  {
    slug: "base-sepolia",
    aliases: ["base-sepolia", "base_sepolia", "basesepolia", "84532"],
    chain_id: 84532,
    label: "Base Sepolia",
    is_testnet: true,
    native_symbol: "ETH",
    native_asset_id: "eip155:84532/slip44:60",
    explorer_tx_prefix: "https://sepolia.basescan.org/tx/",
    default_rpc_url: "https://sepolia.base.org",
    rpc_env_key: "BASE_SEPOLIA_RPC_URL",
  },
  {
    slug: "arbitrum-sepolia",
    aliases: ["arbitrum-sepolia", "arb-sepolia", "arbitrum_sepolia", "arbsepolia", "421614"],
    chain_id: 421614,
    label: "Arbitrum Sepolia",
    is_testnet: true,
    native_symbol: "ETH",
    native_asset_id: "eip155:421614/slip44:60",
    explorer_tx_prefix: "https://sepolia.arbiscan.io/tx/",
    default_rpc_url: "https://sepolia-rollup.arbitrum.io/rpc",
    rpc_env_key: "ARBITRUM_SEPOLIA_RPC_URL",
  },
  {
    slug: "base",
    aliases: ["base", "base-mainnet", "8453"],
    chain_id: 8453,
    label: "Base",
    is_testnet: false,
    native_symbol: "ETH",
    native_asset_id: "eip155:8453/slip44:60",
    explorer_tx_prefix: "https://basescan.org/tx/",
    default_rpc_url: "https://mainnet.base.org",
    rpc_env_key: "BASE_MAINNET_RPC_URL",
  },
  {
    slug: "arbitrum",
    aliases: ["arbitrum", "arb", "arbitrum-one", "42161"],
    chain_id: 42161,
    label: "Arbitrum",
    is_testnet: false,
    native_symbol: "ETH",
    native_asset_id: "eip155:42161/slip44:60",
    explorer_tx_prefix: "https://arbiscan.io/tx/",
    default_rpc_url: "https://arb1.arbitrum.io/rpc",
    rpc_env_key: "ARBITRUM_MAINNET_RPC_URL",
  },
] as const;

export const CANONICAL_TOKENS: readonly CanonicalToken[] = [
  // Base Mainnet (8453)
  {
    asset_id: "eip155:8453/slip44:60",
    chain_id: 8453,
    chain: "base",
    contract: null,
    decimals: 18,
    symbol: "ETH",
    name: "Ether",
    issuer: "Ethereum",
    representation: "native",
    transfer_profile: "native",
    reference_usd_micros: 3_000_000_000n,
  },
  {
    asset_id: "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    chain_id: 8453,
    chain: "base",
    contract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    decimals: 6,
    symbol: "USDC",
    name: "USD Coin",
    issuer: "Circle",
    representation: "native",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },
  {
    asset_id: "eip155:8453/erc20:0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA",
    chain_id: 8453,
    chain: "base",
    contract: "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA",
    decimals: 6,
    symbol: "USDC.e",
    name: "USD Base Coin (Bridged)",
    issuer: "Coinbase Bridge",
    representation: "bridged",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },
  {
    asset_id: "eip155:8453/erc20:0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2",
    chain_id: 8453,
    chain: "base",
    contract: "0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2",
    decimals: 6,
    symbol: "USDT",
    name: "Tether USD (Bridged)",
    issuer: "Tether",
    representation: "bridged",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },

  // Arbitrum One (42161)
  {
    asset_id: "eip155:42161/slip44:60",
    chain_id: 42161,
    chain: "arbitrum",
    contract: null,
    decimals: 18,
    symbol: "ETH",
    name: "Ether",
    issuer: "Ethereum",
    representation: "native",
    transfer_profile: "native",
    reference_usd_micros: 3_000_000_000n,
  },
  {
    asset_id: "eip155:42161/erc20:0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    chain_id: 42161,
    chain: "arbitrum",
    contract: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    decimals: 6,
    symbol: "USDC",
    name: "USD Coin",
    issuer: "Circle",
    representation: "native",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },
  {
    asset_id: "eip155:42161/erc20:0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8",
    chain_id: 42161,
    chain: "arbitrum",
    contract: "0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8",
    decimals: 6,
    symbol: "USDC.e",
    name: "Bridged USDC",
    issuer: "Arbitrum Bridge",
    representation: "bridged",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },
  {
    asset_id: "eip155:42161/erc20:0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    chain_id: 42161,
    chain: "arbitrum",
    contract: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    decimals: 6,
    symbol: "USDT0",
    name: "USDT0 (Tether Omnichain)",
    issuer: "Tether",
    representation: "omnichain",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },

  // Base Sepolia (84532)
  {
    asset_id: "eip155:84532/slip44:60",
    chain_id: 84532,
    chain: "base-sepolia",
    contract: null,
    decimals: 18,
    symbol: "ETH",
    name: "Sepolia Ether",
    issuer: "Ethereum",
    representation: "native",
    transfer_profile: "native",
    reference_usd_micros: 3_000_000_000n,
  },
  {
    asset_id: "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    chain_id: 84532,
    chain: "base-sepolia",
    contract: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    decimals: 6,
    symbol: "USDC",
    name: "USD Coin (Base Sepolia)",
    issuer: "Circle",
    representation: "native",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },
  {
    asset_id: "eip155:84532/erc20:0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
    chain_id: 84532,
    chain: "base-sepolia",
    contract: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
    decimals: 6,
    symbol: "USDT",
    name: "Tether USD (Base Sepolia)",
    issuer: "Tether",
    representation: "bridged",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },

  // Arbitrum Sepolia (421614)
  {
    asset_id: "eip155:421614/slip44:60",
    chain_id: 421614,
    chain: "arbitrum-sepolia",
    contract: null,
    decimals: 18,
    symbol: "ETH",
    name: "Sepolia Ether",
    issuer: "Ethereum",
    representation: "native",
    transfer_profile: "native",
    reference_usd_micros: 3_000_000_000n,
  },
  {
    asset_id: "eip155:421614/erc20:0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d",
    chain_id: 421614,
    chain: "arbitrum-sepolia",
    contract: "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d",
    decimals: 6,
    symbol: "USDC",
    name: "USD Coin (Arbitrum Sepolia)",
    issuer: "Circle",
    representation: "native",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },
  {
    asset_id: "eip155:421614/erc20:0xb1D4538B4571d411F07960EF2838Ce337FE1E80E",
    chain_id: 421614,
    chain: "arbitrum-sepolia",
    contract: "0xb1D4538B4571d411F07960EF2838Ce337FE1E80E",
    decimals: 6,
    symbol: "USDT0",
    name: "USDT0 (Arbitrum Sepolia)",
    issuer: "Tether",
    representation: "omnichain",
    transfer_profile: "standard",
    reference_usd_micros: 1_000_000n,
  },
] as const;

export function resolveChain(input: string | number): ChainConfig {
  const key = String(input).trim().toLowerCase();
  const found = CHAINS.find((c) => c.slug === key || c.aliases.includes(key));
  if (!found) {
    throw new PostkeyError(400, "UNSUPPORTED_OPERATION", `Unsupported chain: ${key}`);
  }
  return found;
}

export function getChainById(chainId: number): ChainConfig | undefined {
  return CHAINS.find((c) => c.chain_id === chainId);
}

export function getTokensForChain(chainId: number): CanonicalToken[] {
  return CANONICAL_TOKENS.filter((t) => t.chain_id === chainId);
}

/**
 * Strictly resolve a token ONLY from the pinned canonical registry.
 * Never resolves unknown contract addresses or ambiguous tickers dynamically!
 */
export function resolveCanonicalToken(chainId: number, tokenOrAssetId: string): CanonicalToken {
  const raw = tokenOrAssetId.trim();
  const lower = raw.toLowerCase();
  const chainTokens = getTokensForChain(chainId);

  // 1. Exact canonical asset_id match (case-insensitive on hex portion)
  const byAssetId = chainTokens.find((t) => t.asset_id.toLowerCase() === lower);
  if (byAssetId) return byAssetId;

  // 2. Exact contract match
  if (/^0x[0-9a-f]{40}$/i.test(raw)) {
    const byContract = chainTokens.find((t) => t.contract?.toLowerCase() === lower);
    if (byContract) return byContract;
    throw new PostkeyError(
      400,
      "POLICY_BLOCKED",
      `Token contract ${raw} is not in the pinned canonical registry for chain ${chainId}`
    );
  }

  // 3. Exact canonical symbol match (distinguishing USDC vs USDC.e, USDT vs USDT0!)
  const upper = raw.toUpperCase();
  const exactSymbolMatches = chainTokens.filter((t) => t.symbol.toUpperCase() === upper);
  if (exactSymbolMatches.length === 1) {
    return exactSymbolMatches[0]!;
  }

  // Allow "USDT" on Arbitrum/Arbitrum Sepolia ONLY if there's an unambiguous single USDT-family token (USDT0)
  // while keeping USDC vs USDC.e strictly distinct!
  if (upper === "USDT") {
    const usdt0 = chainTokens.find((t) => t.symbol === "USDT0");
    if (usdt0 && !chainTokens.some((t) => t.symbol === "USDT")) {
      return usdt0;
    }
  }

  throw new PostkeyError(
    400,
    "POLICY_BLOCKED",
    `Unknown or ambiguous token "${raw}" on chain ${chainId}; use exact canonical symbol or asset_id`
  );
}

export function parseDecimalToAtomic(decimalStr: string, decimals: number): bigint {
  const trimmed = decimalStr.trim();
  if (!/^\d+(\.\d+)?$/.test(trimmed)) {
    throw new PostkeyError(400, "INVALID_AMOUNT", `Invalid decimal amount: ${decimalStr}`);
  }
  const [wholePart = "0", fracPart = ""] = trimmed.split(".");
  if (fracPart.length > decimals) {
    throw new PostkeyError(
      400,
      "INVALID_AMOUNT",
      `Amount ${decimalStr} exceeds ${decimals} decimal places`
    );
  }
  const paddedFrac = fracPart.padEnd(decimals, "0");
  const atomic = BigInt(`${wholePart}${paddedFrac}`);
  if (atomic <= 0n) {
    throw new PostkeyError(400, "INVALID_AMOUNT", "Amount must be strictly positive");
  }
  return atomic;
}

export function formatAtomicToDecimal(atomic: bigint, decimals: number, maxFrac?: number): string {
  if (atomic < 0n) {
    throw new Error("Negative atomic amount unsupported");
  }
  const factor = 10n ** BigInt(decimals);
  const whole = atomic / factor;
  const rem = atomic % factor;
  if (rem === 0n) {
    return decimals <= 6 ? `${whole.toString()}.00` : whole.toString();
  }
  let frac = rem.toString().padStart(decimals, "0").replace(/0+$/, "");
  if (maxFrac !== undefined && frac.length > maxFrac) {
    frac = frac.slice(0, maxFrac).replace(/0+$/, "");
  }
  if (decimals <= 6 && frac.length < 2) {
    frac = frac.padEnd(2, "0");
  }
  return frac.length > 0 ? `${whole.toString()}.${frac}` : whole.toString();
}

export function estimateUsdMicros(token: CanonicalToken, amountAtomic: bigint): bigint {
  const scale = 10n ** BigInt(token.decimals);
  return (amountAtomic * token.reference_usd_micros) / scale;
}

export function formatUsdMicros(usdMicros: bigint): string {
  const whole = usdMicros / 1_000_000n;
  const cents = (usdMicros % 1_000_000n) / 10_000n;
  return `${whole.toString()}.${cents.toString().padStart(2, "0")}`;
}

export function isValidEvmAddress(addr: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(addr);
}

export function normalizeEvmAddress(addr: string): string {
  if (!isValidEvmAddress(addr)) {
    throw new PostkeyError(400, "INVALID_ADDRESS", `Invalid EVM address: ${addr}`);
  }
  return addr.toLowerCase();
}

export function abbreviateAddress(addr: string): string {
  if (!isValidEvmAddress(addr)) return addr.slice(0, 14);
  return `${addr.slice(0, 8)}...${addr.slice(-6)}`;
}

export function buildExplorerUrl(chainId: number, txHash: string): string | undefined {
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) return undefined;
  const chain = getChainById(chainId);
  if (!chain) return undefined;
  return `${chain.explorer_tx_prefix}${txHash}`;
}
