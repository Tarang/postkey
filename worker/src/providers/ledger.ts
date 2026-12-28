import { base64UrlToBytes, bytesToHex, keccak256, utf8ToBytes } from "../crypto/encoding.js";
import {
  ENTRYPOINT_V07_ADDRESS,
  LEDGER_TRANSFER_CALL_GAS,
  SMART_ACCOUNT_PRE_VERIFICATION_GAS,
  SMART_ACCOUNT_VERIFICATION_GAS_LIMIT,
} from "../crypto/evm-tx.js";
import { getChainById, isValidEvmAddress, resolveCanonicalToken, type ChainConfig } from "../registry.js";
import { PostkeyError, type Env, type PocketMode } from "../types.js";
import { EvmRpcClient, getRpcUrlForChain, mapWithConcurrency } from "./rpc.js";

const ZERO = "0x" + "0".repeat(40);
const MAX_GAS_WEI = 10_000_000_000_000_000n;
const GAS_UNITS = LEDGER_TRANSFER_CALL_GAS + SMART_ACCOUNT_PRE_VERIFICATION_GAS + SMART_ACCOUNT_VERIFICATION_GAS_LIMIT;

function configurationError(): never {
  throw new PostkeyError(503, "CONTRACTS_NOT_CONFIGURED",
    "Ledger wallets need a distinct deployed v2 factory and a supported network in the Postkey configuration.");
}

export function ledgerConfiguration(env: Env): { factory: string; chain: ChainConfig; usdc: string } {
  const factory = env.POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS?.trim().toLowerCase() ?? "";
  const id = env.POSTKEY_LEDGER_CHAIN_ID?.trim() ?? "";
  const chain = getChainById(Number(id));
  if (!chain || String(chain.chain_id) !== id || !isValidEvmAddress(factory) || factory === ZERO ||
      factory === env.POSTKEY_ACCOUNT_FACTORY_ADDRESS?.trim().toLowerCase()) configurationError();
  const token = resolveCanonicalToken(chain.chain_id, "USDC");
  if (!token.contract || token.decimals !== 6 || token.transfer_profile !== "standard") configurationError();
  return { factory, chain, usdc: token.contract.toLowerCase() };
}

/** Only operator pins select account bytecode. The version is never supplied by an agent or device. */
export function smartFactoryVersion(env: Env, requested: string | null | undefined): 1 | 2 {
  const v1 = env.POSTKEY_ACCOUNT_FACTORY_ADDRESS?.trim().toLowerCase();
  const v2 = env.POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS?.trim().toLowerCase();
  if (!v1 && !v2) configurationError();
  if (v2 && requested === v2) {
    ledgerConfiguration(env);
    return 2;
  }
  if (v1 && requested === v1 && v1 !== ZERO && isValidEvmAddress(v1)) return 1;
  throw new PostkeyError(400, "UNPINNED_FACTORY_ADDRESS",
    "The wallet factory does not match this Postkey deployment. Check the network and factory settings.");
}

export interface PocketBinding {
  pocket_address: string;
  pocket_mode: PocketMode;
  factory_address: string | null;
  pocket_pub_key: string;
  backup_owner: string | null;
}

export interface LedgerPreflight {
  nonce: number;
  policyVersion: string;
  validUntil: number;
}

export function ledgerForTransfer(
  env: Env,
  pocket: Pick<PocketBinding, "pocket_mode" | "factory_address">,
  chainId: number,
  action: string,
) {
  if (pocket.pocket_mode !== "smart_account" || smartFactoryVersion(env, pocket.factory_address) === 1) {
    return null;
  }
  const config = ledgerConfiguration(env);
  if (chainId !== config.chain.chain_id) {
    throw new PostkeyError(400, "LEDGER_WRONG_NETWORK", "Use " + config.chain.label + " for this Ledger wallet.");
  }
  if (action !== "transfer") {
    throw new PostkeyError(400, "LEDGER_TRANSFER_ONLY", "Ledger wallets currently support USDC transfers only.");
  }
  return config;
}

function requireNetwork(value: unknown, chainId: number): void {
  if (value !== "0x" + chainId.toString(16)) {
    throw new PostkeyError(503, "LEDGER_NETWORK_UNVERIFIED", "The network provider could not confirm the Ledger wallet's network.");
  }
}

function unavailable(): never {
  throw new PostkeyError(503, "LEDGER_CHECK_UNAVAILABLE",
    "Could not verify the Ledger wallet and its limits on the network. Try again later.", { retryable: true });
}

function decodeWords(value: unknown, count: number): string[] {
  if (typeof value !== "string" || value.length !== 2 + 64 * count || !/^0x[0-9a-fA-F]+$/.test(value)) unavailable();
  return Array.from({ length: count }, (_, i) => value.slice(2 + 64 * i, 66 + 64 * i).toLowerCase());
}

function uint(word: string, bits: number): bigint {
  const value = BigInt("0x" + word);
  if (value >= (1n << BigInt(bits))) unavailable();
  return value;
}

function wordAddress(word: string): string {
  uint(word, 160);
  return "0x" + word.slice(-40);
}

function selector(signature: string): string {
  return "0x" + bytesToHex(keccak256(utf8ToBytes(signature)).subarray(0, 4));
}

function nonceData(address: string): string {
  return selector("getNonce(address,uint192)") + address.slice(2).padStart(64, "0") + "0".repeat(64);
}

function sequenceNumber(word: string): number {
  const sequence = uint(word, 64);
  if (sequence > BigInt(Number.MAX_SAFE_INTEGER)) unavailable();
  return Number(sequence);
}

// A failed read must not become nonce zero or a guessed future reservation.
export async function readLedgerNonce(rpc: EvmRpcClient, url: string, chainId: number, address: string) {
  const network = await rpc.call<unknown>(url, "eth_chainId", []).catch(unavailable);
  requireNetwork(network, chainId);
  const value = await rpc.call<unknown>(url, "eth_call", [
    { to: ENTRYPOINT_V07_ADDRESS, data: nonceData(address) }, "latest",
  ]).catch(unavailable);
  return sequenceNumber(decodeWords(value, 1)[0]!);
}

// Check the network before sending a wallet address. Read every field at one
// block, including the EntryPoint nonce that changes when the Ledger updates policy.
export async function checkLedgerTransfer(
  env: Env,
  rpc: EvmRpcClient,
  pocket: PocketBinding,
  config: ReturnType<typeof ledgerConfiguration>,
  payment: { contract: string | null; recipient: string; amount: bigint; maxFeePerGas: bigint },
): Promise<LedgerPreflight> {
  const { contract, recipient, amount, maxFeePerGas } = payment;
  if (contract?.toLowerCase() !== config.usdc) {
    throw new PostkeyError(400, "LEDGER_USDC_ONLY", "Choose native USDC for this Ledger wallet.");
  }
  if ([ZERO, pocket.pocket_address, config.usdc, ENTRYPOINT_V07_ADDRESS].includes(recipient.toLowerCase())) {
    throw new PostkeyError(400, "INVALID_RECIPIENT", "Choose a different USDC recipient address.");
  }
  if (amount <= 0n || amount >= (1n << 128n)) {
    throw new PostkeyError(400, "INVALID_AMOUNT", "Choose a positive amount within the Ledger payment limit.");
  }
  const url = getRpcUrlForChain(env, config.chain);
  const address = pocket.pocket_address;
  const call = (method: string, params: unknown[]) => rpc.call<unknown>(url, method, params).catch(unavailable);
  const network = await call("eth_chainId", []);
  requireNetwork(network, config.chain.chain_id);
  const block = await call("eth_blockNumber", []);
  if (typeof block !== "string" || !/^0x(?:0|[1-9a-f][0-9a-f]{0,15})$/.test(block)) unavailable();
  const code = await call("eth_getCode", [address, block]);
  if (code === "0x") {
    throw new PostkeyError(412, "LEDGER_NOT_DEPLOYED", "Finish wallet creation with your Ledger before requesting a payment.");
  }
  if (typeof code !== "string" || !/^0x(?:[0-9a-fA-F]{2})+$/.test(code)) unavailable();

  const fields = ["ACCOUNT_VERSION()", "ENTRY_POINT()", "ownerQx()", "ownerQy()", "recoveryOwner()",
    "frozen()", "spendingPolicy()", "gasRemaining()", "getNonce(address,uint192)"] as const;
  const results = await mapWithConcurrency(fields, 4, async field => {
    const nonce = field === "getNonce(address,uint192)";
    const to = nonce ? ENTRYPOINT_V07_ADDRESS : address;
    const data = nonce ? nonceData(address) : selector(field);
    const result = await call("eth_call", [{ to, data }, block]);
    return [field, decodeWords(result, field === "spendingPolicy()" ? 6 : 1)] as const;
  });
  const words = new Map(results);
  function field(name: typeof fields[number], position = 0): string {
    return words.get(name)?.[position] ?? unavailable();
  }
  const pub = base64UrlToBytes(pocket.pocket_pub_key);
  const owner = pub.length === 65 && pub[0] === 4 ? pub.slice(1) : pub;
  if (uint(field("ACCOUNT_VERSION()"), 256) !== 2n || wordAddress(field("ENTRY_POINT()")) !== ENTRYPOINT_V07_ADDRESS) {
    throw new PostkeyError(409, "LEDGER_ACCOUNT_MISMATCH", "The deployed wallet does not use the expected account version and EntryPoint.");
  }
  if (field("ownerQx()") + field("ownerQy()") !== bytesToHex(owner) ||
      wordAddress(field("recoveryOwner()")) !== pocket.backup_owner) {
    throw new PostkeyError(409, "LEDGER_OWNER_CHANGED", "This iPhone or recovery address no longer matches the deployed wallet.");
  }
  if (uint(field("frozen()"), 1) === 1n) {
    throw new PostkeyError(403, "LEDGER_FROZEN", "The Ledger owner has frozen payments for this wallet.");
  }

  const token = wordAddress(field("spendingPolicy()", 0));
  const single = uint(field("spendingPolicy()", 1), 128);
  const rolling = uint(field("spendingPolicy()", 2), 128);
  const expires = uint(field("spendingPolicy()", 3), 64);
  const spent = uint(field("spendingPolicy()", 4), 128);
  const policyVersion = uint(field("spendingPolicy()", 5), 64);
  if (token === ZERO || single === 0n || rolling === 0n || policyVersion === 0n) {
    throw new PostkeyError(403, "LEDGER_POLICY_INACTIVE", "Enable a USDC spending policy with your Ledger first.");
  }
  if (token !== config.usdc) {
    throw new PostkeyError(403, "LEDGER_TOKEN_MISMATCH", "The Ledger policy does not authorize this network’s native USDC.");
  }
  if (expires <= BigInt(Math.floor(Date.now() / 1000))) {
    throw new PostkeyError(403, "LEDGER_POLICY_EXPIRED", "Renew the spending policy on your Ledger.");
  }
  if (amount > single) {
    throw new PostkeyError(403, "LEDGER_PAYMENT_LIMIT", "This payment exceeds the per-payment limit set with your Ledger.");
  }
  if (spent + amount > rolling) {
    throw new PostkeyError(403, "LEDGER_ROLLING_LIMIT", "This payment exceeds the remaining 24-hour Ledger limit.");
  }
  const maxCost = GAS_UNITS * maxFeePerGas;
  if (maxCost <= 0n || maxCost > MAX_GAS_WEI || maxCost > uint(field("gasRemaining()"), 256)) {
    throw new PostkeyError(403, "LEDGER_GAS_LIMIT", "Network fees exceed the available Ledger fee budget.");
  }
  if (expires > BigInt(Number.MAX_SAFE_INTEGER)) unavailable();
  return { nonce: sequenceNumber(field("getNonce(address,uint192)")), policyVersion: policyVersion.toString(), validUntil: Number(expires) };
}
