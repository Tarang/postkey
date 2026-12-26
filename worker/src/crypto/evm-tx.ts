import contractsManifest from "../../../contracts/abi/postkey-contracts.v1.json" with { type: "json" };
import ledgerManifest from "../../../contracts/abi/postkey-contracts.v2.json" with { type: "json" };
import { bytesToHex, concatBytes, hexToBytes, keccak256 } from "./encoding.js";
import { normalizeEvmAddress } from "../registry.js";
import { PostkeyError, type Env, type SupportedIntent } from "../types.js";

export const ENTRYPOINT_V07_ADDRESS = contractsManifest.canonical_entrypoint_v07.toLowerCase();
export const NATIVE_ETH_SENTINEL = contractsManifest.native_eth_sentinel.toLowerCase();
export const POSTKEY_SMART_ACCOUNT_CREATION_CODE_HEX =
  contractsManifest.contracts.PostkeySmartAccount.creationCode;
export const POSTKEY_SMART_ACCOUNT_CREATION_CODE_HASH =
  contractsManifest.contracts.PostkeySmartAccount.creationCodeHash.toLowerCase();
export const LEDGER_ACCOUNT_CREATION_CODE_HASH =
  ledgerManifest.contracts.PostkeySmartAccount.creationCodeHash.toLowerCase();

export const MAX_RECOVERY_DELAY_SEC = 30 * 86400; // 30 days max recovery timelock
export const SMART_ACCOUNT_VERIFICATION_GAS_LIMIT = 350_000n;
export const SMART_ACCOUNT_PRE_VERIFICATION_GAS = 60_000n;
export const SMART_ACCOUNT_MIN_TRANSFER_CALL_GAS = 120_000n;
export const LEDGER_TRANSFER_CALL_GAS = 300_000n;
export const SMART_ACCOUNT_MIN_SWAP_CALL_GAS = 320_000n;
export const EOA_MIN_SWAP_GAS = 280_000n;

/**
 * Fail-closed lookup for configured PostkeyAccountFactory address (never falls back to dummy addresses!).
 */
export function requirePinnedFactoryAddress(env: Env): string {
  const raw = env.POSTKEY_ACCOUNT_FACTORY_ADDRESS?.trim();
  if (!raw) {
    throw new PostkeyError(
      503,
      "CONTRACTS_NOT_CONFIGURED",
      "POSTKEY_ACCOUNT_FACTORY_ADDRESS is not configured for Smart Account pairing"
    );
  }
  return normalizeEvmAddress(raw);
}

/**
 * Fail-closed lookup for configured SwapGuard address (never falls back to dummy addresses!).
 */
export function requirePinnedSwapGuardAddress(env: Env): string {
  const raw = env.SWAP_GUARD_ADDRESS?.trim();
  if (!raw) {
    throw new PostkeyError(
      503,
      "CONTRACTS_NOT_CONFIGURED",
      "SWAP_GUARD_ADDRESS is not configured for Smart Account guarded swaps"
    );
  }
  return normalizeEvmAddress(raw);
}

// Minimal deterministic RLP encoder for EIP-1559 unsigned transactions (type 0x02)
type RlpInput = Uint8Array | RlpInput[];

function encodeRlpLength(len: number, offset: number): Uint8Array {
  if (len < 56) {
    return new Uint8Array([len + offset]);
  }
  const lenHex = len.toString(16);
  const lenBytes = hexToBytes(lenHex.length % 2 === 0 ? lenHex : `0${lenHex}`);
  return concatBytes(new Uint8Array([offset + 55 + lenBytes.length]), lenBytes);
}

export function rlpEncode(input: RlpInput): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.length === 1 && input[0]! < 0x80) {
      return input;
    }
    return concatBytes(encodeRlpLength(input.length, 0x80), input);
  }
  const encodedItems = input.map((i) => rlpEncode(i));
  const payload = concatBytes(...encodedItems);
  return concatBytes(encodeRlpLength(payload.length, 0xc0), payload);
}

export function bigintToMinimalBytes(value: bigint): Uint8Array {
  if (value < 0n) throw new Error("RLP integer must be non-negative");
  if (value === 0n) return new Uint8Array(0);
  const hex = value.toString(16);
  return hexToBytes(hex.length % 2 === 0 ? hex : `0${hex}`);
}

export function pad32(bytes: Uint8Array): Uint8Array {
  if (bytes.length > 32) throw new Error(`Byte slice exceeds 32 bytes: ${bytes.length}`);
  const out = new Uint8Array(32);
  out.set(bytes, 32 - bytes.length);
  return out;
}

export function encodeUint256Word(value: bigint): Uint8Array {
  if (value < 0n) throw new Error("uint256 cannot be negative");
  return pad32(bigintToMinimalBytes(value));
}

export function encodeAddressWord(address: string): Uint8Array {
  return pad32(hexToBytes(address));
}

function encodeDynamicBytes(data: Uint8Array): Uint8Array {
  const paddedLen = Math.ceil(data.length / 32) * 32;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  return concatBytes(encodeUint256Word(BigInt(data.length)), padded);
}

/**
 * Encodes standard ERC-20 transfer(address,uint256) calldata (selector 0xa9059cbb).
 */
export function encodeErc20TransferCalldata(recipient: string, amountAtomic: bigint): Uint8Array {
  return concatBytes(
    hexToBytes("0xa9059cbb"),
    encodeAddressWord(recipient),
    encodeUint256Word(amountAtomic)
  );
}

/**
 * Encodes ERC-20 approve(address,uint256) calldata (selector 0x095ea7b3).
 */
export function encodeErc20ApproveCalldata(spender: string, amountAtomic: bigint): Uint8Array {
  return concatBytes(
    hexToBytes("0x095ea7b3"),
    encodeAddressWord(spender),
    encodeUint256Word(amountAtomic)
  );
}

export interface UnsignedEip1559TxParams {
  chainId: number;
  nonce: bigint;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  gasLimit: bigint;
  to: string;
  value: bigint;
  data: Uint8Array;
}

/**
 * Builds canonical EIP-1559 unsigned transaction payload:
 * 0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList=[]])
 */
export function encodeUnsignedEip1559Tx(tx: UnsignedEip1559TxParams): Uint8Array {
  const fields: RlpInput = [
    bigintToMinimalBytes(BigInt(tx.chainId)),
    bigintToMinimalBytes(tx.nonce),
    bigintToMinimalBytes(tx.maxPriorityFeePerGas),
    bigintToMinimalBytes(tx.maxFeePerGas),
    bigintToMinimalBytes(tx.gasLimit),
    hexToBytes(tx.to),
    bigintToMinimalBytes(tx.value),
    tx.data,
    [], // empty accessList
  ];
  return concatBytes(new Uint8Array([0x02]), rlpEncode(fields));
}

/**
 * ERC-4337 v0.7 PackedUserOperation aligned byte-for-byte with `crates/postkey-evm/src/userop.rs`.
 */
export interface PackedUserOperationUnsigned {
  sender: string;
  nonce: string; // base-10 decimal AtomicAmount
  init_code_hex: string;
  call_data_hex: string;
  account_gas_limits_hex: string;
  pre_verification_gas: string; // base-10 decimal AtomicAmount
  gas_fees_hex: string;
  paymaster_and_data_hex: string;
  signature_hex: string;
  entry_point: string;
  chain_id: number;
}

function encodeBytes32Pack(high128: bigint, low128: bigint): string {
  const hi = pad32(bigintToMinimalBytes(high128)).subarray(16, 32);
  const lo = pad32(bigintToMinimalBytes(low128)).subarray(16, 32);
  return `0x${bytesToHex(concatBytes(hi, lo))}`;
}

/**
 * Encodes PostkeySmartAccount.execute(address target, uint256 value, bytes data)
 * Selector: 0xb61d27f6
 */
export function encodeSmartAccountExecute(
  target: string,
  value: bigint,
  data: Uint8Array
): Uint8Array {
  return concatBytes(
    hexToBytes("0xb61d27f6"),
    encodeAddressWord(target),
    encodeUint256Word(value),
    encodeUint256Word(96n), // offset to dynamic bytes
    encodeDynamicBytes(data)
  );
}

export interface GuardedSwapParamsInput {
  deadline: bigint;
  tokenIn: string;
  tokenOut: string;
  amountIn: bigint;
  maxSpend: bigint;
  minGain: bigint;
  router: string;
  allowanceTarget: string;
  routerCalldata: Uint8Array;
}

/**
 * Encodes PostkeySmartAccount.executeGuardedSwap(address swapGuard, GuardedSwapParams params)
 * Selector: 0xd9ef606a (matches `contracts/abi/postkey-contracts.v1.json` byte-for-byte!)
 *
 * GuardedSwapParams is a dynamic tuple:
 * (uint64 deadline, address tokenIn, address tokenOut, uint256 amountIn, uint256 maxSpend,
 *  uint256 minGain, address router, address allowanceTarget, bytes routerCalldata)
 */
export function encodeSmartAccountExecuteGuardedSwap(
  swapGuard: string,
  params: GuardedSwapParamsInput
): Uint8Array {
  const tupleHeadOffset = 64n; // word0 = swapGuard, word1 = offset to tuple (64)
  const routerCalldataOffset = 288n; // 9 fields * 32 bytes inside tuple head
  return concatBytes(
    hexToBytes("0xd9ef606a"),
    encodeAddressWord(swapGuard),
    encodeUint256Word(tupleHeadOffset),
    // Tuple head (9 words)
    encodeUint256Word(params.deadline),
    encodeAddressWord(params.tokenIn),
    encodeAddressWord(params.tokenOut),
    encodeUint256Word(params.amountIn),
    encodeUint256Word(params.maxSpend),
    encodeUint256Word(params.minGain),
    encodeAddressWord(params.router),
    encodeAddressWord(params.allowanceTarget),
    encodeUint256Word(routerCalldataOffset),
    // Dynamic tail: routerCalldata
    encodeDynamicBytes(params.routerCalldata)
  );
}

/**
 * Encodes SwapGuard.executeGuardedSwap(GuardedSwapParams params) (selector 0x8eab9146)
 */
export function encodeSwapGuardExecuteGuardedSwap(params: GuardedSwapParamsInput): Uint8Array {
  const tupleHeadOffset = 32n;
  const routerCalldataOffset = 288n;
  return concatBytes(
    hexToBytes("0x8eab9146"),
    encodeUint256Word(tupleHeadOffset),
    encodeUint256Word(params.deadline),
    encodeAddressWord(params.tokenIn),
    encodeAddressWord(params.tokenOut),
    encodeUint256Word(params.amountIn),
    encodeUint256Word(params.maxSpend),
    encodeUint256Word(params.minGain),
    encodeAddressWord(params.router),
    encodeAddressWord(params.allowanceTarget),
    encodeUint256Word(routerCalldataOffset),
    encodeDynamicBytes(params.routerCalldata)
  );
}

export function buildUnsignedUserOpFromCallData(params: {
  sender: string;
  nonce: bigint;
  chainId: number;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  callGasLimit: bigint;
  verificationGasLimit: bigint;
  preVerificationGas: bigint;
  callData: Uint8Array;
}): PackedUserOperationUnsigned {
  return {
    sender: params.sender.toLowerCase(),
    nonce: params.nonce.toString(),
    init_code_hex: "0x",
    call_data_hex: `0x${bytesToHex(params.callData)}`,
    account_gas_limits_hex: encodeBytes32Pack(params.verificationGasLimit, params.callGasLimit),
    pre_verification_gas: params.preVerificationGas.toString(),
    gas_fees_hex: encodeBytes32Pack(params.maxPriorityFeePerGas, params.maxFeePerGas),
    paymaster_and_data_hex: "0x",
    signature_hex: "0x",
    entry_point: ENTRYPOINT_V07_ADDRESS,
    chain_id: params.chainId,
  };
}

/**
 * Computes counterfactual CREATE2 address:
 * keccak256(0xff || factory(20B) || salt(32B) || initCodeHash(32B))[12..32]
 */
export function computeCreate2Address(
  factoryAddress: string,
  salt32Hex: string,
  initCodeHash32Hex: string
): string {
  const factory = hexToBytes(factoryAddress);
  const salt = pad32(hexToBytes(salt32Hex));
  const initCodeHash = pad32(hexToBytes(initCodeHash32Hex));
  if (factory.length !== 20) throw new Error("Invalid factory address");
  const digest = keccak256(concatBytes(new Uint8Array([0xff]), factory, salt, initCodeHash));
  return `0x${bytesToHex(digest.subarray(12))}`;
}

/**
 * Computes counterfactual Smart Account CREATE2 salt matching PostkeyAccountFactory.computeSalt:
 * keccak256(abi.encode(bytes32(ownerQx), bytes32(ownerQy), address(recoveryOwner), uint64(recoveryDelay), uint256(salt)))
 */
export function computeSmartAccountBindingSalt(params: {
  pocketPubKey64: Uint8Array; // ownerQx(32) || ownerQy(32)
  backupOwner: string;
  recoveryDelay?: bigint;
  userSaltHex: string;
}): string {
  const x = params.pocketPubKey64.subarray(0, 32);
  const y = params.pocketPubKey64.subarray(32, 64);
  const digest = keccak256(
    concatBytes(
      x,
      y,
      encodeAddressWord(params.backupOwner),
      encodeUint256Word(params.recoveryDelay ?? 0n),
      pad32(hexToBytes(params.userSaltHex))
    )
  );
  return `0x${bytesToHex(digest)}`;
}

/**
 * Derives canonical PostkeySmartAccount initCodeHash strictly SERVER-SIDE from the pinned
 * v1 or v2 creationCode selected by the pinned factory (never caller-supplied bytecode):
 * keccak256(PostkeySmartAccount.creationCode || abi.encode(entryPoint, ownerQx, ownerQy, recoveryOwner, recoveryDelay))
 */
export function computeCanonicalSmartAccountInitCodeHash(params: {
  pocketPubKey64: Uint8Array;
  backupOwner: string;
  recoveryDelay: bigint;
  accountVersion?: 1 | 2;
}): string {
  const creationCode = hexToBytes(params.accountVersion === 2
    ? ledgerManifest.contracts.PostkeySmartAccount.creationCode
    : POSTKEY_SMART_ACCOUNT_CREATION_CODE_HEX);
  const ownerQx = params.pocketPubKey64.subarray(0, 32);
  const ownerQy = params.pocketPubKey64.subarray(32, 64);
  const constructorArgs = concatBytes(
    encodeAddressWord(ENTRYPOINT_V07_ADDRESS),
    ownerQx,
    ownerQy,
    encodeAddressWord(params.backupOwner),
    encodeUint256Word(params.recoveryDelay)
  );
  return `0x${bytesToHex(keccak256(concatBytes(creationCode, constructorArgs)))}`;
}

/**
 * Derives the exact canonical counterfactual PostkeySmartAccount address server-side.
 */
export function computeCanonicalSmartAccountAddress(params: {
  factoryAddress: string;
  pocketPubKey64: Uint8Array;
  backupOwner: string;
  recoveryDelay: bigint;
  userSaltHex: string;
  accountVersion?: 1 | 2;
}): { create2Salt: string; initCodeHash: string; address: string } {
  const create2Salt = computeSmartAccountBindingSalt({
    pocketPubKey64: params.pocketPubKey64,
    backupOwner: params.backupOwner,
    recoveryDelay: params.recoveryDelay,
    userSaltHex: params.userSaltHex,
  });
  const initCodeHash = computeCanonicalSmartAccountInitCodeHash({
    accountVersion: params.accountVersion,
    pocketPubKey64: params.pocketPubKey64,
    backupOwner: params.backupOwner,
    recoveryDelay: params.recoveryDelay,
  });
  const address = computeCreate2Address(params.factoryAddress, create2Salt, initCodeHash);
  return { create2Salt, initCodeHash, address };
}

/**
 * Builds unsigned execution target/value/data for a closed SupportedIntent.
 */
export function resolveIntentExecutionCall(
  intent: SupportedIntent,
  tokenContract: string | null,
  swapTx?: { to: string; data: string; value: string }
): { to: string; value: bigint; data: Uint8Array } {
  switch (intent.kind) {
    case "native_transfer":
      return {
        to: intent.recipient.toLowerCase(),
        value: BigInt(intent.amount_atomic),
        data: new Uint8Array(0),
      };
    case "erc20_transfer": {
      if (!tokenContract) throw new Error("Missing token contract for ERC-20 transfer");
      return {
        to: tokenContract.toLowerCase(),
        value: 0n,
        data: encodeErc20TransferCalldata(intent.recipient, BigInt(intent.amount_atomic)),
      };
    }
    case "exact_input_swap": {
      if (!swapTx) throw new Error("Missing 0x swap execution quote");
      return {
        to: swapTx.to.toLowerCase(),
        value: BigInt(swapTx.value || "0"),
        data: hexToBytes(swapTx.data),
      };
    }
  }
}
