import assert from 'node:assert/strict';
import { concatHex, decodeFunctionData, keccak256, padHex, toHex, type Address, type Hex } from 'viem';
import { abi, type Network, type Provider, type Setup } from '../src/wallet.ts';

// Synthetic addresses, bytecode and keys. No browser, RPC service or signer is used.
const net: Network = {
  name: 'Base Sepolia', chainId: 84532, testnet: true,
  factory: '0x1111111111111111111111111111111111111111',
  entryPoint: '0x2222222222222222222222222222222222222222',
  usdc: '0x3333333333333333333333333333333333333333',
  code: '0x60016000', codeHash: keccak256('0x60016000'),
};
const phone: Setup = {
  version: 'postkey/ledger/v2', chainId: net.chainId, factory: net.factory,
  recoveryOwner: '0x4444444444444444444444444444444444444444',
  account: '0x5175338bC909F31A1B5DEEc0B5e3C7F07e3111DD',
  ownerQx: toHex(new Uint8Array(32).fill(0x11)),
  ownerQy: toHex(new Uint8Array(32).fill(0x22)),
  salt: '0', recoveryDelay: 0,
};
const now = 1_800_000_000n;
const hash = toHex(123n, { size: 32 });
const block = '0x234';
const walletArgs = [phone.ownerQx, phone.ownerQy, phone.recoveryOwner, 0n, 0n];
const word = (n: bigint | Hex) => padHex(typeof n === 'bigint' ? toHex(n) : n, { size: 32 });

type Tx = { from: Address; to: Address; data: Hex; chainId: Hex; value: string };
class Wallet implements Provider {
  chainId = net.chainId;
  connected: Address = phone.recoveryOwner;
  deployed = true;
  version = 2n;
  spent = 7_000_000n;
  sent: Tx[] = [];
  responses: Record<string, Hex> = {
    accountCreationCodeHash: net.codeHash, ENTRY_POINT: word(net.entryPoint),
    getAddress: word(phone.account), createAccount: word(phone.account),
    ACCOUNT_VERSION: word(2n), RECOVERY_DELAY: word(0n), recoveryOwner: word(phone.recoveryOwner),
    ownerQx: phone.ownerQx, ownerQy: phone.ownerQy, frozen: word(0n),
    decimals: word(6n), balanceOf: word(75_123_456n), gasRemaining: word(1n),
  };
  receipt: unknown = null;

  async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
    const [first, at] = params;
    switch (method) {
      case 'eth_chainId': return toHex(this.chainId);
      case 'eth_accounts': return [this.connected];
      case 'eth_getBlockByNumber':
        assert.deepEqual(params, ['latest', false]);
        return { number: block, timestamp: toHex(now) };
      case 'eth_getCode':
        assert.deepEqual(params, [phone.account, block]);
        return this.deployed ? '0x6001' : '0x';
      case 'eth_getBalance':
        assert.deepEqual(params, [phone.account, block]);
        return '0xde0b6b3a7640000';
      case 'eth_call': {
        const tx = first as Tx;
        const { functionName, args } = decodeFunctionData({ abi, data: tx.data });
        if (tx.from) {
          assert.equal(at, 'latest');
          assert.equal(tx.from, phone.recoveryOwner);
          assert.equal(tx.to, functionName === 'createAccount' ? net.factory : phone.account);
          return this.responses[functionName] ?? '0x';
        }
        assert.equal(at, block);
        if (functionName === 'getAddress') assert.deepEqual(args, walletArgs);
        if (functionName === 'balanceOf') assert.deepEqual(args, [phone.account]);
        if (functionName === 'spendingPolicy') {
          return concatHex([net.usdc, 100_000_000n, 500_000_000n, now + 86400n, this.spent, this.version].map(word));
        }
        assert.ok(this.responses[functionName], 'Unexpected read of ' + functionName);
        return this.responses[functionName];
      }
      case 'eth_estimateGas': return '0x5208';
      case 'eth_sendTransaction': this.sent.push(first as Tx); return hash;
      case 'eth_getTransactionReceipt':
        assert.deepEqual(params, [hash]);
        return this.receipt;
      default: throw new Error('Unexpected method ' + method);
    }
  }
}

export { net, phone, hash, now, word, walletArgs, Wallet };
