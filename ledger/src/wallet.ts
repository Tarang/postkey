import {
  concatHex, decodeFunctionResult, encodeAbiParameters, encodeFunctionData, getAddress,
  getCreate2Address, isAddress, keccak256, parseAbi, parseAbiParameters, parseUnits,
  toHex, zeroAddress, type Address, type Hex,
} from 'viem';

export type Network = {
  chainId: number;
  name: string;
  testnet: boolean;
  factory: Address;
  entryPoint: Address;
  usdc: Address;
  code: Hex;
  codeHash: Hex;
};

export type Setup = {
  version: 'postkey/ledger/v2';
  chainId: number;
  factory: Address;
  account: Address;
  recoveryOwner: Address;
  ownerQx: Hex;
  ownerQy: Hex;
  salt: '0';
  recoveryDelay: 0;
};

export type Provider = {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
  on?(name: string, callback: () => void): void;
  removeListener?(name: string, callback: () => void): void;
};

export const abi = parseAbi([
  'function ENTRY_POINT() view returns (address)',
  'function accountCreationCodeHash() view returns (bytes32)',
  'function getAddress(bytes32, bytes32, address, uint64, uint256) view returns (address)',
  'function createAccount(bytes32, bytes32, address, uint64, uint256) returns (address)',
  'function ACCOUNT_VERSION() view returns (uint256)',
  'function recoveryOwner() view returns (address)',
  'function ownerQx() view returns (bytes32)',
  'function ownerQy() view returns (bytes32)',
  'function RECOVERY_DELAY() view returns (uint64)',
  'function frozen() view returns (bool)',
  'function gasRemaining() view returns (uint256)',
  'function spendingPolicy() view returns (address, uint128, uint128, uint64, uint128, uint64)',
  'function setSpendingPolicy(address, uint128, uint128, uint64)',
  'function revokeSpendingPolicy()',
  'function freeze()',
  'function unfreeze()',
  'function recoverNative(address, uint256)',
  'function recoverEntryPointDeposit(address, uint256)',
  'function recoverErc20(address, address, uint256)',
  'function balanceOf(address) view returns (uint256)',
  'function decimals() view returns (uint8)',
]);

export class Notice extends Error {}

function ensure(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Notice(message);
}

function address(value: unknown): Address {
  ensure(typeof value === 'string' && isAddress(value) && value !== zeroAddress,
    'Check the complete 0x address and its capitalization.');
  return getAddress(value);
}

function word(value: unknown): Hex {
  ensure(typeof value === 'string' && /^0x[0-9a-fA-F]{64}$/.test(value),
    'The phone details are incomplete. Copy the whole setup from Postkey.');
  return value.toLowerCase() as Hex;
}

function quantity(value: unknown): bigint {
  ensure(typeof value === 'string' && /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/.test(value),
    'The wallet returned an unreadable amount. Refresh the page and reconnect.');
  return BigInt(value);
}

function factoryArgs(setup: Setup) {
  return [setup.ownerQx, setup.ownerQy, setup.recoveryOwner, 0n, 0n] as const;
}

// Reproduce the deployed factory's deterministic address locally. The pasted data
// cannot choose a different creation bytecode, chain, entry point or token.
export function expectedAccount(network: Network, setup: Setup) {
  const salt = keccak256(encodeAbiParameters(
    parseAbiParameters('bytes32, bytes32, address, uint64, uint256'), factoryArgs(setup)));
  const constructor = encodeAbiParameters(
    parseAbiParameters('address, bytes32, bytes32, address, uint64'),
    [network.entryPoint, setup.ownerQx, setup.ownerQy, setup.recoveryOwner, 0n]);
  return getCreate2Address({ from: network.factory, salt, bytecode: concatHex([network.code, constructor]) });
}

export function parseSetup(network: Network, input: string): Setup | Address {
  const text = input.trim();
  if (text.startsWith('0x')) return address(text);
  ensure(text.startsWith('{') && text.length <= 3000, 'Paste the setup from your iPhone or the smart wallet address.');
  let s: Record<string, unknown>;
  try { s = JSON.parse(text); }
  catch { throw new Notice('The setup looks incomplete. Copy it again on your iPhone.'); }
  const fields = ['version', 'chainId', 'factory', 'account', 'recoveryOwner', 'ownerQx', 'ownerQy', 'salt', 'recoveryDelay'];
  ensure(s.version === 'postkey/ledger/v2' && s.salt === '0' && s.recoveryDelay === 0 &&
    Object.keys(s).every(key => fields.includes(key)), 'Use the original Postkey V2 setup from your iPhone.');
  ensure(s.chainId === network.chainId && address(s.factory) === network.factory,
    'This setup belongs to another network or deployment. Check your Postkey settings.');
  const setup: Setup = {
    version: 'postkey/ledger/v2', chainId: network.chainId, factory: network.factory,
    account: address(s.account), ownerQx: word(s.ownerQx), ownerQy: word(s.ownerQy),
    recoveryOwner: address(s.recoveryOwner), salt: '0', recoveryDelay: 0,
  };
  ensure(expectedAccount(network, setup) === setup.account,
    'The phone details do not match the smart wallet address. Check the setup on your iPhone.');
  return setup;
}

export function amount(text: string, decimals: 6 | 18) {
  ensure(text.length <= 78 && new RegExp('^(?:0|[1-9][0-9]*)(?:\\.[0-9]{1,' + decimals + '})?$').test(text),
    'Enter a positive amount with up to ' + decimals + ' decimal places.');
  const n = parseUnits(text, decimals);
  ensure(n > 0n && n < (1n << 128n), 'Choose a positive amount within the supported range.');
  return n;
}

export type Policy = {
  token: Address;
  payment: bigint;
  daily: bigint;
  expires: bigint;
  spent: bigint;
  version: bigint;
};
export type Snapshot = {
  setup: Setup;
  now: bigint;
  deployed: boolean;
  frozen: boolean;
  policy?: Policy;
  eth?: bigint;
  feeDeposit?: bigint;
  usdc?: bigint;
  gasRemaining?: bigint;
};

export type Action =
  | { type: 'create' | 'freeze' | 'unfreeze' | 'revoke' }
  | { type: 'policy'; payment: bigint; daily: bigint; expires: bigint }
  | { type: 'recover'; asset: 'USDC' | 'ETH' | 'deposit'; amount: bigint };

export function newPolicy(s: Snapshot, payment: string, daily: string, days: number): Action {
  ensure(Number.isInteger(days) && days > 0 && days <= 30, 'Choose a duration between one and 30 days.');
  const per = amount(payment, 6), window = amount(daily, 6);
  ensure(per <= window, 'Set the payment limit at or below the 24-hour limit.');
  return { type: 'policy', payment: per, daily: window, expires: s.now + BigInt(days) * 86400n };
}

export function buildTransaction(net: Network, s: Snapshot, a: Action) {
  const { setup } = s;
  const from = setup.recoveryOwner;
  const to = a.type === 'create' ? net.factory : setup.account;
  let data: Hex;
  ensure(s.deployed === (a.type !== 'create'), 'The wallet has changed. Refresh before continuing.');
  switch (a.type) {
    case 'create':
      data = encodeFunctionData({ abi, functionName: 'createAccount', args: factoryArgs(setup) });
      break;
    case 'policy':
      ensure(!s.frozen && a.payment > 0n && a.payment <= a.daily && a.daily < (1n << 128n) &&
        a.expires > s.now && a.expires <= s.now + 30n * 86400n,
        'Check the payment limit, 24-hour limit and expiry. The wallet must be unfrozen.');
      data = encodeFunctionData({ abi, functionName: 'setSpendingPolicy',
        args: [net.usdc, a.payment, a.daily, a.expires] });
      break;
    case 'freeze':
      ensure(!s.frozen, 'This wallet is already frozen.');
      data = encodeFunctionData({ abi, functionName: 'freeze' });
      break;
    case 'unfreeze':
      ensure(s.frozen, 'This wallet is not frozen.');
      data = encodeFunctionData({ abi, functionName: 'unfreeze' });
      break;
    case 'revoke':
      ensure(s.policy && s.policy.expires > 0n, 'No spending rules are set.');
      data = encodeFunctionData({ abi, functionName: 'revokeSpendingPolicy' });
      break;
    case 'recover': {
      const balance = a.asset === 'USDC' ? s.usdc : a.asset === 'ETH' ? s.eth : s.feeDeposit;
      ensure(balance !== undefined && a.amount > 0n && a.amount <= balance,
        'Enter an amount up to your verified balance.');
      // Only recover to the Ledger that currently controls this wallet.
      data = a.asset === 'USDC'
        ? encodeFunctionData({ abi, functionName: 'recoverErc20', args: [net.usdc, from, a.amount] })
        : encodeFunctionData({ abi, functionName: a.asset === 'ETH' ? 'recoverNative' : 'recoverEntryPointDeposit',
          args: [from, a.amount] });
      break;
    }
  }
  return { from, to, data, chainId: toHex(net.chainId), value: '0x0' };
}

export class Session {
  readonly net: Network;
  readonly rpc: Provider;

  constructor(net: Network, rpc: Provider) {
    this.net = net;
    this.rpc = rpc;
  }

  async checkOwner(expected?: Address) {
    const [chain, accounts] = await Promise.all([
      this.rpc.request({ method: 'eth_chainId' }),
      this.rpc.request({ method: 'eth_accounts' }),
    ]);
    ensure(quantity(chain) === BigInt(this.net.chainId), 'Switch your wallet to ' + this.net.name + ' and try again.');
    ensure(Array.isArray(accounts) && accounts.length, 'Connect the Ledger recovery account first.');
    const owner = address(accounts[0]);
    ensure(!expected || expected === owner, 'Select the Ledger recovery account shown in your iPhone setup.');
    return owner;
  }

  async inspect(input: Setup | Address): Promise<Snapshot> {
    const n = this.net;
    const wallet = typeof input === 'string' ? input : input.account;
    const owner = await this.checkOwner(typeof input === 'string' ? undefined : input.recoveryOwner);
    const block = await this.rpc.request({ method: 'eth_getBlockByNumber', params: ['latest', false] }) as
      { number: unknown; timestamp: unknown } | null;
    ensure(block, 'The wallet could not load the latest block. Try again.');
    const at = toHex(quantity(block.number)), now = quantity(block.timestamp);
    const send = (method: string, arg: unknown) => this.rpc.request({ method, params: [arg, at] });
    const read = async (to: Address, functionName: 'ownerQx' | 'ownerQy' | 'ENTRY_POINT' | 'accountCreationCodeHash' |
        'ACCOUNT_VERSION' | 'frozen' | 'recoveryOwner' | 'RECOVERY_DELAY' | 'spendingPolicy' | 'decimals' |
        'balanceOf' | 'getAddress' | 'gasRemaining', args: readonly [] | readonly [Address] | ReturnType<typeof factoryArgs> = []) => {
      const data = encodeFunctionData({ abi, functionName, args });
      const result = await send('eth_call', { to, data });
      ensure(typeof result === 'string' && /^0x(?:[0-9a-fA-F]{64})+$/.test(result),
        'No valid contract response. Check the wallet address and network.');
      return decodeFunctionResult({ abi, functionName, data: result as Hex });
    };
    const [hash, entryPoint, code] = await Promise.all([
      read(n.factory, 'accountCreationCodeHash'), read(n.factory, 'ENTRY_POINT'), send('eth_getCode', wallet),
    ]);
    ensure(hash === n.codeHash && entryPoint === n.entryPoint, 'The account factory does not match this Postkey release.');
    ensure(typeof code === 'string' && /^0x(?:[0-9a-fA-F]{2})*$/.test(code), 'Could not verify the smart wallet contract.');
    const deployed = code !== '0x';
    ensure(deployed || typeof input !== 'string', 'This address has no smart wallet yet. Paste the iPhone setup to create one.');
    let setup = input as Setup;
    if (deployed) {
      const [version, recovery, x, y, delay, entry] = await Promise.all([
        read(wallet, 'ACCOUNT_VERSION'), read(wallet, 'recoveryOwner'), read(wallet, 'ownerQx'),
        read(wallet, 'ownerQy'), read(wallet, 'RECOVERY_DELAY'), read(wallet, 'ENTRY_POINT'),
      ]);
      ensure(version === 2n && entry === n.entryPoint && delay === 0n,
        'This wallet is not a supported Postkey V2 account.');
      ensure(recovery === owner, 'The connected wallet does not control recovery for this account.');
      if (typeof input === 'string') {
        setup = { version: 'postkey/ledger/v2', chainId: n.chainId, factory: n.factory,
          account: wallet, ownerQx: word(x), ownerQy: word(y), recoveryOwner: owner, salt: '0', recoveryDelay: 0 };
      } else {
        ensure(input.ownerQx === x && input.ownerQy === y, 'The phone key has changed. Check the recovery instructions.');
      }
    }
    ensure(expectedAccount(n, setup) === wallet && await read(n.factory, 'getAddress', factoryArgs(setup)) === wallet,
      'The smart wallet does not match the original phone, recovery account and factory.');
    await this.checkOwner(owner);
    if (!deployed) return { setup, now, deployed, frozen: false };
    const [frozen, limits, gasRemaining, eth, feeDeposit, usdc] = await Promise.all([
      read(wallet, 'frozen'), read(wallet, 'spendingPolicy'),
      read(wallet, 'gasRemaining'),
      send('eth_getBalance', wallet).then(quantity).catch(() => undefined),
      read(n.entryPoint, 'balanceOf', [wallet]).then(n => n as bigint).catch(() => undefined),
      read(n.usdc, 'decimals').then(async decimals => {
        ensure(decimals === 6, 'Unsupported token decimals.');
        return await read(n.usdc, 'balanceOf', [wallet]) as bigint;
      }).catch(() => undefined),
    ]);
    const [token, payment, daily, expires, spent, version] = limits as readonly [Address, bigint, bigint, bigint, bigint, bigint];
    return { setup, now, deployed, frozen: frozen as boolean, eth, feeDeposit, usdc, gasRemaining: gasRemaining as bigint,
      policy: { token, payment, daily, expires, spent, version } };
  }

  async simulate(state: Snapshot, action: Action) {
    const tx = buildTransaction(this.net, state, action);
    const result = await this.rpc.request({ method: 'eth_call', params: [tx, 'latest'] });
    if (action.type === 'create') {
      ensure(typeof result === 'string' &&
        decodeFunctionResult({ abi, functionName: 'createAccount', data: result as Hex }) === state.setup.account,
        'The factory simulation returned another wallet address.');
    } else ensure(result === '0x', 'Unexpected response from the account. Refresh and review the details.');
    const gas = quantity(await this.rpc.request({ method: 'eth_estimateGas', params: [tx] }));
    ensure(gas > 0n, 'The connected wallet could not estimate the network fee.');
    return { tx, gas };
  }

  // Call only from an explicit confirmation. Repeat verification before signing.
  async submit(before: Snapshot, action: Action, stillConnected: () => boolean) {
    const fresh = await this.inspect(before.setup);
    // A new phone payment must not prevent the recovery owner from freezing it.
    ensure(before.deployed === fresh.deployed && before.frozen === fresh.frozen &&
        before.policy?.version === fresh.policy?.version && (action.type !== 'policy' ||
          (before.policy?.spent === fresh.policy?.spent && before.gasRemaining === fresh.gasRemaining)),
      'The wallet changed since your review. Refresh, then review again.');
    const { tx } = await this.simulate(fresh, action);
    await this.checkOwner(tx.from);
    ensure(stillConnected(), 'The connection changed. Reconnect to your Ledger.');
    const hash = await this.rpc.request({ method: 'eth_sendTransaction', params: [tx] });
    ensure(typeof hash === 'string' && /^0x[a-fA-F0-9]{64}$/.test(hash),
      'The wallet did not return a receipt number. Check its activity before trying again.');
    return hash as Hex;
  }

  async receipt(hash: Hex, sender: Address, target: Address) {
    await this.checkOwner(sender);
    const receipt = await this.rpc.request({ method: 'eth_getTransactionReceipt', params: [hash] }) as
      { transactionHash: Hex; from: Address; to: Address; status: string } | null;
    if (receipt === null) return 'pending';
    ensure(receipt.transactionHash.toLowerCase() === hash.toLowerCase() &&
      address(receipt.from) === sender && address(receipt.to) === target, 'The wallet returned an unrelated receipt.');
    ensure(receipt.status === '0x0' || receipt.status === '0x1', 'Check the transaction status in your wallet.');
    return receipt.status === '0x1' ? 'confirmed' : 'reverted';
  }
}
