import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decodeFunctionData, toHex, zeroAddress } from 'viem';
import {
  abi, amount, buildTransaction, expectedAccount, newPolicy, Notice, parseSetup, Session,
  type Snapshot,
} from '../src/wallet.ts';

import { net, phone, hash, now, word, walletArgs, Wallet } from './fixture.ts';

function fixture() {
  const wallet = new Wallet();
  return { wallet, session: new Session(net, wallet) };
}

test('accepts a matching iPhone setup or an existing smart wallet address', () => {
  assert.equal(expectedAccount(net, phone), phone.account);
  assert.deepEqual(parseSetup(net, JSON.stringify(phone)), phone);
  assert.equal(parseSetup(net, '  ' + phone.account.toLowerCase() + '\n'), phone.account);
});

test('requires a complete setup for the configured factory and network', () => {
  for (const invalid of ['', '0xabc', zeroAddress, '{', '{}', '0x' + '11'.repeat(32)]) {
    assert.throws(() => parseSetup(net, invalid), Notice);
  }
  for (const patch of [
    { version: 'postkey/ledger/v1' }, { chainId: 1 }, { factory: phone.account },
    { unknown: 'field' }, { salt: '1' }, { recoveryDelay: 60 }, { account: net.factory },
    { recoveryOwner: net.usdc }, { ownerQx: '0x01' }, { ownerQy: phone.ownerQx },
  ]) {
    assert.throws(() => parseSetup(net, JSON.stringify({ ...phone, ...patch })), Notice);
  }
});

test('requires an explicit submission after deployment review and verifies the simulated account', async () => {
  const { wallet, session } = fixture();
  wallet.deployed = false;
  await assert.rejects(session.inspect(phone.account), Notice);
  const state = await session.inspect(phone);
  assert.equal(state.deployed, false);
  const create = { type: 'create' } as const;
  const { tx, gas } = await session.simulate(state, create);
  assert.equal(gas, 21000n);
  assert.equal(tx.to, net.factory);
  assert.deepEqual(decodeFunctionData({ abi, data: tx.data }), { functionName: 'createAccount', args: walletArgs });
  assert.equal(wallet.sent.length, 0);
  wallet.responses.createAccount = word(net.factory);
  await assert.rejects(session.submit(state, create, () => true), Notice);
  assert.equal(wallet.sent.length, 0);
  wallet.responses.createAccount = word(phone.account);
  assert.equal(await session.submit(state, create, () => true), hash);
  assert.deepEqual(wallet.sent, [tx]);
});

test('recovers verified wallet details without the phone and preserves exact balances', async () => {
  const { wallet, session } = fixture();
  const state = await session.inspect(phone.account);
  assert.deepEqual(state.setup, phone);
  assert.equal(state.usdc, 75_123_456n);
  assert.equal(state.eth, 10n ** 18n);
  assert.equal(state.policy?.spent, wallet.spent);
  assert.equal(state.policy?.version, wallet.version);
  assert.equal(wallet.sent.length, 0);
});

test('stops on an unrelated factory, wallet, recovery account, version or device', async () => {
  for (const patch of [
    { accountCreationCodeHash: hash }, { ENTRY_POINT: word(net.usdc) },
    { getAddress: word(net.usdc) }, { recoveryOwner: word(net.usdc) },
    { ACCOUNT_VERSION: word(1n) }, { ownerQy: phone.ownerQx }, { RECOVERY_DELAY: word(1n) },
  ]) {
    const { wallet, session } = fixture();
    Object.assign(wallet.responses, patch);
    await assert.rejects(session.inspect(phone), Notice);
    assert.equal(wallet.sent.length, 0);
  }
});

test('checks exact token amounts and the 30-day policy window before encoding', async () => {
  const { session } = fixture();
  const state = await session.inspect(phone);
  assert.equal(amount('0.000001', 6), 1n);
  assert.equal(amount('0.000000000000000001', 18), 1n);
  for (const input of ['0', '0.00', '0.0000001', '1e3', '-1', '1,000', '1.2.3', '1' + '0'.repeat(39)]) {
    assert.throws(() => amount(input, 6), Notice);
  }
  for (const days of [0, 1.1, 31]) assert.throws(() => newPolicy(state, '1', '2', days), Notice);
  assert.throws(() => newPolicy(state, '5', '4', 1), Notice);
  const policy = newPolicy(state, '100.000001', '500', 30);
  const tx = buildTransaction(net, state, policy);
  assert.equal(tx.to, phone.account);
  assert.equal(tx.chainId, toHex(net.chainId));
  assert.equal(tx.value, '0x0');
  assert.deepEqual(decodeFunctionData({ abi, data: tx.data }), {
    functionName: 'setSpendingPolicy', args: [net.usdc, 100_000_001n, 500_000_000n, now + 30n * 86400n],
  });
  assert.throws(() => buildTransaction(net, { ...state, now: now + 30n * 86400n }, policy), Notice);
});

test('freeze, unfreeze and revoke map to separate actions and a frozen account cannot renew', async () => {
  const { session } = fixture();
  const state = await session.inspect(phone);
  const frozen = { ...state, frozen: true };
  const method = (s: Snapshot, type: 'freeze' | 'unfreeze' | 'revoke') =>
    decodeFunctionData({ abi, data: buildTransaction(net, s, { type }).data }).functionName;
  assert.equal(method(state, 'freeze'), 'freeze');
  assert.equal(method(frozen, 'unfreeze'), 'unfreeze');
  assert.equal(method(state, 'revoke'), 'revokeSpendingPolicy');
  assert.throws(() => method(frozen, 'freeze'), Notice);
  assert.throws(() => method(state, 'unfreeze'), Notice);
  assert.throws(() => buildTransaction(net, frozen, newPolicy(state, '100', '500', 30)), Notice);
});

test('only recovers a verified ETH or USDC amount to the recovery owner', async () => {
  const { wallet, session } = fixture();
  const state = await session.inspect(phone);
  const recover = (s: Snapshot, asset: 'USDC' | 'ETH' | 'deposit', amount: bigint) =>
    decodeFunctionData({ abi, data: buildTransaction(net, s, { type: 'recover', asset, amount }).data });
  assert.deepEqual(recover(state, 'USDC', 1n), {
    functionName: 'recoverErc20', args: [net.usdc, phone.recoveryOwner, 1n],
  });
  assert.deepEqual(recover(state, 'ETH', 1n), { functionName: 'recoverNative', args: [phone.recoveryOwner, 1n] });
  assert.deepEqual(recover(state, 'deposit', 1n), { functionName: 'recoverEntryPointDeposit', args: [phone.recoveryOwner, 1n] });
  assert.throws(() => recover(state, 'USDC', 75_123_457n), Notice);
  assert.throws(() => recover(state, 'ETH', 0n), Notice);
  wallet.responses.decimals = word(18n);
  const partial = await session.inspect(phone);
  assert.equal(partial.usdc, undefined);
  assert.throws(() => recover(partial, 'USDC', 1n), Notice);
});

test('a changed network, owner, wallet state or connection requires a fresh review', async () => {
  for (const change of ['network', 'owner', 'policy', 'spent', 'frozen', 'disconnected']) {
    const { wallet, session } = fixture();
    const before = await session.inspect(phone);
    const action = newPolicy(before, '100', '500', 7);
    await session.simulate(before, action);
    if (change === 'network') wallet.chainId = 1;
    if (change === 'owner') wallet.connected = net.usdc;
    if (change === 'policy') wallet.version++;
    if (change === 'spent') wallet.spent++;
    if (change === 'frozen') wallet.responses.frozen = word(1n);
    await assert.rejects(session.submit(before, action, () => change !== 'disconnected'), Notice);
    assert.equal(wallet.sent.length, 0);
  }
});

test('checks transaction identity and distinguishes a pending receipt from a revert', async () => {
  const { wallet, session } = fixture();
  const receipt = () => session.receipt(hash, phone.recoveryOwner, phone.account);
  assert.equal(await receipt(), 'pending');
  const tx = { from: phone.recoveryOwner, to: phone.account, transactionHash: hash };
  wallet.receipt = { ...tx, status: '0x0' };
  assert.equal(await receipt(), 'reverted');
  wallet.receipt = { ...tx, status: '0x1' };
  assert.equal(await receipt(), 'confirmed');
  wallet.receipt = { ...tx, to: net.factory, status: '0x1' };
  await assert.rejects(receipt(), Notice);
});
