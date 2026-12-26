// Offline contract integration. The only endpoint is created by this process,
// with empty chain state and Anvil's disposable accounts. No remote RPC.
import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { generateKeyPairSync } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';
import { encodeDeployData, encodeFunctionData, getAddress, toHex, zeroAddress } from 'viem';
import { expectedAccount, newPolicy, parseSetup, Session } from '../src/wallet.ts';

const json = async path => JSON.parse(await readFile(new URL(path, import.meta.url)));
const fixture = name => json('../../contracts/out/' + name + '.sol/' + name + '.json');
const { contracts } = await json('../../contracts/abi/postkey-contracts.v2.json');
const { chains, tokens } = await json('../../registry/tokens.v1.json');
const selected = chains.find(chain => chain.chain_id === 84532);
const usdc = getAddress(tokens.find(t => t.chain_id === selected.chain_id && t.symbol === 'USDC').contract);
const entryPoint = getAddress(selected.entry_point_v07);
const mockEntry = await fixture('MockEntryPointV2');
const mockToken = await fixture('MockERC20');
const anvil = spawn('anvil', ['--host', '127.0.0.1', '--port', '0', '--chain-id', String(selected.chain_id)],
  { stdio: ['ignore', 'pipe', 'ignore'] });
try {
  const endpoint = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(Error('Anvil startup timed out')), 15000);
    timeout.unref();
    anvil.on('error', reject);
    anvil.on('exit', () => reject(Error('Anvil exited early')));
    anvil.stdout.on('data', chunk => {
      const match = chunk.toString().match(/Listening on 127\.0\.0\.1:([0-9]+)/);
      if (match) {
        clearTimeout(timeout);
        resolve('http://127.0.0.1:' + match[1]);
      }
    });
  });
  async function rpc(method, params = []) {
    assert.equal(anvil.exitCode, null);
    const request = await fetch(endpoint, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(7000),
      headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    const response = await request.json();
    if (response.error) throw Error(method + ' ' + response.error.message);
    return response.result;
  }
  assert.match(await rpc('web3_clientVersion'), /anvil/i);
  const from = getAddress((await rpc('eth_accounts'))[0]);
  async function mined(hash) {
    for (let n = 0; n < 80; n++) {
      const receipt = await rpc('eth_getTransactionReceipt', [hash]);
      if (receipt) {
        assert.equal(receipt.status, '0x1');
        return receipt;
      }
      await delay(100);
    }
    throw Error('Anvil did not mine the transaction');
  }
  const deploy = async (abi, bytecode, args) => {
    const data = encodeDeployData({ abi, bytecode, args });
    const hash = await rpc('eth_sendTransaction', [{ from, data, gas: toHex(15000000) }]);
    const receipt = await mined(hash);
    return getAddress(receipt.contractAddress);
  };
  const mock = await deploy(mockToken.abi, mockToken.bytecode.object, ['Test USDC', 'USDC', 6]);
  await rpc('anvil_setCode', [usdc, await rpc('eth_getCode', [mock, 'latest'])]);
  await rpc('anvil_setCode', [entryPoint, mockEntry.deployedBytecode.object]);
  const { creationCode, abi } = contracts.PostkeyAccountFactory;
  const factory = await deploy(abi, creationCode, [entryPoint]);
  const net = {
    chainId: selected.chain_id, name: selected.name, testnet: true, factory, usdc, entryPoint,
    code: contracts.PostkeySmartAccount.creationCode, codeHash: contracts.PostkeySmartAccount.creationCodeHash,
  };
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const phone = publicKey.export({ format: 'jwk' });
  const setup = {
    version: 'postkey/ledger/v2', chainId: net.chainId, factory, account: zeroAddress, recoveryOwner: from,
    ownerQx: toHex(Buffer.from(phone.x, 'base64url')), ownerQy: toHex(Buffer.from(phone.y, 'base64url')),
    salt: '0', recoveryDelay: 0,
  };
  setup.account = expectedAccount(net, setup);
  const session = new Session(net, { request: ({ method, params }) => rpc(method, params) });
  let state = await session.inspect(parseSetup(net, JSON.stringify(setup)));
  assert.equal(state.deployed, false);
  async function submit(action) {
    const { tx } = await session.simulate(state, action);
    const hash = await session.submit(state, action, () => true);
    await mined(hash);
    assert.equal(await session.receipt(hash, from, tx.to), 'confirmed');
    state = await session.inspect(setup.account);
  }
  await submit({ type: 'create' });
  assert.equal(state.deployed, true);
  assert.equal(state.policy.expires, 0n);
  await submit(newPolicy(state, '100', '500', 30));
  assert.equal(state.policy.daily, 500000000n);
  assert.equal(state.gasRemaining, 30000000000000000n);
  await submit(newPolicy(state, '1.234567', '15', 7));
  assert.equal(state.policy.payment, 1234567n);
  await submit({ type: 'revoke' });
  assert.equal(state.policy.expires, 0n);
  await submit(newPolicy(state, '2', '4', 1));
  await submit({ type: 'freeze' });
  assert.equal(state.frozen, true);
  assert.equal(state.policy.expires, 0n);
  await mined(await rpc('eth_sendTransaction', [{ from, to: usdc, data: encodeFunctionData({
    abi: mockToken.abi, functionName: 'mint', args: [setup.account, 1000000n],
  }) }]));
  await rpc('anvil_setBalance', [setup.account, toHex(10000n)]);
  await mined(await rpc('eth_sendTransaction', [{ from, to: entryPoint, value: toHex(1000n), data: encodeFunctionData({
    abi: mockEntry.abi, functionName: 'depositTo', args: [setup.account],
  }) }]));
  state = await session.inspect(setup.account);
  assert.equal(state.feeDeposit, 1000n);
  assert.equal(state.usdc, 1000000n);
  await submit({ type: 'recover', asset: 'USDC', amount: 1000000n });
  assert.equal(state.usdc, 0n);
  await submit({ type: 'recover', asset: 'ETH', amount: 10000n });
  assert.equal(state.eth, 0n);
  await submit({ type: 'recover', asset: 'deposit', amount: 1000n });
  assert.equal(state.feeDeposit, 0n);
  await submit({ type: 'unfreeze' });
  assert.equal(state.frozen, false);
  assert.equal(state.policy.expires, 0n);
  console.log('Passed local V2 deployment, limits, renewal, revocation, freeze, recovery and unfreeze.');
} finally {
  anvil.kill();
}
