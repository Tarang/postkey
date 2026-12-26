import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { runInContext } from 'node:vm';
import { build } from 'esbuild';
import { JSDOM } from 'jsdom';
import { hash, net, phone, Wallet } from './fixture.ts';

async function screen(configured = true) {
  const { outputFiles } = await build({ entryPoints: ['src/main.ts'], bundle: true, format: 'iife',
    write: false, target: 'es2022', minify: true, define: { __POSTKEY_NETWORK__: JSON.stringify(configured ? net : null) } });
  const template = await readFile('src/index.html', 'utf-8');
  const dom = new JSDOM(template, { runScripts: 'outside-only' });
  const wallet = new Wallet();
  const requests: string[] = [];
  const win = dom.window;
  Object.assign(win, {
    TextEncoder, TextDecoder,
    ethereum: { request: async (input: { method: string; params?: unknown[] }) => {
      requests.push(input.method);
      if (input.method === 'eth_requestAccounts') return [phone.recoveryOwner];
      return wallet.request(structuredClone(input));
    }},
  });
  win.HTMLElement.prototype.scrollIntoView = () => {};
  win.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  win.HTMLDialogElement.prototype.close = function () {
    this.open = false;
    this.dispatchEvent(new win.Event('close'));
  };
  runInContext(outputFiles[0]!.text, dom.getInternalVMContext());
  const el = (id: string) => win.document.getElementById(id) as HTMLInputElement;
  const click = async (id: string) => {
    el(id).click();
    await new Promise(resolve => setImmediate(resolve));
  };
  return { dom, wallet, requests, el, click };
}

test('an unconfigured deployment shows guidance and makes no wallet requests', async () => {
  const { dom, requests, el } = await screen(false);
  try {
    assert.equal(el('connect').hidden, true);
    assert.equal(el('offline').hidden, false);
    assert.deepEqual(requests, []);
  } finally { dom.window.close(); }
});

test('address-only recovery requires a separate Ledger review, then checks its receipt', async () => {
  const { dom, wallet, requests, el, click } = await screen();
  try {
    assert.deepEqual(requests, []);
    el('setup').value = 'incomplete';
    await click('open');
    assert.deepEqual(requests, []);
    el('setup').value = phone.account;
    await click('open');
    assert.equal(el('wallet').hidden, false, el('status').textContent ?? '');
    assert.equal(el('usdc').textContent, '75.123456 USDC');
    assert.equal(el('owner').textContent, phone.recoveryOwner);
    assert.equal(wallet.sent.length, 0);
    await click('freeze');
    assert.match(el('heading').textContent!, /Freeze/);
    await click('cancel');
    assert.equal(wallet.sent.length, 0);
    await click('freeze');
    await click('sign');
    assert.equal(wallet.sent.length, 1);
    assert.equal(el('hash').textContent, hash);
    assert.match(el('result').textContent!, /Waiting/);
    wallet.receipt = { transactionHash: hash, from: phone.recoveryOwner, to: phone.account, status: '0x1' };
    await click('check');
    assert.equal(el('wallet').hidden, false);
    assert.match(el('status').textContent!, /Confirmed/);
    assert.equal(wallet.sent.length, 1);
    await click('disconnect');
    assert.equal(el('wallet').hidden, true);
    assert.equal(el('setup').value, '');
  } finally { dom.window.close(); }
});
