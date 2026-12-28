import { formatUnits, type Address, type Hex } from 'viem';
import { amount, newPolicy, Notice, parseSetup, Session,
  type Action, type Network, type Provider, type Snapshot } from './wallet.ts';

declare const __POSTKEY_NETWORK__: Network | null;

const $ = <E extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as E;
const field = (id: string) => $<HTMLInputElement>(id);
const review = $<HTMLDialogElement>('review');
const show = (id: string, visible: boolean) => { $(id).hidden = !visible; };
const text = (id: string, message: string) => { $(id).textContent = message; };
const date = (time: bigint) => new Date(Number(time) * 1000)
  .toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'long' });
const value = (amount: bigint | undefined, asset = 'USDC') =>
  amount === undefined ? asset + ' unavailable' : formatUnits(amount, asset === 'ETH' ? 18 : 6) + ' ' + asset;

function display(entries: [string, string][], id: string) {
  const list = $(id);
  list.replaceChildren();
  for (const [label, detail] of entries) {
    const dt = document.createElement('dt'), dd = document.createElement('dd');
    dt.textContent = label;
    dd.textContent = detail;
    list.append(dt, dd);
  }
}

function status(message: string) {
  text('status', message);
  show('status', !!message);
  if (message) $('status').scrollIntoView({ block: 'nearest' });
}

function explain(error: unknown) {
  if (error instanceof Notice) return error.message;
  const code = (error as { code?: number })?.code;
  if (code === 4001) return 'You declined this request in your wallet.';
  if (code === -32002) return 'A request is already waiting. Open your browser wallet to check it.';
  if (code === 4900 || code === 4901) return 'Your wallet disconnected. Check the network and reconnect.';
  return 'The wallet couldn’t complete this step. Check the network, account and ETH for fees.';
}

function collectProviders() {
  const providers: Provider[] = [];
  const select = $<HTMLSelectElement>('provider');
  function add(provider: Provider, label: string) {
    if (provider && typeof provider.request === 'function' && !providers.includes(provider)) {
      const option = document.createElement('option');
      option.textContent = label.slice(0, 54);
      select.append(option);
      providers.push(provider);
      show('choices', true);
    }
  }
  window.addEventListener('eip6963:announceProvider', event => {
    const d = (event as CustomEvent).detail;
    if (d?.provider && typeof d.info?.name === 'string') add(d.provider, d.info.name);
  });
  window.dispatchEvent(new Event('eip6963:requestProvider'));
  return () => {
    if (providers.length === 0) {
      const injected = (window as Window & { ethereum?: Provider }).ethereum;
      if (injected) add(injected, 'Browser wallet');
    }
    const provider = providers[select.selectedIndex];
    if (!provider) throw new Notice('Open this page in a browser with a wallet that supports your Ledger. Select the Ledger account there first.');
    return provider;
  };
}

function mount(network: Network) {
  if (window.self !== window.top) return;
  text('network', network.name + (network.testnet ? ' · Test network' : ''));
  show('offline', false);
  show('connect', true);
  const provider = collectProviders();
  let session: Session | undefined;
  let snapshot: Snapshot | undefined;
  let action: Action | undefined;
  let pending: { hash: Hex; sender: Address; target: Address } | undefined;
  let busy = false;
  let epoch = 0;

  function close() {
    epoch++;
    if (session) {
      for (const name of ['accountsChanged', 'chainChanged', 'disconnect'])
        session.rpc.removeListener?.(name, changed);
    }
    review.close();
    session = snapshot = pending = action = undefined;
    for (const form of document.forms) form.reset();
    for (const id of ['wallet', 'disconnect', 'receipt']) show(id, false);
    show('start', true);
    status('Closed on this page. You can disconnect the site in your browser wallet.');
  }

  function changed() {
    const wasSending = busy || pending;
    close();
    status(wasSending
      ? 'Your connection changed. Check your wallet activity before submitting another transaction.'
      : 'The account or network changed. Reconnect to verify the details.');
  }

  async function run(message: string, task: () => Promise<void>) {
    if (busy) return;
    busy = true;
    const generation = epoch;
    document.querySelectorAll('button,textarea,select,input').forEach(e => e.setAttribute('disabled', ''));
    status(message);
    try {
      await task();
    } catch (error) {
      if (epoch === generation) status(explain(error));
    } finally {
      busy = false;
      document.querySelectorAll('button,textarea,select,input').forEach(e => e.removeAttribute('disabled'));
    }
  }

  function render(s: Snapshot) {
    snapshot = s;
    const existing = s.deployed;
    const p = s.policy;
    const active = p && !s.frozen && p.expires > s.now && p.token === network.usdc;
    text('title', existing ? 'Your smart wallet' : 'Check both addresses');
    text('summary', existing ? 'Verified on ' + network.name + ' at ' + date(s.now) + '.'
      : 'Compare the addresses with your iPhone and Ledger before you confirm.');
    text('account', s.setup.account);
    text('owner', s.setup.recoveryOwner);
    text('identity', 'The Ledger can recover funds and replace the phone. Keep a copy of your smart wallet address.');
    text('balanceHeading', existing ? 'Your balance' : 'New smart wallet');
    text('state', !existing ? 'Setup' : s.frozen ? 'Frozen' : active ? 'Rules active' : 'Spending off');
    text('usdc', value(s.usdc));
    text('eth', value(s.eth, 'ETH'));
    text('deposit', 'Held separately for fees · ' + value(s.feeDeposit, 'ETH'));
    text('freeze', s.frozen ? 'Unfreeze wallet' : 'Freeze wallet');
    show('start', false);
    show('wallet', true);
    show('receipt', false);
    show('disconnect', true);
    show('deployment', !existing);
    show('balances', existing);
    show('policy', existing && !s.frozen);
    show('recovery', existing);
    show('current', existing);
    show('revoke', !!active);
    if (p) {
      const entries: [string, string][] = [['Spent in 24 hours', value(p.spent)]];
      if (active) {
        entries.push(['Per payment', value(p.payment)], ['Per 24 hours', value(p.daily)],
          ['Remaining limit', value(p.daily > p.spent ? p.daily - p.spent : 0n)],
          ['Fee budget left', value(s.gasRemaining, 'ETH')], ['Expires', date(p.expires)]);
      } else if (p.expires > 0n) entries.push(['Expired', date(p.expires)]);
      display(entries, 'metrics');
      if (p.payment > 0n) field('payment').value = formatUnits(p.payment, 6);
      if (p.daily > 0n) field('daily').value = formatUnits(p.daily, 6);
    }
    $('title').focus();
  }

  $('disconnect').onclick = close;
  $('connect').onsubmit = event => {
    event.preventDefault();
    void run('Verifying the wallet and network…', async () => {
      const setup = parseSetup(network, field('setup').value);
      const s = new Session(network, provider());
      await s.rpc.request({ method: 'eth_requestAccounts' });
      const state = await s.inspect(setup);
      session = s;
      for (const name of ['accountsChanged', 'chainChanged', 'disconnect']) s.rpc.on?.(name, changed);
      field('setup').value = '';
      status('');
      render(state);
    });
  };

  $('reload').onclick = () => run('Reading the latest network state…', async () => {
    const s = session!;
    const result = await s.inspect(snapshot!.setup);
    if (s !== session) return;
    render(result);
    status('');
  });

  function open(make: (current: Snapshot) => Action) {
    void run('Checking the transaction before your review…', async () => {
      const state = snapshot!, s = session!;
      const a = make(state);
      const { tx, gas } = await s.simulate(state, a);
      if (s !== session) return;
      const details: [string, string][] = [
        ['Network', network.name], ['Smart wallet', state.setup.account],
        ['Signing Ledger account', state.setup.recoveryOwner],
      ];
      let title: string, description: string;
      switch (a.type) {
        case 'create':
          title = 'Create smart wallet?';
          description = 'This links the iPhone to your Ledger on this network. Spending starts off.';
          break;
        case 'policy':
          title = 'Set iPhone limits?';
          description = 'These rules replace the current permission immediately. Previous spending still counts toward the last 24 hours.';
          details.push(['Per payment', value(a.payment)], ['Per 24 hours', value(a.daily)],
            ['Expires', date(a.expires)], ['Maximum phone fee budget', '0.03 ETH total, up to 0.01 ETH per request'],
            ['USDC contract', network.usdc]);
          break;
        case 'recover':
          title = 'Recover ' + value(a.amount, a.asset === 'USDC' ? 'USDC' : 'ETH') + '?';
          description = 'Move this amount directly to your Ledger. This transfer cannot be undone.';
          details.push(['Recipient', state.setup.recoveryOwner]);
          if (a.asset === 'deposit') details.push(['Source', 'Network fee deposit at the EntryPoint contract']);
          if (a.asset === 'USDC') details.push(['USDC contract', network.usdc]);
          break;
        case 'freeze':
          title = 'Freeze iPhone spending?';
          description = 'All phone payments stop. To start again, unfreeze and set fresh limits with your Ledger.';
          break;
        case 'unfreeze':
          title = 'Unfreeze this wallet?';
          description = 'Phone payments stay disabled until you set new limits.';
          break;
        case 'revoke':
          title = 'Revoke iPhone spending?';
          description = 'Phone spending stays off until you approve new limits. You can still recover funds.';
          break;
      }
      details.push([a.type === 'create' ? 'Factory contract' : 'Destination contract', tx.to],
        ['Estimated gas units', gas.toLocaleString()]);
      text('heading', title);
      text('description', description);
      text('data', tx.data);
      display(details, 'details');
      action = a;
      status('');
      review.showModal();
      review.scrollTop = 0;
    });
  }

  $('create').onclick = () => open(() => ({ type: 'create' }));
  $('freeze').onclick = () => open(s => ({ type: s.frozen ? 'unfreeze' : 'freeze' }));
  $('revoke').onclick = () => open(() => ({ type: 'revoke' }));
  $('policy').onsubmit = event => {
    event.preventDefault();
    open(s => newPolicy(s, field('payment').value, field('daily').value, Number(field('days').value)));
  };

  const asset = () => field('asset').value === 'deposit' ? 'deposit' : field('asset').value === 'ETH' ? 'ETH' : 'USDC';
  $('asset').onchange = () => { field('amount').value = ''; };
  $('max').onclick = () => {
    const balance = asset() === 'deposit' ? snapshot!.feeDeposit : asset() === 'ETH' ? snapshot!.eth : snapshot!.usdc;
    if (balance === undefined) return status('The balance is unavailable. Try refreshing.');
    field('amount').value = formatUnits(balance, asset() === 'USDC' ? 6 : 18);
  };
  $('recover').onsubmit = event => {
    event.preventDefault();
    open(() => ({ type: 'recover', asset: asset(), amount: amount(field('amount').value, asset() === 'USDC' ? 6 : 18) }));
  };

  async function track(s: Session) {
    if (!pending) return;
    const { hash, sender, target } = pending;
    const result = await s.receipt(hash, sender, target);
    if (s !== session) return;
    if (result === 'pending') {
      status('');
      text('result', 'Waiting for confirmation');
      text('guidance', 'This transaction is still pending. Check again in a moment. Avoid submitting it twice.');
      return;
    }
    text('result', result === 'confirmed' ? 'Transaction confirmed' : 'Transaction failed');
    text('guidance', 'Refresh the account to see its current state.');
    text('check', 'Refresh wallet');
    const fresh = await s.inspect(snapshot!.setup);
    if (s !== session) return;
    pending = undefined;
    field('amount').value = '';
    render(fresh);
    status(result === 'confirmed' ? 'Confirmed on ' + network.name + '. Your wallet is up to date.'
      : 'The network rejected the transaction. The network fee may still apply.');
  }

  $('cancel').onclick = () => review.close();
  review.onclose = () => { action = undefined; };
  $('sign').onclick = () => {
    const a = action;
    if (!a || busy || !review.open || !session || !snapshot) return;
    const s = session, state = snapshot;
    action = undefined;
    review.close();
    void run('Verify the request in your wallet and on your Ledger…', async () => {
      let hash: Hex;
      try {
        hash = await s.submit(state, a, () => session === s);
      } catch (e) {
        if (e instanceof Notice || (e as { code?: number })?.code === 4001) throw e;
        throw new Notice('No confirmation was received. Check your wallet activity before trying again.');
      }
      if (s !== session) return;
      pending = { hash, sender: state.setup.recoveryOwner, target: a.type === 'create' ? network.factory : state.setup.account };
      show('wallet', false);
      show('receipt', true);
      text('hash', hash);
      text('result', 'Transaction submitted');
      text('guidance', 'Keep this hash to check the transaction in your wallet.');
      text('check', 'Check status');
      $('result').focus();
      await track(s);
    });
  };
  $('check').onclick = () => run('Checking confirmation…', () => track(session!));
}

if (__POSTKEY_NETWORK__) mount(__POSTKEY_NETWORK__);
