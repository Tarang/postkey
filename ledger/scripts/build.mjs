import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { build } from 'esbuild';
import { getAddress, isAddress, keccak256, zeroAddress } from 'viem';

const read = path => readFile(new URL(path, import.meta.url));
const json = async path => JSON.parse(await read(path));
const chain = process.env.POSTKEY_LEDGER_CHAIN_ID?.trim();
const factory = process.env.POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS?.trim();
let network = null;
if (chain || factory) {
  if (!['8453','84532','42161','421614'].includes(chain) || !factory || !isAddress(factory) || factory === zeroAddress) {
    throw new Error('Set POSTKEY_LEDGER_CHAIN_ID and POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS to a supported deployment.');
  }
  const registry = await json('../../registry/tokens.v1.json');
  const manifest = await json('../../contracts/abi/postkey-contracts.v2.json');
  const chainId = Number(chain);
  const c = registry.chains.find(c => c.chain_id === chainId);
  const usdc = registry.tokens.find(t => t.chain_id === chainId && t.symbol === 'USDC' &&
    t.representation === 'native' && t.decimals === 6);
  const { creationCode: code, creationCodeHash: codeHash } = manifest.contracts.PostkeySmartAccount;
  if (!code || keccak256(code) !== codeHash ||
      codeHash === (await json('../../contracts/abi/postkey-contracts.v1.json')).contracts.PostkeySmartAccount.creationCodeHash) {
    throw new Error('Build requires the verified Postkey V2 account creation code.');
  }
  network = {
    chainId, factory: getAddress(factory), name: c.name, testnet: c.is_testnet,
    code, codeHash, usdc: getAddress(usdc.contract), entryPoint: getAddress(c.entry_point_v07),
  };
}
const result = await build({
  entryPoints: ['src/main.ts'], target: 'es2022', bundle: true, format: 'iife', minify: true,
  write: false, legalComments: 'inline', define: { __POSTKEY_NETWORK__: JSON.stringify(network) },
});
const js = result.outputFiles[0].text.trim().replaceAll('</script', '<\\/script');
const css = String(await read('../src/app.css')).trim();
const hash = s => "'sha256-" + createHash('sha256').update(s).digest('base64') + "'";
const art = await read('../../apps/ios/Resources/Assets.xcassets/PostkeySculpture.imageset/PostkeySculpture.png');
const html = String(await read('../src/index.html'))
  .replace('SCRIPT_HASH', hash(js)).replace('CSS_HASH', hash(css))
  .replace('STYLE_TAG', () => '<style>' + css + '</style>')
  .replace('SCRIPT_TAG', () => '<script>' + js + '</script>')
  .replace('ART_URL', 'data:image/png;base64,' + art.toString('base64'));
await mkdir('dist', { recursive: true });
await writeFile('dist/index.html', html);
console.log('Compiled standalone Ledger controls for ' + (network?.name ?? 'preview only (no deployment configured)'));
