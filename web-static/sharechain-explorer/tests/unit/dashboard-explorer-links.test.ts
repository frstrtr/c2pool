// The inline dashboard's explorer links (dashboard.html, the c2pExplorer
// block). Every block / address link is built from /web/currency_info: the
// node's own chain from its top-level *_explorer_url_prefix fields, a merged
// chain from its currency_info.coins row. A prefix the node does not publish
// gives no link (plain text), never another chain's explorer. Runs the
// functions extracted from dashboard.html itself.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

interface Coin {
  symbol?: string;
  address_explorer_url_prefix?: string;
  block_explorer_url_prefix?: string;
  tx_explorer_url_prefix?: string;
}
interface CurrencyInfo extends Coin {
  merged_child_symbol?: string;
  merged_child_address_explorer_url_prefix?: string;
  coins?: Coin[];
}
interface El { tag: string; attrs: Record<string, string>; attr(k: string, v: string): El }
interface Sel { append(tag: string): El }
interface Fns {
  c2pExplorerHref(ci: CurrencyInfo | undefined, kind: string, value: unknown): string | null;
  c2pCoinExplorerHref(ci: CurrencyInfo | undefined, symbol: unknown, kind: string, value: unknown): string | null;
  c2pMergedAddressHref(ci: CurrencyInfo | undefined, symbol: unknown, addr: unknown): string | null;
  c2pLinkOrText(sel: Sel, href: string | null): El;
}

const page = (name: string) => readFileSync(new URL('../../../' + name, import.meta.url), 'utf8');
const html = page('dashboard.html');

function section(name: string): string {
  const begin = html.indexOf('// BEGIN ' + name);
  const end = html.indexOf('// END ' + name);
  assert.ok(begin >= 0 && end > begin, `the ${name} block is in dashboard.html`);
  return html.slice(begin, end);
}

// eslint-disable-next-line @typescript-eslint/no-implied-eval
const f = new Function(section('c2pExplorer')
  + '\nreturn { c2pExplorerHref, c2pCoinExplorerHref, c2pMergedAddressHref, c2pLinkOrText };')() as Fns;

const HASH = '00000000000000000dbc9b6d3a2e40ebbbeeb5c65f750a26f05616f5097ffb53';
const BTC_ADDR = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';

// c2pool-bip110 /web/currency_info: the bundled explorer on (block prefix
// only: it has no address page) and off (no prefixes).
const BIP110_ON: CurrencyInfo = {
  symbol: 'BIP110', block_explorer_url_prefix: '/explorer/block?q=',
  coins: [{ symbol: 'BIP110', block_explorer_url_prefix: '/explorer/block?q=' }],
};
const BIP110_OFF: CurrencyInfo = { symbol: 'BIP110', coins: [{ symbol: 'BIP110' }] };

// ltc.voidbind.com /web/currency_info, 2026-11-29 (explorer fields only).
const LTC: CurrencyInfo = {
  symbol: 'LTC',
  address_explorer_url_prefix: 'https://blockchair.com/litecoin/address/',
  block_explorer_url_prefix: 'https://blockchair.com/litecoin/block/',
  tx_explorer_url_prefix: 'https://blockchair.com/litecoin/transaction/',
  merged_child_symbol: 'DOGE',
  merged_child_address_explorer_url_prefix: 'https://blockchair.com/dogecoin/address/',
  coins: [
    { symbol: 'LTC', address_explorer_url_prefix: 'https://blockchair.com/litecoin/address/',
      block_explorer_url_prefix: 'https://blockchair.com/litecoin/block/',
      tx_explorer_url_prefix: 'https://blockchair.com/litecoin/transaction/' },
    { symbol: 'DOGE', address_explorer_url_prefix: 'https://blockchair.com/dogecoin/address/',
      block_explorer_url_prefix: 'https://blockchair.com/dogecoin/block/',
      tx_explorer_url_prefix: 'https://blockchair.com/dogecoin/transaction/' },
  ],
};

test('bip110 with the explorer on: blocks link to /explorer/block?q=, addresses are plain text', () => {
  assert.equal(f.c2pExplorerHref(BIP110_ON, 'block', HASH), '/explorer/block?q=' + HASH);
  assert.equal(f.c2pExplorerHref(BIP110_ON, 'address', BTC_ADDR), null);
  assert.equal(f.c2pExplorerHref(BIP110_ON, 'tx', HASH), null);
  assert.equal(f.c2pCoinExplorerHref(BIP110_ON, 'BIP110', 'block', 984099), '/explorer/block?q=984099');
  assert.equal(f.c2pMergedAddressHref(BIP110_ON, undefined, BTC_ADDR), null, 'no merged child');
});

test('bip110 with the explorer off: no link at all', () => {
  for (const kind of ['address', 'block', 'tx'])
    assert.equal(f.c2pExplorerHref(BIP110_OFF, kind, HASH), null, kind);
  assert.equal(f.c2pCoinExplorerHref(BIP110_OFF, 'BIP110', 'block', HASH), null);
  assert.equal(f.c2pExplorerHref({}, 'block', HASH), null, 'a failed currency_info fetch');
  assert.equal(f.c2pExplorerHref(undefined, 'block', HASH), null);
});

test('LTC + DOGE links are the URLs the hard-coded ones were', () => {
  const ltcAddr = 'LVypi56LPcT9jR3e5Y5AdoVc5EGdrVk26F', dogeAddr = 'DFtxz7j9cN7P1cY5dz5RuYbSk9df7dyjuS';
  assert.equal(f.c2pExplorerHref(LTC, 'address', ltcAddr), 'https://blockchair.com/litecoin/address/' + ltcAddr);
  assert.equal(f.c2pExplorerHref(LTC, 'block', HASH), 'https://blockchair.com/litecoin/block/' + HASH);
  assert.equal(f.c2pCoinExplorerHref(LTC, 'DOGE', 'block', HASH), 'https://blockchair.com/dogecoin/block/' + HASH);
  assert.equal(f.c2pCoinExplorerHref(LTC, 'doge', 'block', 6012345), 'https://blockchair.com/dogecoin/block/6012345');
  assert.equal(f.c2pMergedAddressHref(LTC, 'DOGE', dogeAddr), 'https://blockchair.com/dogecoin/address/' + dogeAddr);
});

test('a merged chain the node publishes no explorer for gets no link, never the parent\'s', () => {
  assert.equal(f.c2pCoinExplorerHref(LTC, 'NMC', 'block', HASH), null);
  assert.equal(f.c2pCoinExplorerHref(LTC, '', 'block', HASH), null, 'a row with no symbol');
  assert.equal(f.c2pCoinExplorerHref(LTC, undefined, 'block', HASH), null);
  const { merged_child_address_explorer_url_prefix: _dropped, ...noChildPrefix } = LTC;
  assert.equal(f.c2pMergedAddressHref(noChildPrefix, 'DOGE', 'D1'), 'https://blockchair.com/dogecoin/address/D1',
    'the merged chain\'s coins row');
  assert.equal(f.c2pMergedAddressHref({ symbol: 'DASH' }, 'DOGE', 'D1'), null);
  assert.equal(f.c2pExplorerHref(LTC, 'block', ''), null, 'no value, no link');
});

test('c2pLinkOrText: an <a> opening a new tab, or a <span>', () => {
  const sel: Sel = {
    append(tag: string): El {
      const el: El = { tag, attrs: {}, attr(k: string, v: string) { el.attrs[k] = v; return el; } };
      return el;
    },
  };
  const a = f.c2pLinkOrText(sel, '/explorer/block?q=' + HASH);
  assert.equal(a.tag, 'a');
  assert.deepEqual(a.attrs, { href: '/explorer/block?q=' + HASH, target: '_blank' });
  const s = f.c2pLinkOrText(sel, null);
  assert.equal(s.tag, 'span');
  assert.deepEqual(s.attrs, {});
});

test('no page hard-codes another chain\'s explorer on a coin-agnostic path', () => {
  for (const name of ['dashboard.html', 'miner.html', 'miners.html', 'share.html']) {
    const src = page(name);
    assert.doesNotMatch(src, /blockchair\.com\/litecoin/, `${name}: a litecoin explorer URL`);
    assert.doesNotMatch(src, /blockchair\.com\/dogecoin\/address/, `${name}: a dogecoin address URL`);
    assert.doesNotMatch(src, /(address|block)_explorer_url_prefix \|\| '#'/, `${name}: a '#' link`);
  }
  assert.doesNotMatch(html, /blockchair\.com\/dogecoin/, 'dashboard.html: merged links come from currency_info');
  assert.doesNotMatch(html, /'https:\/\/blockchair\.com\/' \+/, 'dashboard.html: a chain slug spliced into a URL');
  assert.doesNotMatch(html, /currency_info\.(address|block|tx)_explorer_url_prefix \+/,
    'dashboard.html: an unguarded prefix concatenation ("undefined<hash>")');
});
