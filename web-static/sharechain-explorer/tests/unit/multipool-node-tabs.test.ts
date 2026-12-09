// multipool.js: the header tab strip (#pool-tabs) as a sibling-coin switcher
// from an optional nodes.json beside the page (#926). Without the file, or
// with a malformed one, the strip is exactly what renderTabs() draws for this
// node alone. With a valid list each coin is a tab in list order: this node's
// coin is the active tab, the others plain links. Runs multipool.js itself
// with a stub window/document/d3/XMLHttpRequest.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const SRC = readFileSync(new URL('../../../multipool.js', import.meta.url), 'utf8');

// ── a minimal DOM: only what multipool.js touches on #pool-tabs ──────────
class El {
  tag: string;
  className = '';
  title = '';
  text = '';
  attrs: Record<string, string> = {};
  dataset: Record<string, string> = {};
  style: Record<string, string> = {};
  children: El[] = [];
  constructor(tag: string) { this.tag = tag; }
  get textContent(): string { return this.text + this.children.map((c) => c.textContent).join(''); }
  set textContent(v: string) { this.children = []; this.text = String(v); }
  get innerHTML(): string { throw new Error('innerHTML read'); }
  set innerHTML(v: string) {
    // multipool.js may clear with innerHTML = ''; any markup string is a failure.
    if (v !== '') throw new Error('innerHTML set to markup: ' + v);
    this.children = []; this.text = '';
  }
  setAttribute(k: string, v: string): void { this.attrs[k] = String(v); }
  getAttribute(k: string): string | null { return k in this.attrs ? this.attrs[k] ?? null : null; }
  addEventListener(): void { /* clicks are not exercised */ }
  appendChild(c: El): El {
    this.children = this.children.filter((x) => x !== c);
    this.children.push(c);
    return c;
  }
  querySelector(sel: string): El | null {
    assert.equal(sel, '.pool-tab.active', 'only the active-tab selector is supported');
    for (const c of this.children) {
      const cls = c.className.split(/\s+/);
      if (cls.includes('pool-tab') && cls.includes('active')) return c;
    }
    return null;
  }
}

function snapshot(box: El): string {
  return box.children.map((c) => {
    const attrs = Object.keys(c.attrs).sort().map((k) => ` ${k}=${JSON.stringify(c.attrs[k])}`).join('');
    const style = Object.keys(c.style).sort().map((k) => `${k}:${c.style[k]}`).join(';');
    const data = Object.keys(c.dataset).sort().map((k) => ` data-${k}=${JSON.stringify(c.dataset[k])}`).join('');
    return `<${c.tag} class=${JSON.stringify(c.className)}${attrs}${data} title=${JSON.stringify(c.title)}`
      + ` style=${JSON.stringify(style)}>${c.textContent}</${c.tag}>`;
  }).join('');
}

// ── XMLHttpRequest stub: requests wait until the test answers them ───────
interface Req {
  method: string; url: string; async: boolean; headers: Record<string, string>;
  status: number; responseText: string; timeout: number;
  onload: (() => void) | null; onerror: (() => void) | null; ontimeout: (() => void) | null;
}

interface Page {
  box: El;
  reqs: Req[];
  storage: Map<string, string>;
  answer(url: string, status: number, body?: string): void;
  fail(url: string): void;
  pending(url: string): Req | undefined;
  nodeTabs: (list: unknown, own: unknown) => Array<{ symbol: string; url: string; active: boolean }> | null;
}

interface Opts { search?: string; symbol?: string; name?: string; stored?: unknown }

function load(opts: Opts = {}): Page {
  const origin = 'https://node.example';
  const search = opts.search ?? '';
  const box = new El('div');
  box.className = 'pool-tabs';
  // The static markup of dashboard.html: one span, replaced by renderTabs().
  const seed = new El('span');
  seed.className = 'pool-tab active';
  seed.textContent = '...';
  box.children.push(seed);

  const storage = new Map<string, string>();
  if (opts.stored !== undefined) storage.set('p2pool_multipool_config', JSON.stringify(opts.stored));
  const localStorage = {
    getItem: (k: string) => (storage.has(k) ? storage.get(k) ?? null : null),
    setItem: (k: string, v: string) => { storage.set(k, String(v)); },
  };

  const reqs: Req[] = [];
  class FakeXHR implements Req {
    method = ''; url = ''; async = true; headers: Record<string, string> = {};
    status = 0; responseText = ''; timeout = 0;
    onload: (() => void) | null = null; onerror: (() => void) | null = null; ontimeout: (() => void) | null = null;
    open(m: string, u: string, a: boolean): void { this.method = m; this.url = u; this.async = a; }
    setRequestHeader(k: string, v: string): void { this.headers[k] = v; }
    send(): void { reqs.push(this); }
  }

  const info = { symbol: opts.symbol ?? 'LTC', name: opts.name ?? 'Litecoin' };
  const d3 = {
    json(url: string, cb: (v: unknown) => void): void {
      if (url === '../web/currency_info') cb(info);
    },
  };
  const win: Record<string, unknown> = {
    location: { href: origin + '/dashboard.html' + search, search, origin, protocol: 'https:', host: 'node.example' },
  };
  const doc = {
    readyState: 'complete',
    getElementById: (id: string) => (id === 'pool-tabs' ? box : null),
    createElement: (tag: string) => new El(tag),
    addEventListener(): void { /* c2pCarryApi listeners */ },
  };
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  new Function('window', 'document', 'd3', 'localStorage', 'XMLHttpRequest', SRC)(win, doc, d3, localStorage, FakeXHR);

  const pending = (url: string) => reqs.find((r) => r.url === url && r.status === 0);
  return {
    box, reqs, storage, pending,
    answer(url, status, body = '') {
      const r = pending(url);
      assert.ok(r, `a request for ${url} is pending`);
      r.status = status; r.responseText = body;
      if (r.onload) r.onload();
    },
    fail(url) {
      const r = pending(url);
      assert.ok(r, `a request for ${url} is pending`);
      r.status = -1;
      if (r.onerror) r.onerror();
    },
    nodeTabs: (win.multipool as { nodeTabs: Page['nodeTabs'] }).nodeTabs,
  };
}

// A direct-mode page (no multipool proxy) of a node whose coin is `symbol`.
function direct(opts: Opts = {}): { page: Page; today: string } {
  const page = load(opts);
  page.answer('/api/pools', 404);
  return { page, today: snapshot(page.box) };
}

// What the strip shows today on an LTC node: renderTabs() for this node alone.
const TODAY_LTC = '<span class="pool-tab active" data-poolId="ltc" title="Litecoin — https://node.example"'
  + ' style="backgroundColor:#345d9d;borderColor:#345d9d">LTC</span>';

const TWO = JSON.stringify([
  { coin: 'LTC', url: 'https://ltc.example.org' },
  { coin: 'DASH', url: 'https://dash.example.org' },
]);

test('no nodes.json: the strip is the single active label it is today', () => {
  const { page, today } = direct();
  assert.equal(today, TODAY_LTC);
  const r = page.pending('nodes.json');
  assert.ok(r, 'nodes.json is asked for');
  assert.equal(r.method, 'GET');
  assert.equal(r.async, true);
  page.answer('nodes.json', 404, '404 Not Found');
  assert.equal(snapshot(page.box), TODAY_LTC);

  const down = direct();
  down.page.fail('nodes.json');
  assert.equal(snapshot(down.page.box), TODAY_LTC);
});

test('two coins: two tabs, this node\'s coin active, the other a link', () => {
  const { page } = direct();
  const own = page.box.children[0];
  page.answer('nodes.json', 200, TWO);
  assert.equal(page.box.children.length, 2);
  const [ltc, dash] = page.box.children;
  assert.equal(ltc, own, 'the active tab is the element renderTabs() made');
  assert.equal(ltc?.className, 'pool-tab active');
  assert.equal(ltc?.textContent, 'LTC');
  assert.equal(dash?.tag, 'a');
  assert.equal(dash?.className, 'pool-tab');
  assert.equal(dash?.getAttribute('href'), 'https://dash.example.org');
  assert.equal(dash?.textContent, 'DASH');
  assert.equal(snapshot(page.box), TODAY_LTC
    + '<a class="pool-tab" href="https://dash.example.org" title="DASH — https://dash.example.org"'
    + ' style="textDecoration:none">DASH</a>');

  // The same file on the DASH node: list order kept, DASH active, LTC a link.
  const d = direct({ symbol: 'DASH', name: 'Dash' });
  d.page.answer('nodes.json', 200, TWO);
  const [l2, d2] = d.page.box.children;
  assert.equal(l2?.tag, 'a');
  assert.equal(l2?.getAttribute('href'), 'https://ltc.example.org');
  assert.equal(l2?.textContent, 'LTC');
  assert.equal(d2?.className, 'pool-tab active');
  assert.equal(d2?.textContent, 'DASH');
});

test('malformed nodes.json: the strip stays as today and nothing throws', () => {
  for (const body of ['', '{', 'not json', '[{"coin":"DASH"', 'null', '{}', '"DASH"', '42', 'true',
                      '[]', '[null]', '[42]', '[{"coin":"DASH"}]', '[{"url":"https://dash.example.org"}]',
                      '{"coin":"DASH","url":"https://dash.example.org"}', '<html>oops</html>']) {
    const { page, today } = direct();
    assert.doesNotThrow(() => page.answer('nodes.json', 200, body), body);
    assert.equal(snapshot(page.box), today, body);
    assert.equal(today, TODAY_LTC);
  }
});

test('an entry with a bad coin or url renders nothing', () => {
  const badUrls: unknown[] = ['javascript:alert(1)', 'JavaScript:alert(1)', 'data:text/html,x', 'vbscript:x',
    '//evil.example', '/\\evil.example', '\\\\evil.example', 'https://user@evil.example', 'https://a:b@evil.example/',
    'https://dash.example.org/"><script>x</script>', "https://dash.example.org/'x", 'https://dash.example.org/a b',
    'https://dash.example.org/\u0000', 'ftp://dash.example.org', 'dash.example.org', 'dashboard.html', '', 'https://',
    'https:///x', 'https://' + 'a'.repeat(2048), 42, null, {}, ['https://dash.example.org']];
  const badCoins: unknown[] = ['', '<b>DASH</b>', 'DA SH', 'DASH\n', '-DASH', '.DASH', 'D'.repeat(17), 42, null, {}];
  const list = [
    ...badUrls.map((url) => ({ coin: 'DASH', url })),
    ...badCoins.map((coin) => ({ coin, url: 'https://dash.example.org' })),
  ];
  // nothing valid but this node's own coin -> today's strip
  for (let i = 0; i < list.length; i += 8) {
    const { page, today } = direct();
    assert.doesNotThrow(() => page.answer('nodes.json', 200, JSON.stringify(list.slice(i, i + 8))));
    assert.equal(snapshot(page.box), today, JSON.stringify(list.slice(i, i + 8)));
  }
  // one valid sibling among bad entries -> exactly that one link
  const { page } = direct();
  page.answer('nodes.json', 200, JSON.stringify([
    { coin: '<img src=x onerror=alert(1)>', url: 'https://x.example' },
    { coin: 'BTC', url: 'javascript:alert(1)' },
    { coin: 'DGB', url: '/dgb/' },
  ]));
  assert.equal(page.box.children.length, 2);
  assert.equal(page.box.children[1]?.getAttribute('href'), '/dgb/');
  assert.equal(page.box.children[1]?.textContent, 'DGB');
});

test('nodeTabs: one tab per coin, list order, own coin active or first', () => {
  const { page } = direct();
  const t = page.nodeTabs;
  assert.deepEqual(t([{ coin: 'DASH', url: 'https://d.example' }, { coin: 'dash', url: 'https://d2.example' },
                      { coin: 'BTC', url: 'https://b.example' }], 'LTC'), [
    { symbol: 'LTC', url: '', active: true },
    { symbol: 'DASH', url: 'https://d.example', active: false },
    { symbol: 'BTC', url: 'https://b.example', active: false },
  ]);
  assert.deepEqual(t([{ coin: 'DASH', url: 'https://d.example' }, { coin: 'ltc', url: 'https://l.example' }], 'LTC'), [
    { symbol: 'DASH', url: 'https://d.example', active: false },
    { symbol: 'LTC', url: 'https://l.example', active: true },
  ]);
  // only this node's coin -> no switcher
  assert.equal(t([{ coin: 'LTC', url: 'https://l.example' }], 'LTC'), null);
  assert.equal(t([], 'LTC'), null);
  // no usable own coin -> no switcher
  assert.equal(t([{ coin: 'DASH', url: 'https://d.example' }], ''), null);
  assert.equal(t([{ coin: 'DASH', url: 'https://d.example' }], '<b>'), null);
  assert.equal(t([{ coin: 'DASH', url: 'https://d.example' }], undefined), null);
  assert.equal(t({ coin: 'DASH', url: 'https://d.example' }, 'LTC'), null);
  // accepted url forms
  for (const url of ['https://dash.example.org', 'http://10.0.0.5:8082/', 'HTTPS://DASH.EXAMPLE.ORG/dashboard.html',
                     'https://dash.example.org/?a=1#x', '/', '/dash/dashboard.html']) {
    assert.equal(t([{ coin: 'DASH', url }], 'LTC')?.[1]?.url, url, url);
  }
  // only the first 16 entries are read
  const many = Array.from({ length: 20 }, (_, i) => ({ coin: 'C' + i, url: 'https://c' + i + '.example' }));
  const got = t(many, 'LTC');
  assert.equal(got?.length, 17);
  assert.equal(got?.[16]?.symbol, 'C15');
});

test('nodes.json is asked only of the page\'s own node', () => {
  // direct mode: the relative path beside the page, nothing else
  const { page } = direct();
  assert.deepEqual(page.reqs.map((r) => r.url), ['/api/pools', 'nodes.json']);

  // a pinned page (?api=/api/<id>) hides the strip and asks for nothing
  const pinned = load({ search: '?api=%2Fapi%2Fpublic' });
  assert.equal(pinned.reqs.length, 0);

  // behind a multipool proxy the proxy's pool list drives the tabs
  const proxied = load();
  proxied.answer('/api/pools', 200, JSON.stringify([{ id: 'public', name: 'Dash', symbol: 'DASH', url: '' }]));
  assert.equal(proxied.pending('nodes.json'), undefined);
  assert.deepEqual(proxied.reqs.map((r) => r.url), ['/api/pools']);

  // a stored active pool that is another node: the page reads that node, so
  // this node's nodes.json does not apply
  const other = { pools: [{ id: 'dash', name: 'Dash', symbol: 'DASH', url: 'https://dash.example.org', color: '#008de4' }],
                  activePool: 'dash' };
  const elsewhere = load({ stored: other });
  elsewhere.answer('/api/pools', 404);
  assert.deepEqual(elsewhere.reqs.map((r) => r.url), ['/api/pools']);
});
