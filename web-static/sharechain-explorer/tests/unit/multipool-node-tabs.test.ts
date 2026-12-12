// multipool.js: a coin switcher at the coin name in the header (#pool-tabs),
// from an optional nodes.json beside the page (#926). Without the file, or
// with a malformed one, the strip is exactly what renderTabs() draws for this
// node alone. With a valid list a button after the coin name opens a dropdown:
// this node's own coins (node_topology) are current "this node" entries, not
// links; every other listed coin is a link to its node's dashboard. Runs
// multipool.js itself with a stub window/document/d3/XMLHttpRequest.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const SRC = readFileSync(new URL('../../../multipool.js', import.meta.url), 'utf8');

type Handler = (e: Ev) => void;
interface Ev {
  target?: unknown; key?: string; button?: number; ctrlKey?: boolean; metaKey?: boolean;
  shiftKey?: boolean; altKey?: boolean; defaultPrevented?: boolean; preventDefault?: () => void;
}

// ── a minimal DOM: only what multipool.js touches on #pool-tabs ──────────
class El {
  tag: string;
  className = '';
  title = '';
  type = '';
  hidden = false;
  text = '';
  parent: El | null = null;
  attrs: Record<string, string> = {};
  dataset: Record<string, string> = {};
  style: Record<string, string> = {};
  children: El[] = [];
  handlers: Record<string, Handler[]> = {};
  focused = 0;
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
  addEventListener(type: string, fn: Handler): void { (this.handlers[type] ??= []).push(fn); }
  focus(): void { this.focused++; }
  appendChild(c: El): El {
    if (c.parent) c.parent.children = c.parent.children.filter((x) => x !== c);
    c.parent = this;
    this.children.push(c);
    return c;
  }
  contains(n: unknown): boolean {
    for (let p = n as El | null; p; p = p.parent) if (p === this) return true;
    return false;
  }
  querySelector(sel: string): El | null {
    assert.ok(['.pool-tab.active', '.pool-switch'].includes(sel), 'selector ' + sel);
    const want = sel.split('.').filter(Boolean);
    const walk = (e: El): El | null => {
      for (const c of e.children) {
        const cls = c.className.split(/\s+/);
        if (want.every((w) => cls.includes(w))) return c;
        const d = walk(c);
        if (d) return d;
      }
      return null;
    };
    return walk(this);
  }
}

function render(els: El[]): string {
  return els.map((c) => {
    const attrs = Object.keys(c.attrs).sort().map((k) => ` ${k}=${JSON.stringify(c.attrs[k])}`).join('');
    const style = Object.keys(c.style).sort().map((k) => `${k}:${c.style[k]}`).join(';');
    const data = Object.keys(c.dataset).sort().map((k) => ` data-${k}=${JSON.stringify(c.dataset[k])}`).join('');
    return `<${c.tag} class=${JSON.stringify(c.className)}${attrs}${data} title=${JSON.stringify(c.title)}`
      + ` style=${JSON.stringify(style)}${c.hidden ? ' hidden' : ''}>${c.text}${render(c.children)}</${c.tag}>`;
  }).join('');
}
const snapshot = (box: El): string => render(box.children) + (box.style.position ? ' box:' + box.style.position : '');

// ── XMLHttpRequest stub: requests wait until the test answers them ───────
interface Req {
  method: string; url: string; async: boolean; headers: Record<string, string>;
  status: number; responseText: string; timeout: number;
  onload: (() => void) | null; onerror: (() => void) | null; ontimeout: (() => void) | null;
}

interface Item { tag: string; text: string; href: string | null; current: boolean }
interface Page {
  box: El;
  reqs: Req[];
  assigned: string[];
  answer(url: string, status: number, body?: string): void;
  fail(url: string, how?: 'error' | 'timeout'): void;
  pending(url: string): Req | undefined;
  urls(): string[];
  button(): El | null;
  menu(): El | null;
  items(): Item[];
  docEvent(type: string, e: Ev): void;
  nodeMenu: (list: unknown, own: unknown, local?: unknown) => Array<{ symbol: string; url: string; current: boolean }> | null;
}

interface Opts { search?: string; symbol?: string; name?: string; stored?: unknown; noTabs?: boolean }

function load(opts: Opts = {}): Page {
  const origin = 'https://node.example';
  const search = opts.search ?? '';
  const box = new El('div');
  box.className = 'pool-tabs';
  // The static markup of dashboard.html: one span, replaced by renderTabs().
  const seed = new El('span');
  seed.className = 'pool-tab active';
  seed.textContent = '...';
  box.appendChild(seed);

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
  const assigned: string[] = [];
  const win: Record<string, unknown> = {
    location: { href: origin + '/dashboard.html' + search, search, origin, protocol: 'https:', host: 'node.example',
                assign: (u: string) => { assigned.push(u); } },
  };
  const docHandlers: Record<string, Handler[]> = {};
  const doc = {
    readyState: 'complete',
    getElementById: (id: string) => (id === 'pool-tabs' && !opts.noTabs ? box : null),
    createElement: (tag: string) => new El(tag),
    addEventListener(type: string, fn: Handler): void { (docHandlers[type] ??= []).push(fn); },
  };
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  new Function('window', 'document', 'd3', 'localStorage', 'XMLHttpRequest', SRC)(win, doc, d3, localStorage, FakeXHR);

  const pending = (url: string) => reqs.find((r) => r.url === url && r.status === 0);
  const page: Page = {
    box, reqs, assigned, pending,
    answer(url, status, body = '') {
      const r = pending(url);
      assert.ok(r, `a request for ${url} is pending`);
      r.status = status; r.responseText = body;
      if (r.onload) r.onload();
    },
    fail(url, how = 'error') {
      const r = pending(url);
      assert.ok(r, `a request for ${url} is pending`);
      r.status = -1;
      const fn = how === 'error' ? r.onerror : r.ontimeout;
      if (fn) fn();
    },
    urls: () => reqs.map((r) => r.url),
    button: () => box.querySelector('.pool-switch'),
    menu: () => box.children.find((c) => c.className === 'pool-menu') ?? null,
    items: () => (page.menu()?.children ?? []).map((c) => ({
      tag: c.tag, text: c.textContent, href: c.getAttribute('href'),
      current: c.className.split(/\s+/).includes('current') && c.getAttribute('aria-current') === 'true',
    })),
    docEvent(type, e) { for (const fn of docHandlers[type] ?? []) fn(e); },
    nodeMenu: (win.multipool as { nodeMenu: Page['nodeMenu'] }).nodeMenu,
  };
  return page;
}

// A click on `el`: its own handlers, then the document's (bubbling).
function click(el: El | null | undefined, page: Page, e: Ev = {}): Ev {
  assert.ok(el, 'element to click');
  const ev: Ev = { button: 0, target: el, defaultPrevented: false, ...e };
  ev.preventDefault = () => { ev.defaultPrevented = true; };
  for (const fn of el.handlers.click ?? []) fn(ev);
  page.docEvent('click', ev);
  return ev;
}

// A direct-mode page (no multipool proxy) of a node whose coin is `symbol`.
function direct(opts: Opts = {}): { page: Page; today: string } {
  const page = load(opts);
  page.answer('/api/pools', 404);
  return { page, today: snapshot(page.box) };
}

// The page with nodes.json `list` and node_topology `topo` (null = 404).
function withList(list: unknown, topo: unknown = null, opts: Opts = {}): { page: Page; today: string } {
  const r = direct(opts);
  r.page.answer('nodes.json', 200, JSON.stringify(list));
  if (r.page.pending('../api/node_topology')) {
    if (topo === null) r.page.answer('../api/node_topology', 404);
    else r.page.answer('../api/node_topology', 200, JSON.stringify(topo));
  }
  return r;
}

// What the strip shows today on an LTC node: renderTabs() for this node alone.
const TODAY_LTC = '<span class="pool-tab active" data-poolId="ltc" title="Litecoin — https://node.example"'
  + ' style="backgroundColor:#345d9d;borderColor:#345d9d">LTC</span>';

const TWO = [
  { coin: 'LTC', url: 'https://ltc.example.org' },
  { coin: 'DASH', url: 'https://dash.example.org' },
];
const LTC_DOGE = { node_symbol: 'LTC', coins: [{ coin: 'LTC', primary: true }, { coin: 'DOGE', primary: false }] };

test('no nodes.json: the strip is the single active label it is today', () => {
  const { page, today } = direct();
  assert.equal(today, TODAY_LTC);
  const r = page.pending('nodes.json');
  assert.ok(r, 'nodes.json is asked for');
  assert.equal(r.method, 'GET');
  assert.equal(r.async, true);
  page.answer('nodes.json', 404, '404 Not Found');
  assert.equal(snapshot(page.box), TODAY_LTC);
  assert.deepEqual(page.urls(), ['/api/pools', 'nodes.json']);

  for (const how of ['error', 'timeout'] as const) {
    const down = direct();
    down.page.fail('nodes.json', how);
    assert.equal(snapshot(down.page.box), TODAY_LTC, how);
  }
});

test('a reply other than 200 is no list, even with a valid body', () => {
  for (const status of [500, 503, 204, 301, 403]) {
    const { page } = direct();
    page.answer('nodes.json', status, JSON.stringify(TWO));
    assert.equal(snapshot(page.box), TODAY_LTC, String(status));
    assert.equal(page.pending('../api/node_topology'), undefined);
  }
});

test('two coins: a button at the coin name, a closed dropdown, this node current, the other a link', () => {
  const { page } = withList(TWO);
  assert.equal(render([page.box.children[0] as El]), TODAY_LTC, 'this node\'s tab is unchanged');
  const btn = page.button();
  assert.ok(btn, 'switch button');
  assert.equal(btn.tag, 'button');
  assert.equal(btn.type, 'button');
  assert.equal(btn.getAttribute('aria-haspopup'), 'true');
  assert.equal(btn.getAttribute('aria-expanded'), 'false');
  assert.equal(page.box.children.indexOf(btn), 1, 'the button follows the coin name');
  const menu = page.menu();
  assert.ok(menu);
  assert.equal(page.box.children.length, 3);
  assert.equal(menu.hidden, true, 'closed until asked');
  assert.equal(menu.getAttribute('role'), 'menu');
  assert.deepEqual(page.items(), [
    { tag: 'span', text: 'LTC · this node', href: null, current: true },
    { tag: 'a', text: 'DASH', href: 'https://dash.example.org', current: false },
  ]);
  // phone-safe: the dropdown floats under the strip, scrolls, and stays inside the screen
  assert.equal(menu.style.position, 'absolute');
  assert.equal(page.box.style.position, 'relative');
  assert.equal(menu.style.overflowY, 'auto');
  assert.equal(menu.style.maxHeight, '60vh');
  assert.equal(menu.style.maxWidth, 'calc(100vw - 32px)');
  for (const it of menu.children) {
    assert.equal(it.style.whiteSpace, 'nowrap');
    assert.equal(it.style.textOverflow, 'ellipsis');
  }

  // The same file on the DASH node: list order kept, DASH current, LTC a link.
  const d = withList(TWO, null, { symbol: 'DASH', name: 'Dash' });
  assert.deepEqual(d.page.items(), [
    { tag: 'a', text: 'LTC', href: 'https://ltc.example.org', current: false },
    { tag: 'span', text: 'DASH · this node', href: null, current: true },
  ]);
});

test('sixteen entries stay inside the dropdown, the strip gains one button', () => {
  const many = Array.from({ length: 16 }, (_, i) => ({ coin: 'COIN' + i, url: 'https://c' + i + '.example.org' }));
  const { page } = withList(many);
  assert.equal(page.box.children.length, 3, 'tab + button + dropdown');
  assert.equal(page.items().length, 17);
  assert.equal(page.menu()?.style.position, 'absolute');
});

test('the dropdown opens and closes', () => {
  const { page } = withList(TWO);
  const btn = page.button();
  const menu = page.menu();
  assert.ok(btn && menu);
  click(btn, page);
  assert.equal(menu.hidden, false, 'button opens');
  assert.equal(btn.getAttribute('aria-expanded'), 'true');
  click(btn, page);
  assert.equal(menu.hidden, true, 'button closes');
  assert.equal(btn.getAttribute('aria-expanded'), 'false');

  click(page.box.children[0], page);
  assert.equal(menu.hidden, false, 'the coin name opens it too');
  page.docEvent('click', { target: new El('main') });
  assert.equal(menu.hidden, true, 'a click outside closes');
  assert.equal(btn.getAttribute('aria-expanded'), 'false');

  click(btn, page);
  page.docEvent('keydown', { key: 'Enter' });
  assert.equal(menu.hidden, false, 'other keys leave it open');
  page.docEvent('keydown', { key: 'Escape' });
  assert.equal(menu.hidden, true, 'Escape closes');
  assert.equal(btn.focused, 1, 'focus back on the button');

  click(btn, page);
  click(menu.children[0], page);   // this node: nothing to open
  assert.equal(menu.hidden, true);
  assert.deepEqual(page.assigned, []);
});

test('choosing a coin opens its node\'s dashboard', () => {
  const { page } = withList(TWO);
  const menu = page.menu();
  assert.ok(menu);
  click(page.button(), page);
  const dash = menu.children[1];
  const ev = click(dash, page);
  assert.deepEqual(page.assigned, ['https://dash.example.org']);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(menu.hidden, true);
  // modified clicks (new tab / window) are left to the browser's link handling
  for (const mod of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
    const e = click(dash, page, mod);
    assert.equal(e.defaultPrevented, false, JSON.stringify(mod));
  }
  assert.deepEqual(page.assigned, ['https://dash.example.org']);
});

test('malformed nodes.json: the strip stays as today and nothing throws', () => {
  for (const body of ['', '{', 'not json', '[{"coin":"DASH"', 'null', '{}', '"DASH"', '42', 'true',
                      '[]', '[null]', '[42]', '[{"coin":"DASH"}]', '[{"url":"https://dash.example.org"}]',
                      '{"coin":"DASH","url":"https://dash.example.org"}', '<html>oops</html>',
                      '[{"coin":"LTC","url":"https://ltc.example.org"}]']) {
    const { page, today } = direct();
    assert.doesNotThrow(() => page.answer('nodes.json', 200, body), body);
    assert.equal(snapshot(page.box), today, body);
    assert.equal(today, TODAY_LTC);
    assert.equal(page.pending('../api/node_topology'), undefined, body);
  }
});

test('an entry with a bad coin or url renders nothing', () => {
  const badUrls: unknown[] = ['javascript:alert(1)', 'JavaScript:alert(1)', 'data:text/html,x', 'vbscript:x',
    '//evil.example', '/', '/dash/dashboard.html', '/\\evil.example', '\\\\evil.example',
    'https://user@evil.example', 'https://a:b@evil.example/',
    'https://dash.example.org/"><script>x</script>', "https://dash.example.org/'x", 'https://dash.example.org/a b',
    'https://dash.example.org/\u0000', 'ftp://dash.example.org', 'dash.example.org', 'dashboard.html', '', 'https://',
    'https:///x', 42, null, {}, ['https://dash.example.org']];
  const badCoins: unknown[] = ['', '<b>DASH</b>', 'DA SH', 'DASH\n', '-DASH', '.DASH', 'D'.repeat(17), 42, null, {}];
  const list = [
    ...badUrls.map((url) => ({ coin: 'DASH', url })),
    ...badCoins.map((coin) => ({ coin, url: 'https://dash.example.org' })),
  ];
  for (let i = 0; i < list.length; i += 8) {
    const { page, today } = direct();
    assert.doesNotThrow(() => page.answer('nodes.json', 200, JSON.stringify(list.slice(i, i + 8))));
    assert.equal(page.pending('../api/node_topology'), undefined, JSON.stringify(list.slice(i, i + 8)));
    assert.equal(snapshot(page.box), today, JSON.stringify(list.slice(i, i + 8)));
  }
  // one valid entry among bad ones -> exactly that one link
  const { page } = withList([
    { coin: '<img src=x onerror=alert(1)>', url: 'https://x.example' },
    { coin: 'BTC', url: 'javascript:alert(1)' },
    { coin: 'DGB', url: '/dgb/' },
    { coin: 'BCH', url: 'https://bch.example.org/' },
  ]);
  assert.deepEqual(page.items(), [
    { tag: 'span', text: 'LTC · this node', href: null, current: true },
    { tag: 'a', text: 'BCH', href: 'https://bch.example.org/', current: false },
  ]);
});

test('a url of 2048 characters is a link, 2049 is not', () => {
  const base = 'https://dash.example.org/';
  const u2048 = base + 'x'.repeat(2048 - base.length);
  const u2049 = u2048 + 'x';
  assert.equal(u2048.length, 2048);
  const ok = withList([{ coin: 'DASH', url: u2048 }]);
  assert.equal(ok.page.items()[1]?.href, u2048);
  const { page, today } = direct();
  page.answer('nodes.json', 200, JSON.stringify([{ coin: 'DASH', url: u2049 }]));
  assert.equal(page.pending('../api/node_topology'), undefined, 'no link, no node_topology');
  assert.equal(snapshot(page.box), today);
});

test('this node\'s own coins from node_topology are current entries, not links', () => {
  // LTC+DOGE node, the list has no DOGE: DOGE is a "this node" entry after LTC
  const a = withList([...TWO, { coin: 'BTC', url: 'https://btc.example.org' }], LTC_DOGE);
  assert.deepEqual(a.page.items(), [
    { tag: 'span', text: 'LTC · this node', href: null, current: true },
    { tag: 'span', text: 'DOGE · this node', href: null, current: true },
    { tag: 'a', text: 'DASH', href: 'https://dash.example.org', current: false },
    { tag: 'a', text: 'BTC', href: 'https://btc.example.org', current: false },
  ]);
  // the list gives DOGE a url elsewhere: that entry is a link
  const b = withList([TWO[0], { coin: 'doge', url: 'https://doge.example.org' }, TWO[1]], LTC_DOGE);
  assert.deepEqual(b.page.items(), [
    { tag: 'span', text: 'LTC · this node', href: null, current: true },
    { tag: 'a', text: 'doge', href: 'https://doge.example.org', current: false },
    { tag: 'a', text: 'DASH', href: 'https://dash.example.org', current: false },
  ]);
  // LTC not in the list: LTC first, then DOGE, then the list
  const c = withList([TWO[1]], LTC_DOGE);
  assert.deepEqual(c.page.items().map((i) => i.text), ['LTC · this node', 'DOGE · this node', 'DASH']);
  // node_topology down or malformed: this node's coin alone
  for (const topo of [null, 'oops', { coins: 'x' }, { coins: [null, 42, { coin: '<b>' }, { coin: 'DO GE' }] }]) {
    const d = direct();
    d.page.answer('nodes.json', 200, JSON.stringify(TWO));
    if (topo === null) d.page.fail('../api/node_topology');
    else d.page.answer('../api/node_topology', 200, typeof topo === 'string' ? topo : JSON.stringify(topo));
    assert.deepEqual(d.page.items().map((i) => i.text), ['LTC · this node', 'DASH'], JSON.stringify(topo));
  }
  // a 500 from node_topology with a valid body is no topology
  const f = direct();
  f.page.answer('nodes.json', 200, JSON.stringify(TWO));
  f.page.answer('../api/node_topology', 500, JSON.stringify(LTC_DOGE));
  assert.deepEqual(f.page.items().map((i) => i.text), ['LTC · this node', 'DASH']);
  // a list naming only this node's coins has no link: today's strip, topology not asked
  const e = direct();
  e.page.answer('nodes.json', 200, JSON.stringify([TWO[0]]));
  assert.equal(snapshot(e.page.box), TODAY_LTC);
  assert.equal(e.page.pending('../api/node_topology'), undefined);
});

test('nodeMenu: one entry per coin, list order, own coin current and first when unlisted', () => {
  const { page } = direct();
  const m = page.nodeMenu;
  assert.deepEqual(m([{ coin: 'DASH', url: 'https://d.example' }, { coin: 'dash', url: 'https://d2.example' },
                      { coin: 'BTC', url: 'https://b.example' }], 'LTC', []), [
    { symbol: 'LTC', url: '', current: true },
    { symbol: 'DASH', url: 'https://d.example', current: false },
    { symbol: 'BTC', url: 'https://b.example', current: false },
  ]);
  assert.deepEqual(m([{ coin: 'DASH', url: 'https://d.example' }, { coin: 'ltc', url: 'https://l.example' }], 'LTC', ['DOGE']), [
    { symbol: 'DASH', url: 'https://d.example', current: false },
    { symbol: 'LTC', url: '', current: true },
    { symbol: 'DOGE', url: '', current: true },
  ]);
  assert.equal(m([{ coin: 'LTC', url: 'https://l.example' }], 'LTC', ['DOGE']), null);
  assert.equal(m([], 'LTC', []), null);
  assert.equal(m([{ coin: 'DASH', url: 'https://d.example' }], '', []), null);
  assert.equal(m([{ coin: 'DASH', url: 'https://d.example' }], '<b>', []), null);
  assert.equal(m([{ coin: 'DASH', url: 'https://d.example' }], undefined, []), null);
  assert.equal(m({ coin: 'DASH', url: 'https://d.example' }, 'LTC', []), null);
  for (const url of ['https://dash.example.org', 'http://10.0.0.5:8082/', 'HTTPS://DASH.EXAMPLE.ORG/dashboard.html',
                     'https://dash.example.org/?a=1#x', 'https://dash.example.org#top']) {
    assert.equal(m([{ coin: 'DASH', url }], 'LTC', [])?.[1]?.url, url, url);
  }
  // only the first 16 entries are read
  const many = Array.from({ length: 20 }, (_, i) => ({ coin: 'C' + i, url: 'https://c' + i + '.example' }));
  const got = m(many, 'LTC', []);
  assert.equal(got?.length, 17);
  assert.equal(got?.[16]?.symbol, 'C15');
});

test('nodes.json is asked only by a page with the switcher that reads its own node', () => {
  const { page } = withList(TWO, LTC_DOGE);
  assert.deepEqual(page.urls(), ['/api/pools', 'nodes.json', '../api/node_topology']);
  for (const r of page.reqs.slice(1)) assert.equal(r.headers['Cache-Control'], 'no-cache');

  // a page without #pool-tabs (share.html) asks for no list
  const share = load({ noTabs: true });
  share.answer('/api/pools', 404);
  assert.deepEqual(share.urls(), ['/api/pools']);

  // a pinned page (?api=/api/<id>) hides the strip and asks for nothing
  const pinned = load({ search: '?api=%2Fapi%2Fpublic' });
  assert.equal(pinned.reqs.length, 0);

  // behind a multipool proxy the proxy's pool list drives the tabs
  const proxied = load();
  proxied.answer('/api/pools', 200, JSON.stringify([{ id: 'public', name: 'Dash', symbol: 'DASH', url: '' }]));
  assert.deepEqual(proxied.urls(), ['/api/pools']);

  // a stored active pool that is another node: the page reads that node, so
  // this node's nodes.json does not apply
  const other = { pools: [{ id: 'dash', name: 'Dash', symbol: 'DASH', url: 'https://dash.example.org', color: '#008de4' }],
                  activePool: 'dash' };
  const elsewhere = load({ stored: other });
  elsewhere.answer('/api/pools', 404);
  assert.deepEqual(elsewhere.urls(), ['/api/pools']);
});
