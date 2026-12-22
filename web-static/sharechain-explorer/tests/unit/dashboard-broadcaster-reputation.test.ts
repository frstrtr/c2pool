// The coin peer tables' reputation columns (#2602): Score, Source, Sent,
// Success %, from the optional /broadcaster_status and
// /merged_broadcaster_status peer fields. A field the lane does not report
// is "–", never a 0 that was not measured; the configured local daemon
// shows PROTECTED with no score. Runs broadcasterReputationCells and the two
// table loaders extracted from dashboard.html itself, the loaders on a small
// stand-in for d3.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../../../dashboard.html', import.meta.url), 'utf8');

function source(name: string): string {
  const start = html.indexOf('function ' + name + '(');
  assert.ok(start >= 0, name + ' is in dashboard.html');
  const end = html.indexOf('\n        }\n', start);
  assert.ok(end > start);
  return html.slice(start, end + '\n        }'.length);
}

function cells(peer: Record<string, unknown>): string[] {
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  return new Function(source('broadcasterReputationCells') + '\nreturn broadcasterReputationCells;')()(peer);
}

const DASH = '\u2013';

test('an LTC / DOGE row shows score, source, sent and success %', () => {
  assert.deepEqual(
    cells({ addr: 'h:0a1b2c3d', protected: false, score: 160, source: 'addr_crawl', sent: 3, success_pct: 66.7 }),
    ['160', 'addr_crawl', '3', '66.7%']);
  assert.deepEqual(cells({ protected: false, score: -5, source: 'coind', sent: 1, success_pct: 0 }),
    ['-5', 'coind', '1', '0.0%']);
});

test('a peer with no send yet has sent 0 and success % "–"', () => {
  assert.deepEqual(cells({ protected: false, score: 40, source: 'dns_seed', sent: 0 }),
    ['40', 'dns_seed', '0', DASH]);
});

test('the protected local daemon shows PROTECTED and no score', () => {
  assert.deepEqual(cells({ protected: true, source: 'manual', sent: 2, success_pct: 100 }),
    ['PROTECTED', 'manual', '2', '100.0%']);
  assert.deepEqual(cells({ protected: true, score: 999999, source: 'manual', sent: 0 }),
    ['PROTECTED', 'manual', '0', DASH]);
});

test('a lane that records no send outcome shows "–" in every column', () => {
  assert.deepEqual(cells({ addr: 'h:0a1b2c3d', subver: '/Dash Core:24.0.3/', connected: true }),
    [DASH, DASH, DASH, DASH]);
  assert.deepEqual(cells({ score: null, sent: null, success_pct: null }), [DASH, DASH, DASH, DASH]);
});

// ── The two tables ──────────────────────────────────────────────────────────

// The part of d3 the two loaders use: elements with a tag, attributes, text,
// children and a datum.
interface El { tag: string; attrs: Record<string, string>; text: string; kids: El[]; datum?: unknown; up?: El }
type Val = string | number | ((d: unknown) => string | number);
const el = (tag: string, up?: El, datum?: unknown): El => ({ tag, attrs: {}, text: '', kids: [], datum, up });

class Sel {
  els: El[];
  roots: El[];
  constructor(els: El[], roots: El[] = []) { this.els = els; this.roots = roots; }
  append(tag: string): Sel {
    return new Sel(this.els.map(e => { const k = el(tag, e, e.datum); e.kids.push(k); return k; }));
  }
  attr(name: string, v: Val): Sel { this.els.forEach(e => { e.attrs[name] = String(v); }); return this; }
  style(): Sel { return this; }
  on(): Sel { return this; }
  text(v: Val): Sel { this.els.forEach(e => { e.text = String(typeof v === 'function' ? v(e.datum) : v); }); return this; }
  html(): Sel { this.els.forEach(e => { e.kids = []; }); return this; }
  selectAll(tag: string): Sel { return new Sel(this.els.flatMap(e => e.kids.filter(k => k.tag === tag)), this.els); }
  remove(): Sel { this.els.forEach(e => { if (e.up) e.up.kids = e.up.kids.filter(k => k !== e); }); return this; }
  each(f: (this: El, d: unknown) => void): Sel { this.els.forEach(e => f.call(e, e.datum)); return this; }
  data(rows: unknown[]) {
    const root = this.roots[0];
    return { enter: () => ({ append: (tag: string) => new Sel(rows.map(d => { const k = el(tag, root, d); root.kids.push(k); return k; })) }) };
  }
}

// Runs a loader on `data`; returns the elements it selected by id.
function load(loader: string, data: unknown): (id: string) => El {
  const ids: Record<string, El> = {};
  const byId = (id: string) => (ids[id] ??= el('#' + id));
  const d3 = {
    json: (_url: string, done: (d: unknown) => void) => done(data),
    select: (s: string | El) => new Sel([typeof s === 'string' ? byId(s.slice(1)) : s]),
  };
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  new Function('d3', 'window', 'pagePeers', 'format_duration',
    source('broadcasterReputationCells') + '\n' + source(loader) + '\n' + loader + '();')(
    d3, {}, (_k: string, _b: string, rows: unknown[]) => rows, (s: number) => s + 's');
  return byId;
}
const find = (e: El, tag: string): El[] => e.kids.flatMap(k => (k.tag === tag ? [k] : find(k, tag)));
const texts = (row: El) => find(row, 'td').map(td => td.text);

const COLUMNS = ['Address', 'Version', 'Height', 'Uptime', 'Score', 'Source', 'Sent', 'Success %'];
const PEERS = [
  { addr: 'h:1', subver: '/A:1/', startingheight: 7, conntime: 60, connected: true, protected: true, source: 'manual', sent: 2, success_pct: 50 },
  { addr: 'h:2', subver: '/B:1/', startingheight: 8, conntime: 61, connected: true, protected: false, score: 160, source: 'addr_crawl', sent: 0 },
  { addr: 'h:3', subver: '/C:1/', startingheight: 9, conntime: 62, connected: true },
];
const ROWS = [
  ['h:1', '/A:1/', '7', '60s', 'PROTECTED', 'manual', '2', '50.0%'],
  ['h:2', '/B:1/', '8', '61s', '160', 'addr_crawl', '0', DASH],
  ['h:3', '/C:1/', '9', '62s', DASH, DASH, DASH, DASH],
];

test('the parent chain peer table has a reputation cell under each reputation column', () => {
  const tbody = html.indexOf('id="broadcaster_peers_tbody"');
  const head = html.slice(html.lastIndexOf('<thead>', tbody), tbody);
  assert.deepEqual([...head.matchAll(/<th>([^<]*)<\/th>/g)].map(m => m[1]), COLUMNS);
  const body = load('loadBroadcasterStats', { running: true, peers: PEERS })('broadcaster_peers_tbody');
  assert.deepEqual(find(body, 'tr').map(texts), ROWS);
});

test('the parent chain table\'s one-line states span every column', () => {
  for (const [data, text] of [
    [{ running: false }, 'Embedded node not enabled'],
    [{ running: true, peers: [] }, 'No peers connected'],
  ] as const) {
    const tds = find(load('loadBroadcasterStats', data)('broadcaster_peers_tbody'), 'td');
    assert.deepEqual(tds.map(td => [td.text, td.attrs.colspan]), [[text, String(COLUMNS.length)]]);
  }
});

test('the merged chain peer table has a reputation cell under each reputation column', () => {
  const box = load('loadMergedBroadcasterStats',
    { chains: { DOGE: { chain_id: 98, current_height: 9 } }, peers: PEERS })('merged_broadcaster_container');
  assert.deepEqual(find(box, 'th').map(th => th.text), COLUMNS.map(c => c.toUpperCase()));
  assert.deepEqual(find(find(box, 'tbody')[0], 'tr').map(texts), ROWS);
});
