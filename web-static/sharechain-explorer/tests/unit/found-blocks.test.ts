// Found-block strip (#946): the node's found blocks (/recent_blocks for
// the parent chain, /recent_merged_blocks for merged chains), one entry
// per BLOCK hash, newest first, capped, independent of the share window.
// Parsing, the strip model, the orchestrator wiring, the DOM renderer
// (text only, http(s) links only) and the transport ops.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  RealtimeOrchestrator,
  createRealtime,
  createHttpTransport,
  applyMiddleware,
  parseFoundBlocks,
  parseMergedBlocks,
  buildFoundBlockStrip,
  renderFoundBlockStrip,
  safeBlockExplorerUrl,
  sameFoundBlockStrip,
  UNKNOWN_FIELD,
  UNKNOWN_CHAIN,
  FOUND_BLOCKS_RECONNECT_GAP_MS,
  DEFAULT_FOUND_BLOCKS_CAP,
  MAX_FOUND_BLOCKS_CAP,
  type FoundBlockEntry,
  type ShareForClassify,
  type TipEvent,
  type Transport,
} from '../../src/explorer/index.js';

// ── fixtures ──────────────────────────────────────────────────────

/** A 64-hex hash from a short hex tag. */
const H = (tag: string): string => tag.padEnd(64, '0');

const LTC_EXPLORER = 'https://blockchair.com/litecoin/block/';
const DOGE_EXPLORER = 'https://blockchair.com/dogecoin/block/';

/** A /recent_blocks row as the node serves it (found_block_row_locked). */
function ltcRow(hash: string, height: number, ts: number, over: Record<string, unknown> = {}) {
  return {
    ts, hash, number: height, height, status: 'confirmed', verified: true, chain: 'LTC',
    confirmations: 12, miner: 'ltc1qminer', share: hash, found_by: 'this_node',
    explorer_url: LTC_EXPLORER + hash, ...over,
  };
}

/** A /recent_merged_blocks row as the node serves it. */
function dogeRow(hash: string, height: number, ts: number, over: Record<string, unknown> = {}) {
  return {
    ts, symbol: 'DOGE', network: 'DOGE', chainid: 98, pow_hash: hash, parent_hash: H('ab'),
    height, miner: 'DMiner', verified: true, explorer_url: DOGE_EXPLORER + hash, ...over,
  };
}

function sh(h: string, over: Partial<ShareForClassify> & { H?: string } = {}): ShareForClassify {
  return { s: 0, v: 1, V: 36, dv: 36, m: 'Xother', t: 1_700_000_000, ...over, h } as unknown as ShareForClassify;
}

interface MockTransport extends Transport {
  fireTip(ev: TipEvent): void;
  fireReconnect(): void;
  ledgerCalls(): number;
}

function makeTransport(o: {
  window: () => unknown;
  delta?: () => unknown;
  recent?: () => unknown;
  merged?: () => unknown;
}): MockTransport {
  const subs: Array<(ev: TipEvent) => void> = [];
  const recs: Array<() => void> = [];
  let calls = 0;
  const t: MockTransport = {
    kind: 'demo',
    fetchWindow: async () => o.window(),
    fetchTip: async () => ({ hash: 'aaaaaaaaaaaaaaaa', height: 1 }),
    fetchDelta: async () => o.delta?.() ?? { shares: [] },
    fetchStats: async () => ({}),
    fetchShareDetail: async () => ({}),
    negotiate: async () => ({ apiVersion: '1.0' }),
    fetchCurrentPayouts: async () => ({}),
    fetchMinerDetail: async () => ({}),
    subscribeStream(onTip, _onErr, onRec) {
      subs.push(onTip);
      if (onRec) recs.push(onRec);
      return { unsubscribe() { const i = subs.indexOf(onTip); if (i >= 0) subs.splice(i, 1); } };
    },
    fireTip(ev) { for (const s of subs) s(ev); },
    fireReconnect() { for (const r of recs) r(); },
    ledgerCalls: () => calls,
  };
  if (o.recent) {
    const f = o.recent;
    t.fetchRecentBlocks = async () => { calls++; return f(); };
  }
  if (o.merged) {
    const f = o.merged;
    t.fetchRecentMergedBlocks = async () => f();
  }
  return t;
}

const CONTEXT = { myAddress: 'Xme', shareVersion: 36 };
const settle = async (): Promise<void> => {
  for (let i = 0; i < 4; i++) await new Promise((r) => setTimeout(r, 0));
};
const hashes = (es: readonly FoundBlockEntry[]): string[] => es.map((e) => e.hash);

// ── a block leaving the window still shows ────────────────────────

test('a found block stays in the strip after its share leaves the window', async () => {
  const B1 = H('5f1c');
  const S1 = 'c0ffee0000000001';
  let tipN = 0;
  const transport = makeTransport({
    window: () => ({
      shares: [sh(S1, { H: B1 }), sh('a000000000000002'), sh('a000000000000003')],
      blocks: [S1],
      window_size: 3,
    }),
    // Each tip brings three new shares: the block share is evicted.
    delta: () => {
      tipN++;
      return {
        shares: [0, 1, 2].map((i) => sh(`d${tipN}${i}`.padEnd(16, '0'))),
        tip: `d${tipN}0`.padEnd(16, '0'),
        window_size: 3,
        blocks: [],
      };
    },
    recent: () => [ltcRow(B1, 3_012_345, 1_700_000_000)],
  });
  const o = new RealtimeOrchestrator({
    transport, userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true,
    foundBlocksRefreshMs: 0,   // re-read the ledger on the tip
  });
  await o.start();
  assert.deepEqual(hashes(o.getState().foundBlocks), [B1]);
  assert.equal(o.getState().stats.primaryBlocks, 1, 'the block share is in the window');

  transport.fireTip({ hash: 'd100000000000000', height: 2 });
  await settle();
  const st = o.getState();
  assert.equal(transport.ledgerCalls(), 2, 'the ledger was read again after the window moved');
  assert.ok(!st.window.shares.some((s) => (s as { h: string }).h === S1), 'the block share left the window');
  assert.equal(st.stats.primaryBlocks, 0, 'the grid no longer marks it');
  assert.deepEqual(hashes(st.foundBlocks), [B1], 'the strip still lists the block');
  assert.equal(st.foundBlocks[0]!.height, 3_012_345);
  assert.equal(st.foundBlocks[0]!.status, 'confirmed');
  await o.stop();
});

test('a reload rebuilds the strip from the node only', async () => {
  const B1 = H('77'), D1 = H('88');
  const ledger = {
    window: () => ({ shares: [] }),
    recent: () => [ltcRow(B1, 100, 1_700_000_100)],
    merged: () => [dogeRow(D1, 200, 1_700_000_050)],
  };
  const first = new RealtimeOrchestrator({ transport: makeTransport(ledger), userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true });
  await first.start();
  const before = first.getState().foundBlocks;
  await first.stop();
  // A new page: same node, same strip.
  const second = new RealtimeOrchestrator({ transport: makeTransport(ledger), userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true });
  await second.start();
  assert.deepEqual(second.getState().foundBlocks, before);
  assert.deepEqual(hashes(before), [B1, D1]);
  await second.stop();
  // A node with an empty ledger: nothing is carried over.
  const third = new RealtimeOrchestrator({
    transport: makeTransport({ window: () => ({ shares: [] }), recent: () => [], merged: () => [] }),
    userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true,
  });
  await third.start();
  assert.deepEqual(third.getState().foundBlocks, []);
  await third.stop();
});

// ── DOGE + LTC both shown ─────────────────────────────────────────

test('LTC and merged DOGE finds are both listed, newest first', async () => {
  const L1 = H('1111'), L2 = H('2222'), D1 = H('d1d1'), D2 = H('d2d2');
  const transport = makeTransport({
    window: () => ({ shares: [] }),
    recent: () => [
      ltcRow(L2, 3_012_400, 1_700_003_000),
      ltcRow(L1, 3_012_345, 1_700_001_000),
    ],
    merged: () => [
      // A twin find: the same share solved L2 and D2.
      dogeRow(D2, 6_308_393, 1_700_003_000, { parent_hash: L2 }),
      dogeRow(D1, 6_308_100, 1_700_002_000, { verified: null }),
    ],
  });
  const seen: Array<readonly FoundBlockEntry[]> = [];
  const o = new RealtimeOrchestrator({
    transport, userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true,
    onFoundBlocks: (e) => seen.push(e),
  });
  await o.start();
  const fb = o.getState().foundBlocks;
  assert.equal(fb.length, 4);
  assert.deepEqual(fb.map((e) => `${e.chain} ${e.height} ${e.kind} ${e.status}`), [
    'LTC 3012400 parent confirmed',
    'DOGE 6308393 merged confirmed',
    'DOGE 6308100 merged pending',
    'LTC 3012345 parent confirmed',
  ]);
  assert.deepEqual(new Set(hashes(fb)), new Set([L1, L2, D1, D2]));
  assert.equal(fb.find((e) => e.hash === D2)!.explorerUrl, DOGE_EXPLORER + D2);
  assert.equal(fb.find((e) => e.hash === L1)!.explorerUrl, LTC_EXPLORER + L1);
  assert.equal(seen.length, 1);
  await o.stop();
});

test('strip model: several merged blocks with no share each keep their entry', () => {
  const rows = parseMergedBlocks([
    dogeRow(H('e1'), 10, 1_700_000_010),
    dogeRow(H('e2'), 11, 1_700_000_020),
    dogeRow(H('e3'), 12, 1_700_000_030),
  ])!;
  const parent = parseFoundBlocks([ltcRow(H('f1'), 5, 1_700_000_000, { share: null })])!;
  const strip = buildFoundBlockStrip([parent, rows]);
  assert.deepEqual(hashes(strip), [H('e3'), H('e2'), H('e1'), H('f1')]);
});

// ── status update pending -> confirmed ────────────────────────────

test('a status change pending -> confirmed updates the entry in place', async () => {
  const L1 = H('a1'), D1 = H('b1'), D2 = H('b2');
  let settled = false;
  const transport = makeTransport({
    window: () => ({ shares: [sh('0000000000000001')] }),
    delta: () => ({ shares: [sh('0000000000000002')], tip: '0000000000000002' }),
    recent: () => [ltcRow(L1, 500, 1_700_000_500, { status: settled ? 'confirmed' : 'pending', verified: settled })],
    merged: () => [
      dogeRow(D1, 900, 1_700_000_400, { verified: settled ? true : null }),
      dogeRow(D2, 899, 1_700_000_300, { verified: true }),
    ],
  });
  const seen: Array<readonly FoundBlockEntry[]> = [];
  const o = new RealtimeOrchestrator({
    transport, userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true,
    foundBlocksRefreshMs: 0,   // re-read on every tip
    onFoundBlocks: (e) => seen.push(e),
  });
  await o.start();
  assert.deepEqual(o.getState().foundBlocks.map((e) => e.status), ['pending', 'pending', 'confirmed']);

  settled = true;
  transport.fireTip({ hash: '0000000000000002', height: 2 });
  await settle();
  const fb = o.getState().foundBlocks;
  assert.deepEqual(hashes(fb), [L1, D1, D2], 'one entry per block, same order');
  assert.deepEqual(fb.map((e) => e.status), ['confirmed', 'confirmed', 'confirmed']);
  assert.equal(seen.length, 2, 'reported once per change');
  await o.stop();
});

test('tips re-read the ledger at most every foundBlocksRefreshMs, at once for a new block share', async () => {
  let n = 0;
  const transport = makeTransport({
    window: () => ({ shares: [sh('aaaa000000000000')], blocks: [] }),
    delta: () => {
      n++;
      const h = `${n}`.padStart(16, '0');
      // The third delta names a block share the window did not.
      return { shares: [sh(h)], tip: h, blocks: n === 3 ? [h] : [] };
    },
    recent: () => [],
  });
  const o = new RealtimeOrchestrator({ transport, userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true });
  await o.start();
  assert.equal(transport.ledgerCalls(), 1, 'start reads the ledger');
  for (const k of [1, 2]) {
    transport.fireTip({ hash: `${k}`.padStart(16, '0'), height: k });
    await settle();
  }
  assert.equal(transport.ledgerCalls(), 1, 'plain tips inside the refresh interval do not');
  transport.fireTip({ hash: '3'.padStart(16, '0'), height: 3 });
  await settle();
  assert.equal(transport.ledgerCalls(), 2, 'a new block share does');
  await o.stop();
});

test('a failed or non-list ledger response keeps the entries shown', async () => {
  const L1 = H('c1');
  let mode: 'ok' | 'fail' | 'object' = 'ok';
  const transport = makeTransport({
    window: () => ({ shares: [] }),
    recent: () => {
      if (mode === 'fail') throw { status: 503, message: 'HTTP 503' };
      return mode === 'object' ? { error: 'x' } : [ltcRow(L1, 1, 1_700_000_000)];
    },
  });
  const o = new RealtimeOrchestrator({ transport, userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true });
  await o.start();
  mode = 'fail';
  await o.refreshFoundBlocks();
  assert.deepEqual(hashes(o.getState().foundBlocks), [L1]);
  mode = 'object';
  await o.refreshFoundBlocks();
  assert.deepEqual(hashes(o.getState().foundBlocks), [L1]);
  await o.stop();
});

test('the ledger is read only when a strip is wanted', async () => {
  const transport = makeTransport({ window: () => ({ shares: [] }), recent: () => [ltcRow(H('f7'), 1, 1)] });
  const off = new RealtimeOrchestrator({ transport, userContext: CONTEXT, containerWidth: () => 800 });
  await off.start();
  await off.refreshFoundBlocks();
  assert.equal(transport.ledgerCalls(), 0, 'no foundBlocks, no onFoundBlocks: no requests');
  await off.stop();
  const on = new RealtimeOrchestrator({
    transport, userContext: CONTEXT, containerWidth: () => 800, onFoundBlocks: () => {},
  });
  await on.start();
  assert.equal(transport.ledgerCalls(), 1, 'onFoundBlocks turns it on');
  await on.stop();
});

test('no ledger ops on the transport: no strip, no error', async () => {
  const errors: unknown[] = [];
  const o = new RealtimeOrchestrator({
    transport: makeTransport({ window: () => ({ shares: [] }) }),
    userContext: CONTEXT, containerWidth: () => 800, foundBlocks: true, onError: (e) => errors.push(e),
  });
  await o.start();
  assert.deepEqual(o.getState().foundBlocks, []);
  assert.deepEqual(errors, []);
  await o.stop();
});

// ── malformed rows ────────────────────────────────────────────────

test('malformed ledger rows are ignored, the rest still show', () => {
  const good = ltcRow(H('9a'), 42, 1_700_000_000);
  const parent = parseFoundBlocks([
    null, 7, 'x', [], {},
    { hash: 'zz' },
    { hash: H('9b').slice(1) },                       // 63 hex
    { hash: H('9b') + '0' },                          // 65 hex
    ltcRow(H('9c'), Number.NaN, 1_700_000_000),
    ltcRow(H('9d'), -1, 1_700_000_000),
    ltcRow(H('9e'), 1.5, 1_700_000_000),
    { ...ltcRow(H('9f'), 1, 1_700_000_000), height: '12' },
    ltcRow(H('a0'), 1, Number.POSITIVE_INFINITY),
    { ...ltcRow(H('a1'), 1, 1_700_000_000), ts: '1700000000' },
    { ...ltcRow(H('a2'), 1, 1_700_000_000), chain: '<img src=x onerror=alert(1)>' },
    { ...ltcRow(H('a3'), 1, 1_700_000_000), chain: 42 },
    { ...ltcRow(H('a4'), 1, 1_700_000_000), status: 5 },
    good,
  ])!;
  assert.deepEqual(hashes(parent), [H('9a')]);
  assert.equal(parent[0]!.height, 42);

  const merged = parseMergedBlocks([
    undefined,
    { ...dogeRow(H('b0'), 1, 1), pow_hash: undefined },
    { ...dogeRow(H('b1'), 1, 1), verified: 'yes' },
    { ...dogeRow(H('b2'), 1, 1), symbol: 'DO GE' },
    { ...dogeRow(H('b3'), 1, 1), height: {} },
    dogeRow(H('B4'), 7, 1_700_000_000),             // upper-case hex is fine
  ])!;
  assert.deepEqual(hashes(merged), [H('b4')], 'the hash is lower-cased');

  assert.equal(parseFoundBlocks({ rows: [] }), null, 'a non-list is not a ledger');
  assert.equal(parseMergedBlocks(null), null);
});

test('unknown height/time read as unknown, not as malformed', () => {
  const [p] = parseFoundBlocks([{ hash: H('c7'), height: 0, ts: null, chain: 'LTC' }])!;
  assert.equal(p!.height, null);
  assert.equal(p!.ts, null);
  assert.equal(p!.status, 'pending');
  const [m] = parseMergedBlocks([{ pow_hash: H('c8'), height: 0, ts: 0 }], 'DOGE')!;
  assert.equal(m!.chain, 'DOGE', 'falls back to the given symbol');
  assert.equal(m!.status, 'pending');
});

// ── cap ───────────────────────────────────────────────────────────

test('the strip keeps the newest `cap` entries', () => {
  const rows = parseFoundBlocks(Array.from({ length: 30 }, (_, i) =>
    ltcRow(H((i + 16).toString(16)), 1000 + i, 1_700_000_000 + i)))!;
  const strip = buildFoundBlockStrip([rows]);
  assert.equal(strip.length, DEFAULT_FOUND_BLOCKS_CAP);
  assert.equal(strip[0]!.height, 1029);
  assert.equal(strip[strip.length - 1]!.height, 1029 - DEFAULT_FOUND_BLOCKS_CAP + 1);
  assert.equal(buildFoundBlockStrip([rows], 5).length, 5);
  assert.equal(buildFoundBlockStrip([rows], 0).length, DEFAULT_FOUND_BLOCKS_CAP);
  assert.equal(buildFoundBlockStrip([rows], Number.NaN).length, DEFAULT_FOUND_BLOCKS_CAP);
  const many = parseFoundBlocks(Array.from({ length: 300 }, (_, i) =>
    ltcRow(H((i + 256).toString(16)), 1 + i, 1_700_000_000 + i)))!;
  assert.equal(buildFoundBlockStrip([many], 10_000).length, MAX_FOUND_BLOCKS_CAP);
});

// ── DOM: text only, http(s) links only ────────────────────────────

class FakeEl {
  attrs = new Map<string, string>();
  children: FakeEl[] = [];
  private _text = '';
  constructor(public tag: string, public ownerDocument: FakeDoc) {}
  get firstChild(): FakeEl | null { return this.children[0] ?? null; }
  appendChild(c: FakeEl) { this.children.push(c); return c; }
  removeChild(c: FakeEl) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); return c; }
  setAttribute(n: string, v: string) { this.attrs.set(n, String(v)); }
  getAttribute(n: string) { return this.attrs.get(n) ?? null; }
  get textContent(): string { return this._text + this.children.map((c) => c.textContent).join(''); }
  set textContent(v: string) { this.children = []; this._text = v; }
  set innerHTML(_v: string) { throw new Error('innerHTML must not be used'); }
  set outerHTML(_v: string) { throw new Error('outerHTML must not be used'); }
  insertAdjacentHTML() { throw new Error('insertAdjacentHTML must not be used'); }
  find(cls: string): FakeEl | undefined {
    for (const c of this.children) {
      if ((c.getAttribute('class') ?? '').split(' ').includes(cls)) return c;
      const d = c.find(cls);
      if (d) return d;
    }
    return undefined;
  }
}
class FakeDoc {
  createElement(tag: string) { return new FakeEl(tag, this); }
}

test('render: one row per block hash, text and checked links only', () => {
  const doc = new FakeDoc();
  const box = doc.createElement('section');
  const nasty = '"><img src=x onerror=alert(1)>';
  const strip = buildFoundBlockStrip([
    parseFoundBlocks([
      ltcRow(H('d1'), 3_012_345, 1_700_000_300),
      ltcRow(H('d2'), 3_012_300, 1_700_000_200, { explorer_url: 'javascript:alert(1)//' }),
      ltcRow(H('d3'), 3_012_200, 1_700_000_100, { explorer_url: LTC_EXPLORER + nasty, status: 'orphaned' }),
    ]),
    parseMergedBlocks([dogeRow(H('d4'), 6_308_393, 1_700_000_250, { verified: null })]),
  ]);
  renderFoundBlockStrip(box as unknown as HTMLElement, strip);
  assert.equal(box.children.length, 4);
  assert.deepEqual(box.children.map((r) => r.getAttribute('data-block-hash')),
    [H('d1'), H('d4'), H('d2'), H('d3')]);

  const [r1, r4, r2, r3] = box.children as [FakeEl, FakeEl, FakeEl, FakeEl];
  const a1 = r1.find('c2p-fb-hash')!;
  assert.equal(a1.tag, 'a');
  assert.equal(a1.getAttribute('href'), LTC_EXPLORER + H('d1'));
  assert.equal(a1.getAttribute('rel'), 'noopener noreferrer');
  assert.equal(a1.getAttribute('target'), '_blank');
  assert.equal(a1.textContent, '…' + H('d1').slice(-12));
  assert.equal(r1.find('c2p-fb-height')!.textContent, '#3,012,345');
  assert.equal(r1.find('c2p-fb-chain')!.textContent, 'LTC');
  assert.equal(r1.find('c2p-fb-status')!.textContent, '✓ confirmed');

  assert.equal(r4.find('c2p-fb-chain')!.textContent, 'DOGE');
  assert.equal(r4.find('c2p-fb-height')!.textContent, '#6,308,393');
  assert.equal(r4.find('c2p-fb-status')!.textContent, '⏳ pending');
  assert.ok((r4.getAttribute('class') ?? '').includes('c2p-found-merged'));

  for (const r of [r2, r3]) {
    const h = r.find('c2p-fb-hash')!;
    assert.equal(h.tag, 'span', 'no link for a non-http(s) or unsafe URL');
    assert.equal(h.getAttribute('href'), null);
  }
  assert.equal(r3.find('c2p-fb-status')!.textContent, '✗ orphaned');

  // Re-render replaces the rows; empty shows the empty text.
  renderFoundBlockStrip(box as unknown as HTMLElement, strip.slice(0, 1));
  assert.equal(box.children.length, 1);
  renderFoundBlockStrip(box as unknown as HTMLElement, []);
  assert.equal(box.textContent, 'No blocks found yet');
});

// ── block detail: tx count, value, confirmations ───────────────────

/** The detail texts of a rendered row. */
function detailOf(e: FoundBlockEntry): { txs: string; value: string; conf: string } {
  const box = new FakeDoc().createElement('section');
  renderFoundBlockStrip(box as unknown as HTMLElement, [e]);
  const row = box.children[0]!;
  return {
    txs: row.find('c2p-fb-txs')!.textContent,
    value: row.find('c2p-fb-value')!.textContent,
    conf: row.find('c2p-fb-conf')!.textContent,
  };
}

test('detail: tx count, value and confirmations shown as the node serves them', () => {
  const [e] = parseFoundBlocks([ltcRow(H('ad1'), 3_012_345, 1_700_000_000, {
    tx_count: 1234, block_reward: 6.25184432, subsidy: 625184432, confirmations: 12,
  })])!;
  assert.equal(e!.txCount, 1234);
  assert.equal(e!.value, 6.25184432, 'block_reward, in coins');
  assert.equal(e!.confirmations, 12);
  assert.deepEqual(detailOf(e!), { txs: '1,234 tx', value: '6.25184432 LTC', conf: '≥12 conf' });
  // The node's own 0 (pending) is a value, not a missing field.
  const [p] = parseFoundBlocks([ltcRow(H('ad2'), 3_012_346, 1_700_000_100, {
    status: 'pending', tx_count: 1, block_reward: 0, confirmations: 0,
  })])!;
  assert.deepEqual(detailOf(p!), { txs: '1 tx', value: '0 LTC', conf: '0 conf' });
});

test('detail: a field the node does not send shows as "—", never a guess', () => {
  // A peer-found row before its body was seen: tx_count null, no reward,
  // no confirmations field -- on a confirmed block with a known height.
  const row: Record<string, unknown> = ltcRow(H('ae1'), 3_012_345, 1_700_000_000, {
    tx_count: null, block_reward: null, subsidy: 625184432, status: 'confirmed',
  });
  delete row.confirmations;
  const [e] = parseFoundBlocks([row])!;
  assert.equal(e!.txCount, null);
  assert.equal(e!.value, null, 'subsidy is not read as the value');
  assert.equal(e!.confirmations, null, 'not derived from status or height');
  assert.deepEqual(detailOf(e!), {
    txs: `${UNKNOWN_FIELD} tx`, value: `${UNKNOWN_FIELD} LTC`, conf: `${UNKNOWN_FIELD} conf`,
  });
  // Absent keys read the same as null.
  const bare: Record<string, unknown> = { hash: H('ae2'), height: 5, ts: 1_700_000_000, chain: 'LTC' };
  assert.deepEqual(detailOf(parseFoundBlocks([bare])![0]!), {
    txs: `${UNKNOWN_FIELD} tx`, value: `${UNKNOWN_FIELD} LTC`, conf: `${UNKNOWN_FIELD} conf`,
  });
});

test('detail: a merged entry shows what /recent_merged_blocks serves, "—" where it sends none', () => {
  // The finder's own DOGE block: the ledger's three values.
  const [own] = parseMergedBlocks([dogeRow(H('af1'), 6_308_393, 1_700_000_000, {
    verified: true, tx_count: 37, block_reward: 10001.17205332, confirmations: 12,
  })])!;
  assert.equal(own!.txCount, 37);
  assert.equal(own!.value, 10001.17205332);
  assert.equal(own!.confirmations, 12);
  assert.deepEqual(detailOf(own!), { txs: '37 tx', value: '10,001.17205332 DOGE', conf: '≥12 conf' });
  // A peer-learned DOGE block: the coinbase value only.
  const [peer] = parseMergedBlocks([dogeRow(H('af2'), 6_308_394, 1_700_000_060, {
    verified: true, tx_count: null, block_reward: 10000, confirmations: null,
  })])!;
  assert.equal(peer!.confirmations, null, 'verified:true is not a confirmation count');
  assert.deepEqual(detailOf(peer!), { txs: `${UNKNOWN_FIELD} tx`, value: '10,000 DOGE', conf: `${UNKNOWN_FIELD} conf` });
  // A node that does not serve them at all.
  const [old] = parseMergedBlocks([dogeRow(H('af3'), 6_308_395, 1_700_000_120, { verified: true })])!;
  assert.deepEqual(detailOf(old!), {
    txs: `${UNKNOWN_FIELD} tx`, value: `${UNKNOWN_FIELD} DOGE`, conf: `${UNKNOWN_FIELD} conf`,
  });
  // A malformed field drops the merged row too.
  assert.deepEqual(parseMergedBlocks([
    dogeRow(H('af4'), 1, 1, { tx_count: -1 }),
    dogeRow(H('af5'), 1, 1, { block_reward: '1' }),
    dogeRow(H('af6'), 1, 1, { confirmations: 1.5 }),
  ]), []);
});

test('detail: a malformed tx_count, block_reward or confirmations drops the row', () => {
  const bad = [
    { tx_count: -1 }, { tx_count: 1.5 }, { tx_count: '57' },
    { block_reward: -1 }, { block_reward: '6.25' }, { block_reward: Number.POSITIVE_INFINITY },
    { confirmations: -1 }, { confirmations: 2.5 }, { confirmations: '6' },
  ].map((over, i) => ltcRow(H((0xb00 + i).toString(16)), 10 + i, 1_700_000_000 + i, over));
  const good = ltcRow(H('bff'), 99, 1_700_000_099, { tx_count: 3, block_reward: 6.25, confirmations: 7 });
  assert.deepEqual(hashes(parseFoundBlocks([...bad, good])!), [H('bff')]);
});

test('detail: a new confirmation count from the node re-renders the strip', async () => {
  const L1 = H('c0f');
  let confs = 3;
  const transport = makeTransport({
    window: () => ({ shares: [sh('0000000000000001')] }),
    delta: () => ({ shares: [sh('0000000000000002')], tip: '0000000000000002' }),
    recent: () => [ltcRow(L1, 700, 1_700_000_700, { confirmations: confs, tx_count: 9, block_reward: 6.5 })],
  });
  const box = new FakeDoc().createElement('section');
  const o = new RealtimeOrchestrator({
    transport, userContext: CONTEXT, containerWidth: () => 800, foundBlocksRefreshMs: 0,
    onFoundBlocks: (e) => renderFoundBlockStrip(box as unknown as HTMLElement, e),
  });
  await o.start();
  assert.equal(box.children[0]!.find('c2p-fb-conf')!.textContent, '≥3 conf');
  confs = 6;   // same status, more confirmations
  transport.fireTip({ hash: '0000000000000002', height: 2 });
  await settle();
  assert.equal(o.getState().foundBlocks[0]!.confirmations, 6);
  assert.equal(box.children[0]!.find('c2p-fb-conf')!.textContent, '≥6 conf');
  await o.stop();
});

test('safeBlockExplorerUrl: http(s) without markup characters only', () => {
  assert.equal(safeBlockExplorerUrl(' https://x.example/b/00ab '), 'https://x.example/b/00ab');
  assert.equal(safeBlockExplorerUrl('http://x.example/b'), 'http://x.example/b');
  assert.equal(safeBlockExplorerUrl('HTTPS://X.EXAMPLE/b'), 'HTTPS://X.EXAMPLE/b', 'the scheme in any case');
  assert.equal(safeBlockExplorerUrl('https://x.example/a\\b'), null, 'no backslash');
  for (const bad of ['javascript:alert(1)', 'data:text/html,<b>', 'https://x/"><b>', 'https://x/a b',
    "https://x/'", '//x.example/b', 'ftp://x/b', 42, null, undefined]) {
    assert.equal(safeBlockExplorerUrl(bad), null, String(bad));
  }
});

test('createRealtime renders the strip into foundBlocksContainer', async () => {
  const g = globalThis as unknown as Record<string, unknown>;
  const prevWindow = g.window;
  g.window = {
    devicePixelRatio: 1,
    requestAnimationFrame: () => 1,
    cancelAnimationFrame() {},
    addEventListener() {},
    removeEventListener() {},
  };
  try {
    const noop = (): void => {};
    const ctx = {
      fillStyle: '', strokeStyle: '', lineWidth: 1, font: '', textAlign: '', textBaseline: '',
      setTransform: noop, fillRect: noop, strokeRect: noop, fillText: noop, beginPath: noop,
      moveTo: noop, lineTo: noop, stroke: noop, closePath: noop, fill: noop,
    };
    const canvas = { style: {}, parentElement: null, width: 0, height: 0, getContext: () => ctx };
    const box = new FakeDoc().createElement('section');
    const rt = createRealtime({
      canvas: canvas as unknown as HTMLCanvasElement,
      foundBlocksContainer: box as unknown as HTMLElement,
      transport: makeTransport({
        window: () => ({ shares: [] }),
        recent: () => [ltcRow(H('e9'), 77, 1_700_000_000)],
        merged: () => [],
      }),
      userContext: CONTEXT,
      containerWidth: () => 800,
    });
    await rt.start();
    assert.equal(box.children.length, 1);
    assert.equal(box.children[0]!.getAttribute('data-block-hash'), H('e9'));
    assert.deepEqual(hashes(rt.getState().foundBlocks), [H('e9')]);
    await rt.stop();
  } finally {
    g.window = prevWindow;
  }
});

// ── transport ─────────────────────────────────────────────────────

test('HttpTransport reads /recent_blocks and /recent_merged_blocks; middleware passes them on', async () => {
  const g = globalThis as unknown as { fetch: unknown };
  const prev = g.fetch;
  const urls: string[] = [];
  g.fetch = async (u: string) => {
    urls.push(u);
    return { ok: true, status: 200, statusText: 'OK', headers: { get: () => null }, json: async () => [] };
  };
  try {
    const t = createHttpTransport({ baseUrl: '..' });
    assert.deepEqual(await t.fetchRecentBlocks!(), []);
    assert.deepEqual(await t.fetchRecentMergedBlocks!(), []);
    const wrapped = applyMiddleware(t, []);
    await wrapped.fetchRecentBlocks!();
    await wrapped.fetchRecentMergedBlocks!();
    assert.deepEqual(urls, ['../recent_blocks', '../recent_merged_blocks', '../recent_blocks', '../recent_merged_blocks']);
    // A transport without the ops keeps none after wrapping.
    const bare = applyMiddleware(makeTransport({ window: () => ({ shares: [] }) }), []);
    assert.equal(bare.fetchRecentBlocks, undefined);
    assert.equal(bare.fetchRecentMergedBlocks, undefined);
  } finally {
    g.fetch = prev;
  }
});

// ── one test per rule ───────────────────────────────────────────────

/** An orchestrator with a hand-driven clock. */
function clocked(transport: MockTransport, extra: Record<string, unknown> = {}) {
  let t = 1_000_000;
  const seen: Array<readonly FoundBlockEntry[]> = [];
  const o = new RealtimeOrchestrator({
    transport, userContext: CONTEXT, containerWidth: () => 800,
    now: () => t, onFoundBlocks: (e) => seen.push(e), ...extra,
  });
  return { o, seen, advance: (ms: number) => { t += ms; } };
}

test('rule: a settled status wins over pending for the same block, in either order', () => {
  const pending = parseFoundBlocks([ltcRow(H('e01'), 1, 1, { status: 'pending' })])!;
  const confirmed = parseFoundBlocks([ltcRow(H('e01'), 1, 1, { status: 'confirmed' })])!;
  assert.equal(buildFoundBlockStrip([confirmed, pending])[0]!.status, 'confirmed');
  assert.equal(buildFoundBlockStrip([pending, confirmed])[0]!.status, 'confirmed');
});

test('rule: the same block hash in both lists is one entry', () => {
  const parent = parseFoundBlocks([ltcRow(H('e02'), 7, 1_700_000_000)])!;
  const merged = parseMergedBlocks([dogeRow(H('e02'), 7, 1_700_000_000)])!;
  assert.deepEqual(hashes(buildFoundBlockStrip([parent, merged])), [H('e02')]);
});

test('rule: parent status values -- stale stays stale, an unknown string is pending', () => {
  const [stale, odd, orphan] = parseFoundBlocks([
    ltcRow(H('e03'), 1, 3, { status: 'stale' }),
    ltcRow(H('e04'), 1, 2, { status: 'weird' }),
    ltcRow(H('e05'), 1, 1, { status: 'orphaned' }),
  ])!;
  assert.equal(stale!.status, 'stale');
  assert.equal(odd!.status, 'pending');
  assert.equal(orphan!.status, 'orphaned');
});

test('rule: a merged row reads the ledger status before verified', () => {
  const rows = parseMergedBlocks([
    dogeRow(H('e10'), 1, 6, { status: 'orphaned', verified: true }),   // the ledger says orphaned
    dogeRow(H('e11'), 1, 5, { status: 'pending', verified: true }),    // own find, not yet checked
    dogeRow(H('e12'), 1, 4, { status: 'stale', verified: null }),
    dogeRow(H('e13'), 1, 3, { status: null, verified: true }),         // manager-only
    dogeRow(H('e14'), 1, 2, { verified: false }),                      // no status served
    dogeRow(H('e15'), 1, 1, { verified: null }),
    dogeRow(H('e16'), 1, 1, { status: 5 }),                            // malformed: dropped
  ])!;
  assert.deepEqual(rows.map((e) => `${e.hash.slice(0, 3)} ${e.status}`), [
    'e10 orphaned', 'e11 pending', 'e12 stale', 'e13 confirmed', 'e14 orphaned', 'e15 pending',
  ]);
});

test('rule: every rendered field is in the change check', () => {
  const [base] = parseFoundBlocks([ltcRow(H('e20'), 9, 9, {
    tx_count: 3, block_reward: 6.25, confirmations: 7, coinbase_txid: H('cb1'),
  })])!;
  const b = base!;
  assert.ok(sameFoundBlockStrip([b], [{ ...b }]));
  for (const change of [
    { txCount: 4 }, { value: 6.5 }, { confirmations: 8 }, { coinbaseTxid: H('cb2') },
    { status: 'pending' as const }, { height: 10 }, { explorerUrl: null },
  ]) {
    assert.ok(!sameFoundBlockStrip([b], [{ ...b, ...change }]), JSON.stringify(change));
  }
});

test('rule: an empty first ledger is reported once, so the host can show "none"', async () => {
  const transport = makeTransport({ window: () => ({ shares: [] }), recent: () => [], merged: () => [] });
  const { o, seen } = clocked(transport);
  await o.start();
  assert.deepEqual(seen, [[]]);
  await o.refreshFoundBlocks();
  assert.equal(seen.length, 1, 'an unchanged empty ledger is not reported again');
  await o.stop();
});

test('rule: refresh() re-reads the ledger', async () => {
  const transport = makeTransport({ window: () => ({ shares: [] }), recent: () => [] });
  const { o } = clocked(transport);
  await o.start();
  await o.refresh();
  assert.equal(transport.ledgerCalls(), 2);
  await o.stop();
});

test('rule: a delta naming a new merged block share reads the ledger at once', async () => {
  const transport = makeTransport({
    window: () => ({ shares: [sh('aaaa000000000000')], doge_blocks: [] }),
    delta: () => ({ shares: [sh('bbbb000000000000')], tip: 'bbbb000000000000', doge_blocks: ['bbbb000000000000'] }),
    recent: () => [],
  });
  const { o } = clocked(transport);
  await o.start();
  transport.fireTip({ hash: 'bbbb000000000000', height: 2 });
  await settle();
  assert.equal(transport.ledgerCalls(), 2, 'doge_blocks named a new share');
  await o.stop();
});

test('rule: a reconnect reads the ledger, at most once per 5 s', async () => {
  const transport = makeTransport({ window: () => ({ shares: [] }), recent: () => [] });
  const { o, advance } = clocked(transport);
  await o.start();
  transport.fireReconnect();
  await settle();
  assert.equal(transport.ledgerCalls(), 1, 'the start read is less than 5 s old');
  advance(FOUND_BLOCKS_RECONNECT_GAP_MS);
  transport.fireReconnect();
  await settle();
  assert.equal(transport.ledgerCalls(), 2);
  advance(1_000);
  transport.fireReconnect();
  transport.fireReconnect();
  await settle();
  assert.equal(transport.ledgerCalls(), 2, 'a reconnect storm reads nothing more');
  await o.stop();
});

test('rule: a read asked for during a read runs once more after it', async () => {
  let release: () => void = () => {};
  let rows: unknown[] = [];
  let n = 0;
  const transport = makeTransport({ window: () => ({ shares: [] }) });
  transport.fetchRecentBlocks = async () => {
    n++;
    if (n === 2) await new Promise<void>((r) => { release = r; });
    return rows;
  };
  const { o } = clocked(transport);
  await o.start();                                     // read 1
  const first = o.refreshFoundBlocks();                // read 2, held
  rows = [ltcRow(H('e30'), 1, 1)];                     // the block lands meanwhile
  const second = o.refreshFoundBlocks();               // asked during read 2
  release();
  await first; await second; await settle();
  assert.equal(n, 3, 'one more read after the one in flight');
  assert.deepEqual(hashes(o.getState().foundBlocks), [H('e30')]);
  await o.stop();
});

test('rule: a timer re-reads the ledger with no tips (a stalled chain still updates)', async () => {
  let status = 'pending';
  const transport = makeTransport({
    window: () => ({ shares: [] }),
    recent: () => [ltcRow(H('e40'), 1, 1, { status })],
  });
  const o = new RealtimeOrchestrator({
    transport, userContext: CONTEXT, containerWidth: () => 800,
    foundBlocks: true, foundBlocksRefreshMs: 20,
  });
  await o.start();
  status = 'confirmed';
  await new Promise((r) => setTimeout(r, 120));
  assert.ok(transport.ledgerCalls() >= 2, `reads: ${transport.ledgerCalls()}`);
  assert.equal(o.getState().foundBlocks[0]!.status, 'confirmed');
  await o.stop();
  const after = transport.ledgerCalls();
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(transport.ledgerCalls(), after, 'stop() ends the timer');
});

test('rule: a parent row naming no chain is kept, under the node symbol or "?"', async () => {
  const row = { ...ltcRow(H('e50'), 1, 1), chain: '' };
  const transport = makeTransport({ window: () => ({ shares: [] }), recent: () => [row] });
  const { o } = clocked(transport, { foundBlocksChain: 'LTC' });
  await o.start();
  assert.equal(o.getState().foundBlocks[0]!.chain, 'LTC');
  await o.stop();
  assert.equal(parseFoundBlocks([row])![0]!.chain, UNKNOWN_CHAIN);
  assert.equal(parseFoundBlocks([{ ...row, chain: undefined }])![0]!.chain, UNKNOWN_CHAIN);
});

test('rule: confirmations show as a floor ("≥N") on a confirmed block only', () => {
  const [c, p, x] = parseFoundBlocks([
    ltcRow(H('e60'), 1, 3, { status: 'confirmed', confirmations: 6 }),
    ltcRow(H('e61'), 1, 2, { status: 'pending', confirmations: 0 }),
    ltcRow(H('e62'), 1, 1, { status: 'orphaned', confirmations: 0 }),
  ])!;
  assert.equal(detailOf(c!).conf, '≥6 conf');
  assert.equal(detailOf(p!).conf, '0 conf');
  assert.equal(detailOf(x!).conf, '0 conf');
});

test('rule: the coinbase txid shows on LTC and DOGE rows, linked through the tx explorer', () => {
  const ltcTx = H('cb10'), dogeTx = H('cb20');
  const strip = buildFoundBlockStrip([
    parseFoundBlocks([ltcRow(H('e70'), 1, 3, { coinbase_txid: ltcTx.toUpperCase() })]),
    parseMergedBlocks([
      dogeRow(H('e71'), 1, 2, { coinbase_txid: dogeTx }),
      dogeRow(H('e72'), 1, 1, { coinbase_txid: null }),
    ]),
  ]);
  const tx = {
    LTC: 'https://blockchair.com/litecoin/transaction/',
    DOGE: 'javascript:alert(1)//',               // not http(s): no link
  };
  const box = new FakeDoc().createElement('section');
  renderFoundBlockStrip(box as unknown as HTMLElement, strip, { txExplorer: tx });
  const [l, d, n] = box.children.map((r) => r.find('c2p-fb-cb')!) as [FakeEl, FakeEl, FakeEl];
  assert.equal(l.tag, 'a');
  assert.equal(l.getAttribute('href'), tx.LTC + ltcTx, 'the txid lower-cased');
  assert.equal(l.getAttribute('target'), '_blank');
  assert.equal(l.getAttribute('rel'), 'noopener noreferrer');
  assert.equal(l.textContent, `cb …${ltcTx.slice(-8)}`);
  assert.equal(d.tag, 'span', 'an unsafe prefix gives no link');
  assert.equal(d.textContent, `cb …${dogeTx.slice(-8)}`);
  assert.equal(d.getAttribute('title'), `Coinbase transaction ${dogeTx}`);
  assert.equal(n.textContent, `cb ${UNKNOWN_FIELD}`);
  // No explorer map: short text only.
  renderFoundBlockStrip(box as unknown as HTMLElement, strip);
  assert.equal(box.children[0]!.find('c2p-fb-cb')!.tag, 'span');
  // A malformed coinbase_txid drops the row.
  assert.deepEqual(parseFoundBlocks([ltcRow(H('e73'), 1, 1, { coinbase_txid: 'xyz' })]), []);
  assert.deepEqual(parseMergedBlocks([dogeRow(H('e74'), 1, 1, { coinbase_txid: 7 })]), []);
});

// ── low findings on #2640 ─────────────────────────────────────────

test('a time past JS Date range is malformed, and the strip still renders the rest', () => {
  // 1e15 is a microsecond stamp sent as seconds; new Date(1e18) is invalid.
  assert.equal(parseFoundBlocks([ltcRow(H('f1'), 5, 1e15)])!.length, 0, 'row dropped');
  assert.equal(parseMergedBlocks([dogeRow(H('f2'), 5, 1e13)])!.length, 0, 'merged row dropped');
  assert.equal(parseFoundBlocks([ltcRow(H('f3'), 5, 8.64e12)])!.length, 1, 'the last valid second is kept');
  const doc = new FakeDoc();
  const box = doc.createElement('section');
  const strip = buildFoundBlockStrip([
    parseFoundBlocks([ltcRow(H('f4'), 6, 1_700_000_000), ltcRow(H('f5'), 5, 1e13)]),
  ]);
  assert.doesNotThrow(() => renderFoundBlockStrip(box as unknown as HTMLElement, strip));
  assert.equal(box.children.length, 1);
});

test('a null or empty first field falls back to the alternative field', () => {
  const [m1] = parseMergedBlocks([dogeRow(H('f6'), 7, 1, { symbol: null, network: 'DOGE' })])!;
  assert.equal(m1!.chain, 'DOGE');
  const [m2] = parseMergedBlocks([dogeRow(H('f7'), 7, 1, { symbol: '', network: 'DOGE' })])!;
  assert.equal(m2!.chain, 'DOGE');
  const [p1] = parseFoundBlocks([ltcRow(H('f8'), 123, 1, { height: null })])!;
  assert.equal(p1!.height, 123);
});

test('render: a non-finite hashChars falls back to the 12-character tail', () => {
  const doc = new FakeDoc();
  const box = doc.createElement('section');
  const strip = buildFoundBlockStrip([parseFoundBlocks([ltcRow(H('f9'), 1, 1)])]);
  renderFoundBlockStrip(box as unknown as HTMLElement, strip, { hashChars: Number.NaN });
  const shown = (box.children[0] as FakeEl).find('c2p-fb-hash')!.textContent;
  assert.equal(shown, '…' + H('f9').slice(-12));
});

test('stop() during start() leaves no ledger timer and no stream running', async () => {
  let release: () => void = () => {};
  const transport = makeTransport({ window: () => ({ shares: [] }) });
  transport.fetchRecentBlocks = async () => { await new Promise<void>((r) => { release = r; }); return []; };
  let subscribed = 0;
  const sub = transport.subscribeStream.bind(transport);
  transport.subscribeStream = (a, b, c) => { subscribed++; return sub(a, b, c); };
  const realSet = globalThis.setInterval;
  const realClear = globalThis.clearInterval;
  const live = new Set<unknown>();
  globalThis.setInterval = ((fn: () => void, ms?: number) => {
    const t = realSet(fn, ms); live.add(t); return t;
  }) as typeof setInterval;
  globalThis.clearInterval = ((t: Parameters<typeof clearInterval>[0]) => {
    live.delete(t); realClear(t);
  }) as typeof clearInterval;
  try {
    const o = new RealtimeOrchestrator({
      transport, userContext: CONTEXT, containerWidth: () => 800,
      foundBlocks: true, foundBlocksRefreshMs: 20,
    });
    const started = o.start();
    await settle();
    await o.stop();
    release();
    await started;
    await settle();
    assert.equal(live.size, 0, 'no ledger timer after stop()');
    assert.equal(subscribed, 0, 'no stream subscription after stop()');
    for (const t of live) realClear(t as Parameters<typeof clearInterval>[0]);
  } finally {
    globalThis.setInterval = realSet;
    globalThis.clearInterval = realClear;
  }
});
