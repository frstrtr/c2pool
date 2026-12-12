// PPLNS View version badges on a DASH node follow the share version the
// node reports (/pplns/current miners[].version), not a fixed V16: V36 on
// the v36 network, V16 on the p2pool-dash network. LTC-family badges are
// unchanged.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { parseSnapshot } from '../../src/pplns/parse.js';
import {
  DASH_COIN_PPLNS_DESCRIPTOR,
  LTC_COIN_PPLNS_DESCRIPTOR,
  coinForSnapshot,
  descriptorForCoin,
  liveVersionBadges,
  reportedShareVersion,
} from '../../src/pplns/classify.js';
import { minerVersionKey } from '../../src/pplns/toolbar.js';
import type { CoinPplnsDescriptor, PplnsMiner } from '../../src/pplns/types.js';

// /pplns/current of a DASH node on the v36 network.
const DASH_V36 = {
  tip: '00000000000a1b2c',
  window_size: 4320,
  coin: 'DASH',
  computed_at: 1765300000,
  schema_version: '1.0',
  total_primary: 1.7712,
  merged_chains: [],
  merged_totals: {},
  miners: [
    { address: 'XpESxaUmonkq8RaLLp46Brx2K39ggQe226', amount: 1.7535, pct: 0.99,
      shares_in_window: 2310, version: 36, desired_version: 36,
      last_share_at: 1765299990, merged: [] },
    { address: 'Xs2ScUkNQJpMcbfzFybp6LUGzzqyXyHy3s', amount: 0.0177, pct: 0.01,
      shares_in_window: 2, version: 36, desired_version: 36, merged: [] },
  ],
};

// /pplns/current of a DASH node on the p2pool-dash (v16) network.
const DASH_V16 = {
  ...DASH_V36,
  miners: [
    { address: 'XpESxaUmonkq8RaLLp46Brx2K39ggQe226', amount: 1.0, pct: 0.5,
      version: 16, desired_version: 16, merged: [] },
    { address: 'Xs2ScUkNQJpMcbfzFybp6LUGzzqyXyHy3s', amount: 1.0, pct: 0.5,
      version: 15, desired_version: 16, merged: [] },
  ],
};

// /pplns/current of an LTC node mid V35 -> V36.
const LTC = {
  tip: '00000000000d4e5f',
  window_size: 8640,
  coin: 'LTC',
  schema_version: '1.0',
  miners: [
    { address: 'ltc1qexampleaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', amount: 2, pct: 0.5,
      version: 36, desired_version: 36, merged: [] },
    { address: 'LexampleBBBBBBBBBBBBBBBBBBBBBBBBBB', amount: 2, pct: 0.5,
      version: 35, desired_version: 36, merged: [] },
  ],
};

function labelOf(coin: CoinPplnsDescriptor, miner: PplnsMiner): string | undefined {
  return coin.versionBadges.palette[minerVersionKey(miner, coin)]?.label;
}

test('DASH v36 node: every miner badge reads V36', () => {
  const snap = parseSnapshot(DASH_V36);
  assert.equal(reportedShareVersion(snap), 36);
  const coin = coinForSnapshot(descriptorForCoin('DASH'), snap);
  for (const m of snap.miners) {
    assert.equal(labelOf(coin, m), 'V36', m.address);
    assert.notEqual(labelOf(coin, m), 'V16');
  }
});

test('DASH v16 network: V16 current, older versions read below it', () => {
  const snap = parseSnapshot(DASH_V16);
  assert.equal(reportedShareVersion(snap), 16);
  const coin = coinForSnapshot(DASH_COIN_PPLNS_DESCRIPTOR, snap);
  const [a, b] = snap.miners;
  assert.equal(labelOf(coin, a!), 'V16');
  assert.equal(labelOf(coin, b!), 'BELOW V16');
});

test('DASH snapshot without versions keeps the default descriptor', () => {
  const snap = parseSnapshot({ miners: [{ address: 'Xa', amount: 1, merged: [] }] });
  assert.equal(reportedShareVersion(snap), undefined);
  assert.equal(coinForSnapshot(DASH_COIN_PPLNS_DESCRIPTOR, snap), DASH_COIN_PPLNS_DESCRIPTOR);
  assert.equal(reportedShareVersion(null), undefined);
});

test('liveVersionBadges: keys do not depend on the live version', () => {
  assert.deepEqual(Object.keys(liveVersionBadges(36).palette),
                   Object.keys(liveVersionBadges(16).palette));
  assert.equal(liveVersionBadges(36).classify({ version: 36 }), 'current');
  assert.equal(liveVersionBadges(36).classify({ version: 16 }), 'stale');
  assert.equal(liveVersionBadges(36).classify({}), 'unknown');
});

test('LTC descriptor is never relabelled by a snapshot', () => {
  const snap = parseSnapshot(LTC);
  const coin = coinForSnapshot(LTC_COIN_PPLNS_DESCRIPTOR, snap);
  assert.equal(coin, LTC_COIN_PPLNS_DESCRIPTOR);
  const [a, b] = snap.miners;
  assert.equal(labelOf(coin, a!), 'V36');
  assert.equal(labelOf(coin, b!), 'V35→V36');
});

// The controller (src/pplns/index.ts) needs a DOM, so its wiring is pinned in
// the source: every fetched snapshot re-derives the descriptor the toolbar,
// tiles and drill-down render with.
test('controller renders each snapshot with coinForSnapshot (source pin)', () => {
  const src = readFileSync(new URL('../../src/pplns/index.ts', import.meta.url), 'utf8');
  assert.match(src, /const baseCoin: CoinPplnsDescriptor = options\.coin;/);
  assert.match(src, /let coin: CoinPplnsDescriptor = baseCoin;/);
  assert.match(src,
    /const snapshot = parseSnapshot\(raw\);\s*state\.snapshot = snapshot;\s*coin = coinForSnapshot\(baseCoin, snapshot\);/);
  const consumers = src.match(/^\s+coin,$/gm) ?? [];
  assert.ok(consumers.length >= 3, `toolbar, render and drill-down take coin (${consumers.length})`);
});
