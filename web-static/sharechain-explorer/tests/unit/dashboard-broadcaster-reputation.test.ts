// The coin peer tables' reputation columns (#2602): Score, Source, Sent,
// Success %, from the optional /broadcaster_status and
// /merged_broadcaster_status peer fields. A field the lane does not report
// is "–", never a 0 that was not measured; the configured local daemon
// shows PROTECTED with no score. Runs broadcasterReputationCells extracted
// from dashboard.html itself.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../../../dashboard.html', import.meta.url), 'utf8');

function cells(peer: Record<string, unknown>): string[] {
  const start = html.indexOf('function broadcasterReputationCells(p) {');
  assert.ok(start >= 0, 'broadcasterReputationCells is in dashboard.html');
  const end = html.indexOf('\n        }\n', start);
  assert.ok(end > start);
  const src = html.slice(start, end + '\n        }'.length);
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  return new Function(src + '\nreturn broadcasterReputationCells;')()(peer);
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
