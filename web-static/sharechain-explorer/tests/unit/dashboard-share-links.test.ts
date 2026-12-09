// The explorer's share links (dashboard.html, the c2pShareHref block). Behind
// a multipool proxy the dashboard reads one share chain's node at /api/<id>
// (multipool.js: ?api= pin or the active tab) while the site root serves
// another chain's node. A bare share.html#<hash> page then asked the root
// node, and every share of the other chain read "Share not found". The link
// carries the same /api/<id> as ?api=, which share.html's own multipool.js
// pins. Runs the function extracted from dashboard.html itself.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const page = (name: string) => readFileSync(new URL('../../../' + name, import.meta.url), 'utf8');
const html = page('dashboard.html');

function section(name: string): string {
  const begin = html.indexOf('// BEGIN ' + name);
  const end = html.indexOf('// END ' + name);
  assert.ok(begin >= 0 && end > begin, `the ${name} block is in dashboard.html`);
  return html.slice(begin, end);
}

type ShareHref = (hash: string, apiBase?: unknown) => string;
const win: { multipoolApiBase?: unknown } = {};
// eslint-disable-next-line @typescript-eslint/no-implied-eval
const c2pShareHref = new Function('window', section('c2pShareHref') + '\nreturn c2pShareHref;')(win) as ShareHref;

const H = '00000000000025b1102f57dda1361ac0273c5c363638bb03eb699a503d15c1ab';

test('a proxied chain (/api/<id>) is carried to share.html as ?api=', () => {
  assert.equal(c2pShareHref(H, '/api/public'), 'share.html?api=%2Fapi%2Fpublic#' + H);
  assert.equal(c2pShareHref(H, '/api/pool-sg'), 'share.html?api=%2Fapi%2Fpool-sg#' + H);
});

test('the dashboard\'s own API base is used when none is passed', () => {
  win.multipoolApiBase = '/api/public';
  assert.equal(c2pShareHref(H), 'share.html?api=%2Fapi%2Fpublic#' + H);
  win.multipoolApiBase = '';
  assert.equal(c2pShareHref(H), 'share.html#' + H);
  delete win.multipoolApiBase;
  assert.equal(c2pShareHref(H), 'share.html#' + H);
});

test('anything that is not a plain same-origin /api/<id> keeps the plain link', () => {
  for (const base of ['', 'http://127.0.0.1:9327', '//evil.example/api/x', '/api/', '/api/a/b',
                      '/api/../web', '/api/' + 'x'.repeat(33), '/web/api/x', null, 42]) {
    assert.equal(c2pShareHref(H, base), 'share.html#' + H, String(base));
  }
});

test('share.html pins the base the link carries', () => {
  // multipool.js accepts exactly the /api/<id> form the helper emits.
  const mp = page('multipool.js');
  assert.match(mp, /\/\^\\\/api\\\/\[a-z0-9_-\]\{1,32\}\$\/\.test\(pinned\)/, 'multipool.js pin rule');
  assert.match(page('share.html'), /<script[^>]+src="multipool\.js"/, 'share.html loads multipool.js');
  const q = new URL('http://x/' + c2pShareHref(H, '/api/public')).searchParams.get('api');
  assert.equal(q, '/api/public');
});

test('every explorer share link goes through c2pShareHref', () => {
  assert.doesNotMatch(html, /'share\.html#'\s*\+/, 'a bare share.html#<hash> link');
  const calls = html.match(/window\.open\(c2pShareHref\(/g) ?? [];
  assert.equal(calls.length, 3, 'grid click, scene-grid click, chain-cell click');
});
