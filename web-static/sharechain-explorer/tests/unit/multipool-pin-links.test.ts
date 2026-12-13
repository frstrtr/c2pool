// multipool.js: a page pinned with ?api=/api/<id> keeps the pin across links
// to the other multipool pages (the nav bar, miner.html?address=...,
// share.html's way back). Without it the next page read the site root's node,
// which on a multipool proxy is another share chain. Runs multipool.js itself
// with a stub window/document/d3.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const SRC = readFileSync(new URL('../../../multipool.js', import.meta.url), 'utf8');
const SITE = 'https://dash.voidbind.com';

type Listener = (e: { target: unknown }) => void;
interface Loaded { carry: (href: unknown) => unknown; listeners: Record<string, Listener[]> }

function load(pageUrl: string): Loaded {
  const u = new URL(pageUrl);
  const listeners: Record<string, Listener[]> = {};
  const win: Record<string, unknown> = {
    location: { href: u.href, search: u.search, origin: u.origin, protocol: u.protocol, host: u.host },
  };
  const doc = {
    readyState: 'loading',   // multipool waits for DOMContentLoaded, which never fires here
    addEventListener(type: string, fn: Listener) { (listeners[type] ??= []).push(fn); },
  };
  const d3 = { json(): void { /* not called */ } };
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  new Function('window', 'document', 'd3', 'localStorage', SRC)(win, doc, d3, {});
  return { carry: win.c2pCarryApi as Loaded['carry'], listeners };
}

const pinned = load(SITE + '/dashboard.html?api=%2Fapi%2Fpublic');
const P = '?api=%2Fapi%2Fpublic';
const H = '00000000000025b1102f57dda1361ac0273c5c363638bb03eb699a503d15c1ab';
const ADDR = 'XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4';

test('a pinned page carries its pin to the multipool pages', () => {
  assert.equal(pinned.carry('miners.html'), '/miners.html' + P);
  assert.equal(pinned.carry('stratum.html'), '/stratum.html' + P);
  assert.equal(pinned.carry('dashboard.html'), '/dashboard.html' + P);
  assert.equal(pinned.carry('miner.html?address=' + ADDR), '/miner.html?address=' + ADDR + '&api=%2Fapi%2Fpublic');
  assert.equal(pinned.carry('share.html#' + H), '/share.html' + P + '#' + H);
});

test('other links are left alone', () => {
  for (const href of ['graphs.html', 'uptime.html', 'index.html', 'https://blockchair.com/dash/address/' + ADDR,
                      '//evil.example/miners.html', 'share.html?api=%2Fapi%2Fpool#' + H, '#' + H, '', 'mailto:x@y']) {
    assert.equal(pinned.carry(href), href, href);
  }
  assert.equal(pinned.carry(undefined), undefined);
});

test('an unpinned page changes nothing', () => {
  const plain = load(SITE + '/dashboard.html');
  assert.equal(plain.carry('miners.html'), 'miners.html');
  assert.equal(plain.carry('miner.html?address=' + ADDR), 'miner.html?address=' + ADDR);
  const bad = load(SITE + '/dashboard.html?api=%2Fweb%2Fx');   // not a /api/<id> pin
  assert.equal(bad.carry('miners.html'), 'miners.html');
});

test('the document listener rewrites a link before it is followed', () => {
  for (const type of ['mousedown', 'focusin', 'click']) {
    assert.ok((pinned.listeners[type] ?? []).length > 0, `${type} listener installed`);
  }
  const attrs: Record<string, string> = { href: 'miner.html?address=' + ADDR };
  const a = { getAttribute: (k: string) => attrs[k], setAttribute: (k: string, v: string) => { attrs[k] = v; } };
  const target = { closest: (sel: string) => (sel === 'a[href]' ? a : null) };
  pinned.listeners.mousedown[0]({ target });
  assert.equal(attrs.href, '/miner.html?address=' + ADDR + '&api=%2Fapi%2Fpublic');
  pinned.listeners.click[0]({ target });   // idempotent
  assert.equal(attrs.href, '/miner.html?address=' + ADDR + '&api=%2Fapi%2Fpublic');
  pinned.listeners.click[0]({ target: { closest: () => null } });   // not a link: no throw
});

test('every page that links to the others loads multipool.js', () => {
  for (const name of ['dashboard.html', 'miners.html', 'miner.html', 'stratum.html', 'share.html']) {
    const html = readFileSync(new URL('../../../' + name, import.meta.url), 'utf8');
    assert.match(html, /<script[^>]+src="multipool\.js"/, name);
  }
});
