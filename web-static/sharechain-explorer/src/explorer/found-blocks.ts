// Found-block strip (issue #946).
//
// The grid marks a found block on its share's cell, and only while that
// share is inside the window. The strip lists the node's found blocks
// from its found-block ledger instead, keyed on the BLOCK hash, so a
// block stays listed after its share has left the window and after a
// page reload: the rows always come from the node, never from browser
// storage.
//
//   /recent_blocks         the parent chain's ledger rows (e.g. LTC):
//                          hash, height, ts, chain, status, share,
//                          explorer_url, tx_count, block_reward,
//                          confirmations
//   /recent_merged_blocks  the merged chains' rows (e.g. DOGE): pow_hash
//                          (the aux block hash), height, ts, symbol,
//                          verified, explorer_url, tx_count, block_reward,
//                          confirmations
//
// Block detail, shown as the node serves it and never computed here:
//   tx_count       transactions in the block (null until the node has
//                  seen the block body)
//   block_reward   the block's coinbase value in whole coins (null when
//                  not recorded)
//   confirmations  the confirmation count the node last recorded for the
//                  block (0 while pending or once orphaned)
// Both routes serve them under these names. A node that does not (a
// merged row from a node before it served them) shows them as unknown.
//
// Status: a /recent_blocks row carries it ("pending" | "confirmed" |
// "orphaned" | "stale"); a merged row's `verified` maps true ->
// confirmed, false -> orphaned, null -> pending, as the dashboard's
// Merged Blocks table reads it (dashboard.html renderMergedBlocks).
//
// A row that is not an object, has no 64-hex block hash, or carries a
// field of the wrong type is dropped; the other rows still show. Every
// value reaches the DOM through textContent or a checked attribute,
// never as markup.

export type FoundBlockKind = 'parent' | 'merged';
export type FoundBlockStatus = 'pending' | 'confirmed' | 'orphaned' | 'stale';

export interface FoundBlockEntry {
  /** The block hash, 64 lowercase hex: the entry's key. */
  hash: string;
  /** Chain symbol, e.g. "LTC", "DOGE". */
  chain: string;
  kind: FoundBlockKind;
  height: number | null;
  /** Unix seconds; null when the node gives none. */
  ts: number | null;
  status: FoundBlockStatus;
  /** Block-explorer link, http(s) only; null when absent or unsafe. */
  explorerUrl: string | null;
  /** The share that solved the block (64 hex), when the node names it. */
  share: string | null;
  /** Transactions in the block (tx_count); null when the node sends none. */
  txCount: number | null;
  /** Coinbase value in whole coins (block_reward); null when not sent. */
  value: number | null;
  /** The node's last recorded confirmation count; null when not sent. */
  confirmations: number | null;
}

/** Entries the strip keeps by default. */
export const DEFAULT_FOUND_BLOCKS_CAP = 20;
/** Upper bound for any configured cap. */
export const MAX_FOUND_BLOCKS_CAP = 200;

const HASH64 = /^[0-9a-fA-F]{64}$/;
/** LTC, tLTC, DOGE, tDOGE, DASH, BTC, ... */
const SYMBOL = /^[A-Za-z][A-Za-z0-9]{0,11}$/;
/** http(s) with no whitespace, quotes or angle brackets. */
const SAFE_URL = /^https?:\/\/[^\s"'<>`\\]+$/i;

/** Marker for a malformed field: the row is dropped. */
const BAD = Symbol('bad');
type Field<T> = T | typeof BAD;

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v);

/** A block height: a positive integer; 0, null or absent = unknown. */
function heightOf(v: unknown): Field<number | null> {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) return BAD;
  return v === 0 ? null : v;
}

/** A unix time in seconds: finite and positive; 0, null or absent = unknown. */
function tsOf(v: unknown): Field<number | null> {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return BAD;
  return v === 0 ? null : v;
}

/** A count the node serves as-is: an integer >= 0; null or absent =
 *  not sent. */
function countOf(v: unknown): Field<number | null> {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) return BAD;
  return v;
}

/** An amount in coins: finite and >= 0; null or absent = not sent. */
function amountOf(v: unknown): Field<number | null> {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return BAD;
  return v;
}

function symbolOf(v: unknown, fallback: string | undefined): Field<string> {
  if (v === undefined || v === null || v === '') {
    return fallback !== undefined && SYMBOL.test(fallback) ? fallback : BAD;
  }
  return typeof v === 'string' && SYMBOL.test(v) ? v : BAD;
}

function hashOf(v: unknown): string | null {
  return typeof v === 'string' && HASH64.test(v) ? v.toLowerCase() : null;
}

/** A block-explorer link, only when it is plain http(s). The value comes
 *  from the node; a javascript: or data: URL would run in a new window
 *  that inherits the page's origin. */
export function safeBlockExplorerUrl(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const u = v.trim();
  return SAFE_URL.test(u) ? u : null;
}

/** One /recent_blocks row, or null when malformed. */
export function parseFoundBlockRow(row: unknown, fallbackChain?: string): FoundBlockEntry | null {
  if (!isObject(row)) return null;
  const hash = hashOf(row.hash);
  if (hash === null) return null;
  const height = heightOf(row.height !== undefined ? row.height : row.number);
  const ts = tsOf(row.ts);
  const chain = symbolOf(row.chain, fallbackChain);
  const st = row.status;
  const txCount = countOf(row.tx_count);
  const value = amountOf(row.block_reward);
  const confirmations = countOf(row.confirmations);
  if (height === BAD || ts === BAD || chain === BAD
      || txCount === BAD || value === BAD || confirmations === BAD) return null;
  if (st !== undefined && st !== null && typeof st !== 'string') return null;
  // The node serves the four values; anything else reads as pending, as
  // the dashboard's Recent Blocks table does.
  const status: FoundBlockStatus =
    st === 'confirmed' || st === 'orphaned' || st === 'stale' ? st : 'pending';
  return {
    hash,
    chain,
    kind: 'parent',
    height,
    ts,
    status,
    explorerUrl: safeBlockExplorerUrl(row.explorer_url),
    share: hashOf(row.share),
    txCount,
    value,
    confirmations,
  };
}

/** One /recent_merged_blocks row, or null when malformed. */
export function parseMergedBlockRow(row: unknown, fallbackChain?: string): FoundBlockEntry | null {
  if (!isObject(row)) return null;
  const hash = hashOf(row.pow_hash);
  if (hash === null) return null;
  const height = heightOf(row.height);
  const ts = tsOf(row.ts);
  const chain = symbolOf(row.symbol !== undefined ? row.symbol : row.network, fallbackChain);
  const v = row.verified;
  const txCount = countOf(row.tx_count);
  const value = amountOf(row.block_reward);
  const confirmations = countOf(row.confirmations);
  if (height === BAD || ts === BAD || chain === BAD
      || txCount === BAD || value === BAD || confirmations === BAD) return null;
  if (v !== undefined && v !== null && typeof v !== 'boolean') return null;
  return {
    hash,
    chain,
    kind: 'merged',
    height,
    ts,
    status: v === true ? 'confirmed' : v === false ? 'orphaned' : 'pending',
    explorerUrl: safeBlockExplorerUrl(row.explorer_url),
    share: null,
    txCount,
    value,
    confirmations,
  };
}

/** A /recent_blocks response, or null when it is not a list (a failed or
 *  foreign response is not a ledger: the caller keeps what it had). */
export function parseFoundBlocks(raw: unknown, fallbackChain?: string): FoundBlockEntry[] | null {
  if (!Array.isArray(raw)) return null;
  const out: FoundBlockEntry[] = [];
  for (const row of raw) {
    const e = parseFoundBlockRow(row, fallbackChain);
    if (e !== null) out.push(e);
  }
  return out;
}

/** A /recent_merged_blocks response, or null when it is not a list. */
export function parseMergedBlocks(raw: unknown, fallbackChain?: string): FoundBlockEntry[] | null {
  if (!Array.isArray(raw)) return null;
  const out: FoundBlockEntry[] = [];
  for (const row of raw) {
    const e = parseMergedBlockRow(row, fallbackChain);
    if (e !== null) out.push(e);
  }
  return out;
}

/** The strip's key for an entry: the block hash. */
export function foundBlockKey(e: FoundBlockEntry): string {
  return e.hash;
}

/** A configured cap as an integer in [1, MAX_FOUND_BLOCKS_CAP]. */
export function clampFoundBlocksCap(cap: unknown): number {
  if (typeof cap !== 'number' || !Number.isFinite(cap) || cap < 1) return DEFAULT_FOUND_BLOCKS_CAP;
  return Math.min(MAX_FOUND_BLOCKS_CAP, Math.floor(cap));
}

/** Newest first, by time (unknown last). At the same time: the parent
 *  chain before a merged one (a twin find), heights only within one
 *  chain, then the hash. */
function newestFirst(a: FoundBlockEntry, b: FoundBlockEntry): number {
  const ta = a.ts ?? -1, tb = b.ts ?? -1;
  if (ta !== tb) return tb - ta;
  if (a.kind !== b.kind) return a.kind === 'parent' ? -1 : 1;
  if (a.chain !== b.chain) return a.chain < b.chain ? -1 : 1;
  const ha = a.height ?? -1, hb = b.height ?? -1;
  if (ha !== hb) return hb - ha;
  return a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0;
}

/** The strip: every source's entries, one per block hash, newest first,
 *  at most `cap`. When two rows name the same block, a settled status
 *  (confirmed, orphaned, stale) wins over pending, else the later row. */
export function buildFoundBlockStrip(
  sources: ReadonlyArray<readonly FoundBlockEntry[] | null | undefined>,
  cap: number = DEFAULT_FOUND_BLOCKS_CAP,
): FoundBlockEntry[] {
  const byKey = new Map<string, FoundBlockEntry>();
  for (const rows of sources) {
    if (!rows) continue;
    for (const e of rows) {
      const k = foundBlockKey(e);
      const prev = byKey.get(k);
      byKey.set(k, prev !== undefined && prev.status !== 'pending' && e.status === 'pending' ? prev : e);
    }
  }
  return [...byKey.values()].sort(newestFirst).slice(0, clampFoundBlocksCap(cap));
}

/** True when two strips would render the same. */
export function sameFoundBlockStrip(
  a: readonly FoundBlockEntry[],
  b: readonly FoundBlockEntry[],
): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const x = a[i]!, y = b[i]!;
    if (x.hash !== y.hash || x.chain !== y.chain || x.kind !== y.kind || x.height !== y.height
        || x.ts !== y.ts || x.status !== y.status || x.explorerUrl !== y.explorerUrl
        || x.share !== y.share || x.txCount !== y.txCount || x.value !== y.value
        || x.confirmations !== y.confirmations) return false;
  }
  return true;
}

// ── DOM ───────────────────────────────────────────────────────────

const STATUS_GLYPH: Readonly<Record<FoundBlockStatus, string>> = {
  confirmed: '✓',
  pending: '⏳',
  orphaned: '✗',
  stale: '✗',
};

/** Shown for a detail field the node does not send. */
export const UNKNOWN_FIELD = '—';
const UNKNOWN = UNKNOWN_FIELD;

const STATUS_TITLE: Readonly<Record<FoundBlockStatus, string>> = {
  confirmed: 'Confirmed on chain',
  pending: 'Pending verification',
  orphaned: 'Orphaned',
  stale: 'Stale',
};

export interface FoundBlockStripOptions {
  /** Shown when there are no entries. Default "No blocks found yet". */
  emptyText?: string;
  /** Characters of the block hash shown (its tail). Default 12. */
  hashChars?: number;
}

/** Minimal element surface the renderer uses (a real HTMLElement or a
 *  test double). Text goes through textContent only. */
interface StripEl {
  ownerDocument?: { createElement(tag: string): unknown } | null;
  firstChild: unknown;
  removeChild(c: unknown): unknown;
  appendChild(c: unknown): unknown;
  setAttribute(name: string, value: string): void;
  textContent: string | null;
}

/** Render the strip into `container`, replacing what it held. Rows are
 *  `div.c2p-found-block` with data-block-hash = the block hash; the
 *  hash links to the block explorer when the node gave an http(s) URL.
 *  Each row ends with the block detail (.c2p-fb-txs, .c2p-fb-value,
 *  .c2p-fb-conf), "—" for a field the node does not send. */
export function renderFoundBlockStrip(
  container: HTMLElement,
  entries: readonly FoundBlockEntry[],
  opts: FoundBlockStripOptions = {},
): void {
  const root = container as unknown as StripEl;
  const doc = root.ownerDocument
    ?? (globalThis as { document?: { createElement(tag: string): unknown } }).document;
  if (!doc) return;
  const el = (tag: string, cls: string, text?: string): StripEl => {
    const e = doc.createElement(tag) as StripEl;
    e.setAttribute('class', cls);
    if (text !== undefined) e.textContent = text;
    return e;
  };
  while (root.firstChild) root.removeChild(root.firstChild);
  root.setAttribute('role', 'list');
  root.setAttribute('aria-label', 'Found blocks');
  if (entries.length === 0) {
    root.appendChild(el('div', 'c2p-found-empty', opts.emptyText ?? 'No blocks found yet'));
    return;
  }
  const n = Math.max(6, Math.min(64, Math.floor(opts.hashChars ?? 12)));
  for (const e of entries) {
    const row = el('div', `c2p-found-block c2p-found-${e.kind} c2p-found-${e.status}`);
    row.setAttribute('role', 'listitem');
    row.setAttribute('data-block-hash', e.hash);
    row.setAttribute('data-chain', e.chain);
    row.setAttribute('data-status', e.status);
    const when = e.ts !== null ? new Date(e.ts * 1000).toISOString().replace('.000Z', 'Z') : null;
    row.setAttribute('title', `${e.chain} block ${e.height ?? '?'}${when ? ` at ${when}` : ''}\n${e.hash}`);
    row.appendChild(el('span', 'c2p-fb-chain', e.chain));
    row.appendChild(el('span', 'c2p-fb-height',
      e.height !== null ? `#${e.height.toLocaleString('en-US')}` : '#?'));
    const shown = `…${e.hash.slice(-n)}`;
    if (e.explorerUrl !== null) {
      const a = el('a', 'c2p-fb-hash', shown);
      a.setAttribute('href', e.explorerUrl);
      a.setAttribute('target', '_blank');
      a.setAttribute('rel', 'noopener noreferrer');
      a.setAttribute('title', e.hash);
      row.appendChild(a);
    } else {
      const s = el('span', 'c2p-fb-hash', shown);
      s.setAttribute('title', e.hash);
      row.appendChild(s);
    }
    const st = el('span', 'c2p-fb-status', `${STATUS_GLYPH[e.status]} ${e.status}`);
    st.setAttribute('title', STATUS_TITLE[e.status]);
    row.appendChild(st);
    // Block detail as the node serves it; "—" when it sends none.
    const txs = el('span', 'c2p-fb-txs', `${e.txCount !== null ? e.txCount.toLocaleString('en-US') : UNKNOWN} tx`);
    txs.setAttribute('title', 'Transactions in the block');
    row.appendChild(txs);
    const val = el('span', 'c2p-fb-value',
      `${e.value !== null ? e.value.toLocaleString('en-US', { maximumFractionDigits: 8 }) : UNKNOWN} ${e.chain}`);
    val.setAttribute('title', 'Block value (coinbase)');
    row.appendChild(val);
    const conf = el('span', 'c2p-fb-conf', `${e.confirmations !== null ? e.confirmations.toLocaleString('en-US') : UNKNOWN} conf`);
    conf.setAttribute('title', 'Confirmations the node last recorded');
    row.appendChild(conf);
    root.appendChild(row);
  }
}
