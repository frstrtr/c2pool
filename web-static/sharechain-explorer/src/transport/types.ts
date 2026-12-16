// Transport interface (Explorer spec §4.2, delta v1 §A, M1 D3/D7).
// Six Explorer ops + three PPLNS ops + stream + reconnect + negotiate.
// Every read op takes an optional AbortSignal; middleware wraps.

import type { ExplorerError } from '../errors.js';

export type TransportKind = 'http' | 'qt' | 'demo';

export interface TipEvent {
  hash: string;   // short-hash (16 hex)
  height: number;
}

export interface NegotiateResult {
  apiVersion: string;  // semver per M1 D12 / delta v1 §F
}

/** Found-block marker lists carried at the top level of the
 *  /sharechain/window and /sharechain/delta responses (issue #946).
 *  Entries are 16-hex short-hashes of the shares that solved a block:
 *  `blocks` for the parent chain (e.g. LTC), `doge_blocks` for a
 *  merged-mined aux chain (e.g. DOGE). Both are optional; a node that
 *  omits them marks nothing. The Transport ops below still return
 *  `unknown` -- this is the wire shape the consumers narrow to. */
export interface WireBlockMarkers {
  blocks?: readonly string[];
  doge_blocks?: readonly string[];
}

/** A /recent_blocks row: the node's found-block ledger for its own
 *  (parent) chain, newest first. Only the fields the found-block strip
 *  reads (issue #946); the node serves more. `hash` is the block hash,
 *  `share` the share that solved it (null when the node has none). */
export interface WireFoundBlockRow {
  hash: string;
  height?: number | null;
  ts?: number | null;
  chain?: string;
  status?: 'pending' | 'confirmed' | 'orphaned' | 'stale';
  share?: string | null;
  explorer_url?: string | null;
  /** Transactions in the block; null until the node has seen its body. */
  tx_count?: number | null;
  /** Coinbase value in whole coins; null when not recorded. */
  block_reward?: number | null;
  /** The confirmation count the node last recorded. */
  confirmations?: number;
  /** The coinbase transaction id; null until known. */
  coinbase_txid?: string | null;
}

/** A /recent_merged_blocks row: a found block of a merged-mined (aux)
 *  chain. `pow_hash` is the aux BLOCK hash. `verified` is true when the
 *  block is on the aux chain, false when orphaned, null while pending. */
export interface WireMergedBlockRow {
  pow_hash: string;
  symbol?: string;
  network?: string;
  height?: number | null;
  ts?: number | null;
  verified?: boolean | null;
  explorer_url?: string | null;
  /** As on WireFoundBlockRow; null where the node holds none. */
  tx_count?: number | null;
  block_reward?: number | null;
  confirmations?: number | null;
  coinbase_txid?: string | null;
  /** The found-block ledger's verdict; null for a block only the merged
   *  manager holds. Read before `verified`. */
  status?: 'pending' | 'confirmed' | 'orphaned' | 'stale' | null;
}

export interface RequestOptions {
  signal?: AbortSignal;
  /** Additional request headers, mergeable by middleware (e.g. auth). */
  headers?: Record<string, string>;
}

export interface StreamSubscription {
  unsubscribe(): void;
}

export interface Transport {
  readonly kind: TransportKind;

  // Explorer ops (6)
  fetchWindow(opts?: RequestOptions): Promise<unknown>;
  fetchTip(opts?: RequestOptions): Promise<unknown>;
  fetchDelta(since: string, opts?: RequestOptions): Promise<unknown>;
  fetchStats(opts?: RequestOptions): Promise<unknown>;
  fetchShareDetail(fullHash: string, opts?: RequestOptions): Promise<unknown>;
  negotiate(opts?: RequestOptions): Promise<NegotiateResult>;

  // PPLNS ops (3)
  fetchCurrentPayouts(opts?: RequestOptions): Promise<unknown>;
  fetchMinerDetail(address: string, opts?: RequestOptions): Promise<unknown>;

  // Found-block ledger (optional; issue #946). A transport without them
  // shows no found-block strip.
  /** /recent_blocks: WireFoundBlockRow[]. */
  fetchRecentBlocks?(opts?: RequestOptions): Promise<unknown>;
  /** /recent_merged_blocks: WireMergedBlockRow[]. */
  fetchRecentMergedBlocks?(opts?: RequestOptions): Promise<unknown>;

  // Streaming
  subscribeStream(
    onTip: (ev: TipEvent) => void,
    onError?: (err: ExplorerError) => void,
    onReconnect?: () => void,
  ): StreamSubscription;
}

/** Canonical list of Transport operation names; used by middleware. */
export const TRANSPORT_OPS = [
  'fetchWindow',
  'fetchTip',
  'fetchDelta',
  'fetchStats',
  'fetchShareDetail',
  'negotiate',
  'fetchCurrentPayouts',
  'fetchMinerDetail',
  'fetchRecentBlocks',
  'fetchRecentMergedBlocks',
] as const;
export type TransportOp = (typeof TRANSPORT_OPS)[number];
