// Realtime orchestrator — wires Transport subscribeStream + fetchDelta
// + mergeDelta + Animator + renderer into the complete live-updates
// flow. Decomposed so the state machine (RealtimeOrchestrator) is
// pure and testable in Node; the DOM/RAF adapter (createRealtime)
// is a thin wrapper.
//
// Behaviour (spec §5 + §6):
//   1. start() fetches the full window, then subscribes to the tip
//      stream.
//   2. Each tip event triggers fetchDelta(since=currentTip).
//   3. mergeDelta → if fork_switch, full refresh. Otherwise apply
//      new shares and build an AnimationPlan.
//   4. If already animating, queue the new plan (current tip
//      sequence wins — out-of-order tips ignored).
//   5. If added-count ≥ skipAnimationThreshold, skip the animation
//      and render directly.
//   6. renderer loop paints each RAF frame until animation idle.
//
// Provides capability `realtime.orchestrator`.

import type { PluginDescriptor } from '../registry.js';
import type {
  Transport,
  TipEvent,
  RequestOptions,
  StreamSubscription,
} from '../transport/types.js';
import type { ExplorerError } from '../errors.js';
import type { GridLayout } from './grid-layout.js';
import { cellAtPoint, computeGridLayout } from './grid-layout.js';
import type {
  ColorPalette,
  ShareForClassify,
  UserContext,
} from './colors.js';
import { LTC_COLOR_PALETTE } from './colors.js';
import {
  mergeDelta,
  type DeltaPayload,
  type WindowSnapshot,
} from './delta.js';
import { parsePPLNS, type PPLNSEntry } from './pplns.js';
import {
  buildAnimationPlan,
  createAnimationController,
  SKIP_ANIMATION_NEW_COUNT_THRESHOLD,
  type AnimationController,
  type AnimationPlan,
  type FrameSpec,
} from './animator.js';
import {
  buildAnimatedPaintProgram,
  createGridRenderer,
  executePaintProgram,
  type PaintCommand,
  type GridRenderer,
} from './grid-paint.js';
import { blockCellStyle, getColor } from './colors.js';
import {
  buildFoundBlockStrip,
  clampFoundBlocksCap,
  parseFoundBlocks,
  parseMergedBlocks,
  renderFoundBlockStrip,
  sameFoundBlockStrip,
  type FoundBlockEntry,
} from './found-blocks.js';

export interface LayoutParams {
  cellSize: number;
  gap: number;
  marginLeft: number;
  minHeight: number;
}

/** Least gap between found-block ledger reads made on SSE reconnects. */
export const FOUND_BLOCKS_RECONNECT_GAP_MS = 5_000;
/** The found-block refresh timer's check period (at most). */
const FOUND_BLOCKS_TIMER_TICK_MS = 5_000;

const DEFAULT_LAYOUT_PARAMS: LayoutParams = Object.freeze({
  cellSize: 10,
  gap: 1,
  marginLeft: 38,
  minHeight: 40,
});

/** Compute hour-axis labels + row tick lines for the static grid view.
 *  Verbatim from dashboard.html:4705-4740: walk each row, average the
 *  age of the shares in that row (now - share.t), label rows whose
 *  hour bucket has changed. Returns empty arrays when timestamps
 *  aren't available or no hour boundaries exist. */
function buildHourAxis(
  shares: readonly ShareForClassify[],
  layout: GridLayout,
): {
  labels: readonly import('./animator.js').AxisLabel[];
  lines:  readonly import('./animator.js').AxisLine[];
} {
  const labels: import('./animator.js').AxisLabel[] = [];
  const lines:  import('./animator.js').AxisLine[]  = [];
  if (shares.length === 0 || layout.cols === 0) return { labels, lines };
  // Need timestamps — if none of the shares have `t`, bail out.
  let anyT = false;
  for (const s of shares) { if (typeof s.t === 'number') { anyT = true; break; } }
  if (!anyT) return { labels, lines };

  const now = Date.now() / 1000;
  const step = layout.step;
  const ml = layout.marginLeft;
  const cssW = layout.cssWidth;
  const font = 'bold 11px -apple-system, sans-serif';

  let lastHour = -1;
  for (let r = 0; r < layout.rows; r++) {
    const start = r * layout.cols;
    const end = Math.min(start + layout.cols, shares.length);
    if (start >= end) break;
    let sum = 0;
    let count = 0;
    for (let j = start; j < end; j++) {
      const s = shares[j];
      if (s !== undefined && typeof s.t === 'number') {
        sum += (now - s.t);
        count++;
      }
    }
    if (count === 0) continue;
    const avgAge = sum / count;
    const hour = Math.floor(avgAge / 3600);
    if (hour === lastHour || hour < 0) continue;
    lastHour = hour;
    const yLabel = r * step + step / 2;
    labels.push({
      text: hour + 'h',
      x: ml - 4,
      y: yLabel,
      color: '#b0b0cc',
      font,
    });
    lines.push({
      x1: ml,   y1: r * step,
      x2: cssW, y2: r * step,
      color: 'rgba(140,140,180,0.2)',
      lineWidth: 0.5,
    });
  }
  return { labels, lines };
}

/** Convert a Bitcoin-style compact-bits value to a floating-point
 *  difficulty. Verbatim from dashboard.html:5875-5884. */
function bitsToDifficulty(bits: number): number {
  if (!bits) return 0;
  const exp = (bits >> 24) & 0xff;
  let mant = bits & 0x7fffff;
  if (bits & 0x800000) mant = 0;
  if (mant === 0) return 0;
  const target_top = mant * Math.pow(256, exp - 3);
  if (target_top <= 0) return 0;
  return (0xffff * Math.pow(256, 26)) / target_top;
}

export interface RealtimeConfig {
  transport: Transport;
  userContext: UserContext;
  palette?: Readonly<ColorPalette>;
  windowSize?: number;
  hashOf?: (share: ShareForClassify) => string;
  layoutParams?: Partial<LayoutParams>;
  containerWidth: () => number;
  /** When provided, enables grid-layout auto-fit: cellSize is solved
   *  for so the full share window fits both containerWidth AND
   *  containerHeight at the largest possible cellSize. Bounds come
   *  from layoutParams.cellSize (= max) and minCellSize/maxCellSize
   *  (= override). Omit for fixed-cellSize behaviour. */
  containerHeight?: () => number;
  minCellSize?: number;
  maxCellSize?: number;
  skipAnimationThreshold?: number;
  backgroundColor?: string;
  fastAnimation?: boolean;
  /** Called whenever a structured ExplorerError surfaces from the
   *  Transport or contract-validation path. */
  onError?: (err: ExplorerError) => void;
  /** Read the node's found-block ledger for the found-block strip
   *  (#946). Default: on when onFoundBlocks is given (createRealtime:
   *  when foundBlocksContainer is), else off, so a host that shows no
   *  strip makes no extra requests. */
  foundBlocks?: boolean;
  /** Found-block strip: most entries kept, newest first. Default 20,
   *  at most 200. */
  foundBlocksCap?: number;
  /** Found-block ledger refresh interval, in ms (default 60 000). A
   *  timer re-reads the ledger once this long has passed since the last
   *  read, so statuses update on a stalled chain too; a tip reads it once
   *  this long has passed, or at once when its delta names a block share
   *  not named before; start() and refresh() always read it; an SSE
   *  reconnect reads it when the last read is at least 5 s old. 0: no
   *  timer, every tip reads. */
  foundBlocksRefreshMs?: number;
  /** Chain symbol for a /recent_blocks row that names none (the node's
   *  own coin, e.g. currency_info.symbol). Without it such a row shows
   *  "?". */
  foundBlocksChain?: string;
  /** Clock for the found-block pacing, ms (default Date.now). */
  now?: () => number;
  /** Called with the found-block strip whenever it changes. */
  onFoundBlocks?: (entries: readonly FoundBlockEntry[]) => void;
}

export interface RealtimeStats {
  shares: number;
  chainLength: number | null;
  verified: number;
  mine: number;
  stale: number;         // share.s === 1
  dead: number;          // share.s === 2
  fee: number;           // share.fee truthy
  v36native: number;     // share.V >= shareVersion threshold
  v36signaling: number;  // share.V < threshold && share.dv >= threshold
  /** Shares IN THE WINDOW that solved a block (same scope as the other
   *  counters), not the length of the server's found-block list. */
  primaryBlocks: number;
  dogeBlocks: number;
}

export interface RealtimeState {
  window: WindowSnapshot<ShareForClassify>;
  animating: boolean;
  hasQueued: boolean;
  started: boolean;
  shareCount: number;
  lastAppliedTip: string | null;
  deltaInFlight: boolean;
  stats: RealtimeStats;
  /** The node's found blocks, one per block hash, newest first, capped
   *  (foundBlocksCap). Independent of the share window. */
  foundBlocks: readonly FoundBlockEntry[];
}

/** Pure state machine — no DOM, no requestAnimationFrame. Drive it
 *  via start()/stop() and fetch frames via currentFrame(now). */
export class RealtimeOrchestrator {
  private readonly config:
      Required<Omit<RealtimeConfig,
        'onError' | 'layoutParams' | 'containerHeight' | 'minCellSize' | 'maxCellSize'
        | 'onFoundBlocks' | 'foundBlocksChain'>>
    & {
      onError?: (err: ExplorerError) => void;
      onFoundBlocks?: (entries: readonly FoundBlockEntry[]) => void;
      foundBlocksChain?: string;
      layoutParams: LayoutParams;
      containerHeight?: () => number;
      minCellSize?: number;
      maxCellSize?: number;
    };
  private readonly anim: AnimationController;
  private window: WindowSnapshot<ShareForClassify> = { shares: [] };
  /** Effective window cap. Seeded from config.windowSize but adopted
   *  from the server's `window_size` on every window/delta fetch —
   *  matching the inline dashboard.html path, so cap-overflow eviction
   *  detection agrees with server truth rather than a static default. */
  private _windowSize: number;
  private subscription: StreamSubscription | null = null;
  private abort: AbortController | null = null;
  private _started = false;
  private _stopped = false;
  private _deltaInFlight = false;
  private _lastAppliedTip: string | null = null;
  private _pendingTip: string | null = null;
  private _currentLayout: GridLayout | null = null;
  /** Bumped on every change that can alter the static frame (window,
   *  user context, animation reset). The DOM adapter repaints an idle
   *  canvas only when this, the container size or the DPR moved. */
  private _revision = 0;
  private _onChange: (() => void) | null = null;
  private _statsCache: RealtimeStats | null = null;
  private _statsTipAtCompute: string | null = null;
  /** Effective userContext used for rendering. Server-provided
   *  `my_address` (/sharechain/window) overrides an empty or undefined
   *  myAddress on the caller's config, matching inline dashboard.html
   *  behaviour (:4624). A non-empty config.userContext.myAddress wins
   *  — callers who want to override the server always can. */
  private _effectiveUserContext: UserContext;
  /** Latest found-block ledger of each source; null until one loaded.
   *  A failed fetch keeps the previous list. */
  private _foundParent: FoundBlockEntry[] | null = null;
  private _foundMerged: FoundBlockEntry[] | null = null;
  private _foundBlocks: readonly FoundBlockEntry[] = [];
  private _foundFetchedAt = -Infinity;
  private _foundInFlight: Promise<void> | null = null;
  /** A read was asked for while one was in flight: run once more after
   *  it, so a block recorded during the first read is not missed. */
  private _foundAgain = false;
  private _foundNotified = false;
  private _foundTimer: ReturnType<typeof setInterval> | null = null;

  constructor(config: RealtimeConfig) {
    const layoutParams: LayoutParams = {
      ...DEFAULT_LAYOUT_PARAMS,
      ...(config.layoutParams ?? {}),
    };
    this.config = {
      transport: config.transport,
      userContext: config.userContext,
      palette: config.palette ?? LTC_COLOR_PALETTE,
      windowSize: config.windowSize ?? 4320,
      // `hashOf` is the SHORT-hash accessor — the identity used to
      // cross-reference server-provided sets that are keyed by the 16-hex
      // short hash (block/doge/tip). Position + dedup identity keys on the
      // FULL hash instead; see `keyOf` below.
      hashOf: config.hashOf ?? ((s) => (s as unknown as { h: string }).h),
      containerWidth: config.containerWidth,
      skipAnimationThreshold: config.skipAnimationThreshold ?? SKIP_ANIMATION_NEW_COUNT_THRESHOLD,
      backgroundColor: config.backgroundColor ?? '#0d0d1a',
      fastAnimation: config.fastAnimation ?? false,
      foundBlocks: config.foundBlocks ?? config.onFoundBlocks !== undefined,
      foundBlocksCap: clampFoundBlocksCap(config.foundBlocksCap),
      foundBlocksRefreshMs: typeof config.foundBlocksRefreshMs === 'number'
        && config.foundBlocksRefreshMs >= 0 ? config.foundBlocksRefreshMs : 60_000,
      now: config.now ?? (() => Date.now()),
      layoutParams,
      ...(config.onError       ? { onError:       config.onError       } : {}),
      ...(config.onFoundBlocks ? { onFoundBlocks: config.onFoundBlocks } : {}),
      ...(config.foundBlocksChain !== undefined ? { foundBlocksChain: config.foundBlocksChain } : {}),
      ...(config.containerHeight ? { containerHeight: config.containerHeight } : {}),
      ...(config.minCellSize !== undefined ? { minCellSize: config.minCellSize } : {}),
      ...(config.maxCellSize !== undefined ? { maxCellSize: config.maxCellSize } : {}),
    };
    this.anim = createAnimationController();
    this._effectiveUserContext = { ...config.userContext };
    this._windowSize = this.config.windowSize;
  }

  /** Position + dedup identity key. Prefers the FULL 64-hex hash (H),
   *  falling back to the configured short-hash accessor. DASH share
   *  hashes carry ~11-12 leading zero nibbles, so the 16-hex short has
   *  only ~20 bits of entropy and collides within a single window;
   *  keying eviction/position on the short would collapse the client
   *  window below windowSize and suppress the tail dying animation.
   *  On coins with no short collisions (LTC) H resolves the same share
   *  as h, so this is byte-identical there. */
  private keyOf(s: ShareForClassify): string {
    const full = (s as unknown as { H?: string }).H;
    return full ?? this.config.hashOf(s);
  }

  async start(): Promise<void> {
    if (this._started) return;
    this._started = true;
    this._stopped = false;
    this.abort = new AbortController();
    await Promise.all([this.rebuildWindow(), this.refreshFoundBlocks()]);
    // stop() may have run while the first reads were in flight: it found no
    // timer and no subscription to end, so start neither now.
    if (this._stopped) return;
    this.startFoundBlocksTimer();
    this.subscribe();
  }

  async stop(): Promise<void> {
    if (!this._started) return;
    this._stopped = true;
    this._started = false;  // allow a subsequent start() (toggle support)
    this.abort?.abort();
    if (this._foundTimer !== null) clearInterval(this._foundTimer);
    this._foundTimer = null;
    this.subscription?.unsubscribe();
    this.subscription = null;
    this.anim.reset();
    this.touch();
  }

  /** Monotonic change counter for the static frame. See `_revision`. */
  get revision(): number {
    return this._revision;
  }

  /** Register the single change listener (the DOM adapter uses it to
   *  wake an idle render loop). Pass null to clear. */
  setChangeListener(fn: (() => void) | null): void {
    this._onChange = fn;
  }

  /** Force a full window re-fetch (e.g. operator clicked refresh). */
  async refresh(): Promise<void> {
    if (!this._started || this._stopped) return;
    await Promise.all([this.rebuildWindow(), this.refreshFoundBlocks()]);
  }

  /** Re-read the node's found-block ledger (/recent_blocks and
   *  /recent_merged_blocks) and rebuild the strip. No-op when the
   *  strip is off (foundBlocks) or the transport has neither op. A call
   *  while a read is in flight runs one more read after it. */
  refreshFoundBlocks(): Promise<void> {
    const t = this.config.transport;
    const hasParent = typeof t.fetchRecentBlocks === 'function';
    const hasMerged = typeof t.fetchRecentMergedBlocks === 'function';
    if (!this.config.foundBlocks || (!hasParent && !hasMerged)) return Promise.resolve();
    if (this._foundInFlight !== null) {
      this._foundAgain = true;
      return this._foundInFlight;
    }
    this._foundFetchedAt = this.config.now();
    const signal = this.abort?.signal;
    const opts: RequestOptions = signal !== undefined ? { signal } : {};
    const run = async (): Promise<void> => {
      const [p, m] = await Promise.allSettled([
        hasParent ? t.fetchRecentBlocks!(opts) : Promise.resolve(undefined),
        hasMerged ? t.fetchRecentMergedBlocks!(opts) : Promise.resolve(undefined),
      ]);
      if (this._stopped) return;
      // Not a list (failed or foreign response): keep the previous rows.
      if (p.status === 'fulfilled') {
        this._foundParent = parseFoundBlocks(p.value, this.config.foundBlocksChain) ?? this._foundParent;
      }
      if (m.status === 'fulfilled') this._foundMerged = parseMergedBlocks(m.value) ?? this._foundMerged;
      if (this._foundParent === null && this._foundMerged === null) return;  // nothing loaded yet
      const next = buildFoundBlockStrip([this._foundParent, this._foundMerged], this.config.foundBlocksCap);
      // The first load is reported even when empty, so a host can show
      // "no blocks"; later ones only when the strip changed.
      if (this._foundNotified && sameFoundBlockStrip(next, this._foundBlocks)) return;
      this._foundNotified = true;
      this._foundBlocks = next;
      try {
        this.config.onFoundBlocks?.(next);
      } catch (err) {
        this.emitError(err);
      }
    };
    const done = run().finally(() => {
      this._foundInFlight = null;
      const again = this._foundAgain;
      this._foundAgain = false;
      if (again && !this._stopped) void this.refreshFoundBlocks();
    });
    this._foundInFlight = done;
    return done;
  }

  getState(): Readonly<RealtimeState> {
    return {
      window: this.window,
      animating: this.anim.isRunning(),
      // Read from the controller: tick() dequeues on its own, so a
      // mirror flag here went stale (stayed true forever).
      hasQueued: this.anim.hasQueued(),
      started: this._started,
      shareCount: this.window.shares.length,
      lastAppliedTip: this._lastAppliedTip,
      deltaInFlight: this._deltaInFlight,
      stats: this.currentStats(),
      foundBlocks: this._foundBlocks,
    };
  }

  /** Compute a stat snapshot from the current window. Cached by
   *  tip-hash so repeated polls on the same tip are O(1). */
  private currentStats(): RealtimeStats {
    if (this._statsCache !== null && this._statsTipAtCompute === this._lastAppliedTip) {
      return this._statsCache;
    }
    const threshold = this._effectiveUserContext.shareVersion;
    const myAddr = this._effectiveUserContext.myAddress;
    const s: RealtimeStats = {
      shares: this.window.shares.length,
      chainLength: this.window.chainLength ?? null,
      verified: 0,
      mine: 0,
      stale: 0,
      dead: 0,
      fee: 0,
      v36native: 0,
      v36signaling: 0,
      primaryBlocks: 0,
      dogeBlocks: 0,
    };
    const primarySet = new Set(this.window.primaryBlocks ?? []);
    const dogeSet    = new Set(this.window.dogeBlocks ?? []);
    for (const share of this.window.shares) {
      const h = this.config.hashOf(share);
      if (primarySet.has(h) || share.blk === 1) s.primaryBlocks++;
      if (dogeSet.has(h)) s.dogeBlocks++;
      if (share.s === 2) s.dead++;
      else if (share.s === 1) s.stale++;
      if (share.v) s.verified++;
      if (share.fee) s.fee++;
      if (myAddr !== undefined && myAddr !== '' && share.m === myAddr) s.mine++;
      if (share.V >= threshold) s.v36native++;
      else if (share.dv >= threshold) s.v36signaling++;
    }
    this._statsCache = s;
    this._statsTipAtCompute = this._lastAppliedTip;
    return s;
  }

  /** Return the frame to paint at time `now`. Returns a static frame
   *  (no cells moving) when no animation is running. Returns null if
   *  the window is empty AND there's nothing to paint. */
  currentFrame(now: number): FrameSpec | null {
    const animFrame = this.anim.tick(now);
    if (animFrame !== null) return animFrame;
    // Idle: emit a static frame so the renderer can re-paint on resize.
    return this.buildStaticFrame();
  }

  /** Advance the animation and return its frame at `now`, or null when
   *  no animation is running. Unlike currentFrame() it never builds a
   *  static frame, so an idle caller can skip painting altogether. */
  animationFrame(now: number): FrameSpec | null {
    return this.anim.tick(now);
  }

  /** Return the PPLNS distribution for a specific share, falling back
   *  (per dashboard.html:5647-5663): exact hash match → walk backward
   *  (toward newer shares) for nearest cached entry → pplns_current. */
  getPPLNSForShare(shortHash: string | undefined): readonly PPLNSEntry[] {
    if (shortHash !== undefined && this.window.pplnsByShare) {
      const exact = this.window.pplnsByShare.get(shortHash);
      if (exact !== undefined) return exact;
      // Walk toward head (newer) from share's index.
      const shares = this.window.shares;
      for (let i = 0; i < shares.length; i++) {
        const s = shares[i]!;
        if (this.config.hashOf(s) === shortHash) {
          for (let j = i; j >= 0; j--) {
            const cand = this.config.hashOf(shares[j]!);
            const got = this.window.pplnsByShare.get(cand);
            if (got !== undefined) return got;
          }
          break;
        }
      }
    }
    return this.window.pplnsCurrent ?? [];
  }

  /** Render a static snapshot frame (no animation). */
  buildStaticFrame(): FrameSpec | null {
    const layout = this.updateLayout();
    if (layout.shareCount === 0 && this.window.shares.length === 0) {
      return {
        cells: [],
        particles: [],
        cards: [],
        axisLabels: [],
        axisLines: [],
        backgroundColor: this.config.backgroundColor,
        layout,
      };
    }
    const primarySet = new Set(this.window.primaryBlocks ?? []);
    const dogeSet    = new Set(this.window.dogeBlocks ?? []);
    const tipHash    = this.window.shares.length > 0
      ? this.config.hashOf(this.window.shares[0]!)
      : undefined;
    const cs = layout.cellSize;
    type CF = import('./animator.js').CellFrame;
    const cells: CF[] = this.window.shares.map((s, i): CF => {
      const col = i % layout.cols;
      const row = Math.floor(i / layout.cols);
      const x = layout.marginLeft + col * layout.step;
      const y = row * layout.step;
      const h = this.config.hashOf(s);
      const isLtc = primarySet.has(h) || s.blk === 1;
      const isDoge = dogeSet.has(h);
      let color = getColor(s, this._effectiveUserContext, this.config.palette);
      const mark = blockCellStyle(isLtc, isDoge);
      if (mark) color = mark.color;
      const cell: CF = {
        shareHash: h,
        track: 'wave',
        x, y,
        size: cs,
        color,
        alpha: 1,
      };
      if (mark) { cell.stroke = mark.stroke; cell.blockMark = mark.blockMark; }
      if (h === tipHash && !isLtc && !isDoge) cell.tipMark = true;
      return cell;
    });
    // Hour-axis labels + tick lines (dashboard.html:4705-4740). Skip
    // when shares don't carry timestamps.
    const axis = buildHourAxis(this.window.shares, layout);
    return {
      cells,
      particles: [],
      cards: [],
      axisLabels: axis.labels,
      axisLines: axis.lines,
      backgroundColor: this.config.backgroundColor,
      layout,
    };
  }

  // ── internal ──────────────────────────────────────────────────────

  private updateLayout(): GridLayout {
    const autoFit = this.config.containerHeight !== undefined;
    const layout = computeGridLayout({
      ...this.config.layoutParams,
      shareCount: this.window.shares.length,
      containerWidth: this.config.containerWidth(),
      ...(autoFit ? {
        autoFit: true,
        containerHeight: this.config.containerHeight!(),
        ...(this.config.minCellSize !== undefined
          ? { minCellSize: this.config.minCellSize } : {}),
        ...(this.config.maxCellSize !== undefined
          ? { maxCellSize: this.config.maxCellSize } : {}),
      } : {}),
    });
    this._currentLayout = layout;
    return layout;
  }

  private async rebuildWindow(): Promise<void> {
    try {
      // Capture the pre-fetch window so we can animate the age-out /
      // resync eviction (dying track) exactly as the inline
      // liveRefresh() -> _animate3D(dying) reference did. The Phase B
      // extraction replaced that with an unconditional anim.reset(),
      // which silently dropped the evicted set with no render.
      const oldShares = this.window.shares;
      const oldLayout = this._currentLayout ?? this.updateLayout();
      const signal = this.abort?.signal;
      const opts: RequestOptions = signal !== undefined ? { signal } : {};
      const raw = await this.config.transport.fetchWindow(opts);
      const shares = this.extractShares(raw);
      const tip = shares.length > 0 ? this.config.hashOf(shares[0]!) : undefined;
      const meta = this.extractMeta(raw);
      // Adopt the server's window cap (server truth) so cap-overflow
      // eviction detection agrees with the backend, not a static default.
      if (raw !== null && typeof raw === 'object') {
        const ws = (raw as { window_size?: unknown }).window_size;
        if (typeof ws === 'number' && ws > 0) this._windowSize = ws;
      }
      // Adopt server-provided my_address when the caller didn't supply
      // one — matches inline dashboard.html's behaviour so "mine"
      // colouring works out-of-the-box.
      const callerAddr = this.config.userContext.myAddress;
      if ((callerAddr === undefined || callerAddr === '')
          && raw !== null && typeof raw === 'object') {
        const sa = (raw as { my_address?: unknown }).my_address;
        if (typeof sa === 'string' && sa.length > 0) {
          this._effectiveUserContext = {
            ...this._effectiveUserContext,
            myAddress: sa,
          };
        }
      }
      this.window = {
        shares,
        ...(tip !== undefined ? { tip } : {}),
        ...meta,
      };
      this._lastAppliedTip = tip ?? null;
      this._statsCache = null;  // invalidate cache for new window
      this.animateRebuildDiff(oldShares, oldLayout, shares);
      this.touch();
    } catch (err) {
      this.emitError(err);
    }
  }

  /** Animate the transition from a previous full window to a freshly
   *  fetched one (used by cold-start refresh, operator refresh(), and
   *  fork-switch reorgs). Direct port of the inline liveRefresh() ->
   *  _animate3D(dying) semantics: shares present in `oldShares` but not
   *  the new window play the animator's dying track (rise/hold/dissolve
   *  + ash); genuinely new shares play the born track. Cold start (no
   *  previous window) and bulk changes (>= skipAnimationThreshold)
   *  fall back to a silent reset, matching the inline newCount>=100
   *  branch. */
  private animateRebuildDiff(
    oldShares: readonly ShareForClassify[],
    oldLayout: GridLayout,
    newShares: readonly ShareForClassify[],
  ): void {
    if (oldShares.length === 0) { this.anim.reset(); return; }
    const oldSet = new Set(oldShares.map((s) => this.keyOf(s)));
    const newSet = new Set(newShares.map((s) => this.keyOf(s)));
    const evictedHashes: string[] = [];
    for (const h of oldSet) if (!newSet.has(h)) evictedHashes.push(h);
    const addedHashes: string[] = [];
    for (const h of newSet) if (!oldSet.has(h)) addedHashes.push(h);
    if (evictedHashes.length === 0 && addedHashes.length === 0) {
      this.anim.reset();
      return;
    }
    const threshold = this.config.skipAnimationThreshold;
    if (evictedHashes.length >= threshold || addedHashes.length >= threshold) {
      // Bulk refresh — skip animation and render the new static state.
      this.anim.reset();
      return;
    }
    const newLayout = this.updateLayout();
    const pplnsOf = this.buildPplnsOf(oldShares, newShares);
    const plan = buildAnimationPlan({
      oldShares,
      newShares,
      addedHashes,
      evictedHashes,
      oldLayout,
      newLayout,
      userContext: this._effectiveUserContext,
      palette: this.config.palette,
      hashOf: this.config.hashOf,
      keyOf: (s) => this.keyOf(s),
      fast: this.config.fastAnimation,
      ...(pplnsOf ? { pplnsOf } : {}),
      primaryBlockHashes: new Set(this.window.primaryBlocks ?? []),
      dogeBlockHashes:    new Set(this.window.dogeBlocks ?? []),
      ...(this.window.tip !== undefined ? { tipHash: this.window.tip } : {}),
    });
    // A full rebuild replaces the window wholesale, so start a fresh
    // animation rather than queueing behind a prior plan, and drop any
    // plan still queued against the old window (it would otherwise
    // play after this one ends).
    this.anim.reset();
    this.anim.start(plan, this.nowMs());
  }

  /** Per-share PPLNS weight fraction across the union of two share
   *  sets, used for dying/born card "X.XXX%" text. Returns undefined
   *  when no share carries a usable difficulty (cards then show "--").
   *  Reference dashboard.html:4921-4951 + bitsToDifficulty (:5875). */
  private buildPplnsOf(
    a: readonly ShareForClassify[],
    b: readonly ShareForClassify[],
  ): ((s: ShareForClassify) => number) | undefined {
    const diffOf = (s: ShareForClassify): number => {
      const bits = (s as unknown as { b?: number }).b;
      return typeof bits === 'number' ? bitsToDifficulty(bits) : 0;
    };
    let totalDiff = 0;
    for (const s of a) totalDiff += diffOf(s);
    for (const s of b) totalDiff += diffOf(s);
    if (!(totalDiff > 0)) return undefined;
    return (s: ShareForClassify): number => diffOf(s) / totalDiff;
  }

  /** Capture optional top-level metadata from window / delta
   *  responses: chain_length, blocks, doge_blocks, pplns_current,
   *  pplns. Returns only defined fields so exactOptionalPropertyTypes
   *  stays happy. */
  private extractMeta(raw: unknown): {
    chainLength?: number;
    primaryBlocks?: readonly string[];
    dogeBlocks?: readonly string[];
    pplnsCurrent?: readonly PPLNSEntry[];
    pplnsByShare?: ReadonlyMap<string, readonly PPLNSEntry[]>;
  } {
    if (raw === null || typeof raw !== 'object') return {};
    const obj = raw as Record<string, unknown>;
    const out: {
      chainLength?: number;
      primaryBlocks?: readonly string[];
      dogeBlocks?: readonly string[];
      pplnsCurrent?: readonly PPLNSEntry[];
      pplnsByShare?: ReadonlyMap<string, readonly PPLNSEntry[]>;
    } = {};
    if (typeof obj.chain_length === 'number') out.chainLength = obj.chain_length;
    if (Array.isArray(obj.blocks)) {
      out.primaryBlocks = obj.blocks.filter((x): x is string => typeof x === 'string');
    }
    if (Array.isArray(obj.doge_blocks)) {
      out.dogeBlocks = obj.doge_blocks.filter((x): x is string => typeof x === 'string');
    }
    if (obj.pplns_current !== undefined) {
      const parsed = parsePPLNS(obj.pplns_current);
      if (parsed.length > 0) out.pplnsCurrent = parsed;
    }
    if (obj.pplns !== null && typeof obj.pplns === 'object' && !Array.isArray(obj.pplns)) {
      const m = new Map<string, readonly PPLNSEntry[]>();
      for (const [shortHash, payload] of Object.entries(obj.pplns as Record<string, unknown>)) {
        const parsed = parsePPLNS(payload);
        if (parsed.length > 0) m.set(shortHash, parsed);
      }
      if (m.size > 0) out.pplnsByShare = m;
    }
    return out;
  }

  private subscribe(): void {
    if (this.subscription !== null) this.subscription.unsubscribe();
    this.subscription = this.config.transport.subscribeStream(
      (ev) => this.onTip(ev),
      (err) => this.emitError(err),
      () => this.onReconnect(),
    );
  }

  private onTip(ev: TipEvent): void {
    if (this._stopped) return;
    if (ev.hash === this._lastAppliedTip) return;  // dedup
    if (ev.hash === this._pendingTip) return;      // dedup in-flight
    this._pendingTip = ev.hash;
    if (this._deltaInFlight) return;                // coalesce: one request at a time
    void this.fetchAndApply();
  }

  private async onReconnect(): Promise<void> {
    if (this._stopped) return;
    if (this.config.now() - this._foundFetchedAt >= FOUND_BLOCKS_RECONNECT_GAP_MS) {
      void this.refreshFoundBlocks();
    }
    // Catch-up per delta v1 §A.3 — fetch tip, apply if changed.
    try {
      const signal = this.abort?.signal;
      const opts: RequestOptions = signal !== undefined ? { signal } : {};
      const tipRaw = await this.config.transport.fetchTip(opts);
      const hash = (tipRaw as { hash?: unknown } | null)?.hash;
      if (typeof hash === 'string' && hash !== this._lastAppliedTip) {
        this._pendingTip = hash;
        if (!this._deltaInFlight) void this.fetchAndApply();
      }
    } catch (err) {
      this.emitError(err);
    }
  }

  private async fetchAndApply(): Promise<void> {
    if (this._stopped) return;
    if (this._deltaInFlight) return;
    const pendingAtStart = this._pendingTip;
    if (pendingAtStart === null) return;
    const since = this.window.tip;
    if (since === undefined) {
      // No baseline to delta against — rebuild the whole window.
      this._deltaInFlight = true;
      try {
        await this.rebuildWindow();
      } finally {
        this._deltaInFlight = false;
        this._pendingTip = null;
      }
      return;
    }
    this._deltaInFlight = true;
    try {
      const signal = this.abort?.signal;
      const opts: RequestOptions = signal !== undefined ? { signal } : {};
      const raw = await this.config.transport.fetchDelta(since, opts);
      this.applyDelta(raw);
    } catch (err) {
      this.emitError(err);
    } finally {
      this._deltaInFlight = false;
    }
    // If another tip arrived while we were fetching, drain it.
    if (this._pendingTip !== null && this._pendingTip !== pendingAtStart) {
      void this.fetchAndApply();
    } else {
      this._pendingTip = null;
    }
  }

  private applyDelta(raw: unknown): void {
    this.maybeRefreshFoundBlocks(raw);
    const delta = this.normaliseDelta(raw);
    // Adopt the server's window cap (server truth) before merging, so
    // cap-overflow eviction detection uses the backend's window_size
    // rather than a static default — mirrors the inline path.
    if (delta.window_size !== undefined && delta.window_size > 0) {
      this._windowSize = delta.window_size;
    }
    const merge = mergeDelta(this.window, delta, { windowSize: this._windowSize });

    if (merge.forkSwitch) {
      // Reorg. The fork_switch delta is server-capped (≈200 shares), so
      // merging it in place would shrink the window; instead re-fetch
      // the full window. rebuildWindow() now diffs the previous window
      // against the fresh one and plays the animator's dying track for
      // the evicted set — restoring the proven inline
      // liveRefresh() -> _animate3D(dying) behaviour the Phase B
      // extraction dropped (it early-returned to a silent rebuild that
      // discarded the evicted set mergeDelta computes for this case).
      // Leave this.window as the true pre-reorg window until
      // rebuildWindow captures it as `oldShares`.
      void this.rebuildWindow();
      return;
    }

    const oldShares = this.window.shares;
    const oldLayout = this._currentLayout ?? this.updateLayout();

    // Swap state. Re-capture any top-level meta from the delta body
    // (chain_length + block lists + pplns — spec §5.3 keeps them
    // mirrored). PPLNS maps merge additively: delta entries win;
    // prior entries survive if not overridden.
    const deltaMeta = this.extractMeta(raw);
    let mergedPplnsByShare: ReadonlyMap<string, readonly PPLNSEntry[]> | undefined;
    if (deltaMeta.pplnsByShare !== undefined || this.window.pplnsByShare !== undefined) {
      const combined = new Map<string, readonly PPLNSEntry[]>();
      if (this.window.pplnsByShare !== undefined) {
        for (const [h, e] of this.window.pplnsByShare) combined.set(h, e);
      }
      if (deltaMeta.pplnsByShare !== undefined) {
        for (const [h, e] of deltaMeta.pplnsByShare) combined.set(h, e);
      }
      // Bound growth: cap at 2 × windowSize (matches architecture doc
      // §2 "up to 10000 entries" with the LRU rule from delta v1 §C.2).
      const cap = this.config.windowSize * 2;
      if (combined.size > cap) {
        const toDrop = combined.size - cap;
        const it = combined.keys();
        for (let i = 0; i < toDrop; i++) {
          const k = it.next();
          if (k.done) break;
          combined.delete(k.value);
        }
      }
      mergedPplnsByShare = combined;
    }
    const newTip = merge.tip;
    const newShares = merge.shares as readonly ShareForClassify[];
    this.window = {
      shares: newShares,
      ...(newTip !== undefined ? { tip: newTip } : {}),
      ...(deltaMeta.chainLength !== undefined
          ? { chainLength: deltaMeta.chainLength }
          : this.window.chainLength !== undefined
          ? { chainLength: this.window.chainLength }
          : {}),
      ...(deltaMeta.primaryBlocks !== undefined
          ? { primaryBlocks: deltaMeta.primaryBlocks }
          : this.window.primaryBlocks !== undefined
          ? { primaryBlocks: this.window.primaryBlocks }
          : {}),
      ...(deltaMeta.dogeBlocks !== undefined
          ? { dogeBlocks: deltaMeta.dogeBlocks }
          : this.window.dogeBlocks !== undefined
          ? { dogeBlocks: this.window.dogeBlocks }
          : {}),
      ...(deltaMeta.pplnsCurrent !== undefined
          ? { pplnsCurrent: deltaMeta.pplnsCurrent }
          : this.window.pplnsCurrent !== undefined
          ? { pplnsCurrent: this.window.pplnsCurrent }
          : {}),
      ...(mergedPplnsByShare !== undefined ? { pplnsByShare: mergedPplnsByShare } : {}),
    };
    this._lastAppliedTip = newTip ?? null;
    this._statsCache = null;  // invalidate cache after merge
    // The listener only schedules a repaint, so it is safe to fire
    // before the animation (if any) is started below.
    this.touch();

    if (merge.added.length === 0 && merge.evicted.length === 0) {
      // Tip advance with no window-visible change — skip animation.
      return;
    }

    if (merge.added.length >= this.config.skipAnimationThreshold) {
      // Bulk update — skip animation, reset the animator so the next
      // idle frame renders the new static state.
      this.anim.reset();
      return;
    }

    const newLayout = this.updateLayout();
    // Per-share PPLNS weight fraction across the union of old and new
    // shares so dying/born card text reads "X.XXX%".
    const pplnsOf = this.buildPplnsOf(oldShares, this.window.shares);

    const plan = buildAnimationPlan({
      oldShares,
      newShares: this.window.shares,
      addedHashes: merge.added.map((s) => this.keyOf(s)),
      evictedHashes: [...merge.evicted],
      oldLayout,
      newLayout,
      userContext: this._effectiveUserContext,
      palette: this.config.palette,
      hashOf: this.config.hashOf,
      keyOf: (s) => this.keyOf(s),
      fast: this.config.fastAnimation,
      ...(pplnsOf ? { pplnsOf } : {}),
      primaryBlockHashes: new Set(this.window.primaryBlocks ?? []),
      dogeBlockHashes:    new Set(this.window.dogeBlocks ?? []),
      ...(this.window.tip !== undefined ? { tipHash: this.window.tip } : {}),
    });

    if (this.anim.isRunning()) {
      this.anim.queueNext(plan);
    } else {
      this.anim.start(plan, this.nowMs());
    }
  }

  /** On a tip: re-read the found-block ledger when the delta names a
   *  block share the window did not, or foundBlocksRefreshMs passed
   *  since the last read (status changes such as pending -> confirmed
   *  arrive this way). */
  /** The refresh timer (see foundBlocksRefreshMs): checks every
   *  min(interval, 5 s) and reads once the interval has passed since the
   *  last read. Not started when the strip is off or the interval is 0. */
  private startFoundBlocksTimer(): void {
    const t = this.config.transport;
    const ms = this.config.foundBlocksRefreshMs;
    if (!this.config.foundBlocks || ms <= 0 || this._foundTimer !== null) return;
    if (typeof t.fetchRecentBlocks !== 'function' && typeof t.fetchRecentMergedBlocks !== 'function') return;
    this._foundTimer = setInterval(() => {
      if (!this._stopped && this.config.now() - this._foundFetchedAt >= ms) void this.refreshFoundBlocks();
    }, Math.min(ms, FOUND_BLOCKS_TIMER_TICK_MS));
    // Never keep a non-browser host (tests, SSR) alive on this timer.
    (this._foundTimer as unknown as { unref?: () => void }).unref?.();
  }

  private maybeRefreshFoundBlocks(raw: unknown): void {
    const known = new Set([...(this.window.primaryBlocks ?? []), ...(this.window.dogeBlocks ?? [])]);
    let fresh = false;
    if (raw !== null && typeof raw === 'object') {
      const { blocks, doge_blocks } = raw as { blocks?: unknown; doge_blocks?: unknown };
      for (const list of [blocks, doge_blocks]) {
        if (Array.isArray(list) && list.some((h) => typeof h === 'string' && !known.has(h))) fresh = true;
      }
    }
    if (fresh || this.config.now() - this._foundFetchedAt >= this.config.foundBlocksRefreshMs) {
      void this.refreshFoundBlocks();
    }
  }

  private extractShares(raw: unknown): readonly ShareForClassify[] {
    if (raw === null || typeof raw !== 'object') return [];
    const arr = (raw as { shares?: unknown }).shares;
    if (!Array.isArray(arr)) return [];
    return arr as readonly ShareForClassify[];
  }

  private normaliseDelta(raw: unknown): DeltaPayload<ShareForClassify> {
    if (raw === null || typeof raw !== 'object') {
      return { shares: [] };
    }
    const obj = raw as Record<string, unknown>;
    const shares = Array.isArray(obj.shares) ? (obj.shares as ShareForClassify[]) : [];
    const out: DeltaPayload<ShareForClassify> = { shares };
    if (typeof obj.tip === 'string') out.tip = obj.tip;
    if (typeof obj.window_size === 'number') out.window_size = obj.window_size;
    if (obj.fork_switch === true) out.fork_switch = true;
    return out;
  }

  private touch(): void {
    this._revision++;
    this._onChange?.();
  }

  private emitError(err: unknown): void {
    if (!this.config.onError) return;
    const error = (typeof err === 'object' && err !== null && 'type' in err)
      ? err as ExplorerError
      : { type: 'internal', message: 'realtime error', cause: err } as ExplorerError;
    this.config.onError(error);
  }

  private nowMs(): number {
    return typeof performance !== 'undefined' ? performance.now() : Date.now();
  }
}

// ── DOM adapter ───────────────────────────────────────────────────

export interface RealtimeDOMOptions extends RealtimeConfig {
  canvas: HTMLCanvasElement;
  /** Element the found-block strip (#946) is rendered into. Omit to
   *  render none (getState().foundBlocks still has the entries). */
  foundBlocksContainer?: HTMLElement;
  /** Transaction-explorer URL prefix per chain symbol, for the strip's
   *  coinbase txid links (the node's currency_info tx_explorer_url_prefix). */
  foundBlocksTxExplorer?: Readonly<Record<string, string>>;
  /** Optional override; defaults to window.devicePixelRatio. */
  getDevicePixelRatio?: () => number;
}

export interface RealtimeController {
  start(): Promise<void>;
  stop(): Promise<void>;
  refresh(): Promise<void>;
  getState(): Readonly<RealtimeState>;
  /** Re-read the node's found-block ledger now. */
  refreshFoundBlocks(): Promise<void>;
  /** PPLNS distribution for a specific share (hover-zoom lookup). */
  getPPLNSForShare(shortHash: string | undefined): readonly PPLNSEntry[];
  /** Index into getState().window.shares of the cell under (x, y),
   *  in CSS px relative to the canvas, or null. Hit-tests against the
   *  layout that was last PAINTED, so it always agrees with what the
   *  operator sees (auto-fit cell size included). */
  cellAtPoint(x: number, y: number): number | null;
  /** The grid layout of the last painted frame, or null before the
   *  first paint. */
  getLayout(): GridLayout | null;
  /** Request one repaint of an idle canvas (e.g. after the host
   *  changed the container's size by means no resize event reports). */
  invalidate(): void;
}

/** Idle repaint cadence for the wall-clock hour axis. */
const AXIS_CLOCK_MS = 60_000;

export function createRealtime(opts: RealtimeDOMOptions): RealtimeController {
  const stripEl = opts.foundBlocksContainer;
  const orchestrator = new RealtimeOrchestrator(stripEl === undefined ? opts : {
    ...opts,
    onFoundBlocks: (entries) => {
      renderFoundBlockStrip(stripEl, entries,
        opts.foundBlocksTxExplorer !== undefined ? { txExplorer: opts.foundBlocksTxExplorer } : {});
      opts.onFoundBlocks?.(entries);
    },
  });
  const renderer: GridRenderer = createGridRenderer(opts.canvas);
  const ctx2d = opts.canvas.getContext('2d');
  if (ctx2d === null) throw new Error('createRealtime: canvas context unavailable');
  const getDpr = opts.getDevicePixelRatio ?? (() => window.devicePixelRatio || 1);
  let raf: number | null = null;
  let stopped = true;
  // Key of the static frame on the canvas; null forces the next idle
  // tick to paint (set after every animation frame and by invalidate).
  let paintedKey: string | null = null;
  let paintedLayout: GridLayout | null = null;
  let cssW = -1, cssH = -1, backingW = -1, backingH = -1;
  let resizeObserver: { disconnect(): void } | null = null;
  // The static frame's hour-axis labels are computed from wall-clock
  // age, so a quiet chain still gets one repaint a minute.
  let clockTimer: ReturnType<typeof setInterval> | null = null;

  const schedule = (): void => {
    if (stopped || raf !== null) return;
    raf = window.requestAnimationFrame(loop);
  };

  const staticKey = (dpr: number): string => {
    const h = opts.containerHeight ? opts.containerHeight() : -1;
    return `${orchestrator.revision}|${opts.containerWidth()}|${h}|${dpr}`;
  };

  const paint = (frame: FrameSpec, dpr: number): void => {
    const { cssWidth, cssHeight } = frame.layout;
    if (cssWidth !== cssW || cssHeight !== cssH) {
      opts.canvas.style.width = `${cssWidth}px`;
      opts.canvas.style.height = `${cssHeight}px`;
      cssW = cssWidth; cssH = cssHeight;
    }
    // Assigning canvas.width/height reallocates and clears the backing
    // store, so only do it when the size really changes. Every paint
    // program starts with setTransform + a full background fill, so an
    // unchanged backing store needs no clearing.
    const bw = Math.round(cssWidth * dpr);
    const bh = Math.round(cssHeight * dpr);
    if (bw !== backingW || bh !== backingH) {
      opts.canvas.width = bw;
      opts.canvas.height = bh;
      backingW = bw; backingH = bh;
    }
    const program: PaintCommand[] = buildAnimatedPaintProgram(frame, dpr);
    executePaintProgram(ctx2d as unknown as import('./grid-paint.js').CanvasLike, program);
    paintedLayout = frame.layout;
  };

  // rAF runs only while something changes: an animation is in flight,
  // or the static frame's inputs (orchestrator revision, container size,
  // DPR) differ from what is on the canvas. An idle canvas costs nothing.
  const loop = (now: number): void => {
    raf = null;
    if (stopped) return;
    const dpr = getDpr();
    const animFrame = orchestrator.animationFrame(now);
    if (animFrame !== null) {
      paint(animFrame, dpr);
      paintedKey = null;  // repaint the settled static frame after the last tick
      schedule();
      return;
    }
    const key = staticKey(dpr);
    if (key === paintedKey) return;  // nothing changed: let the loop stop
    const frame = orchestrator.buildStaticFrame();
    if (frame !== null) paint(frame, dpr);
    paintedKey = key;
  };

  const onResize = (): void => schedule();

  /** Undo everything start() attached (also when start() fails). */
  const detach = (): void => {
    stopped = true;
    if (raf !== null) window.cancelAnimationFrame(raf);
    raf = null;
    if (typeof window.removeEventListener === 'function') {
      window.removeEventListener('resize', onResize);
    }
    resizeObserver?.disconnect();
    resizeObserver = null;
    if (clockTimer !== null) clearInterval(clockTimer);
    clockTimer = null;
    orchestrator.setChangeListener(null);
  };

  return {
    async start() {
      stopped = false;
      paintedKey = null;
      orchestrator.setChangeListener(schedule);
      if (typeof window.addEventListener === 'function') {
        window.addEventListener('resize', onResize);
      }
      const RO = (globalThis as unknown as { ResizeObserver?: new (cb: () => void) => {
        observe(el: Element): void; disconnect(): void;
      } }).ResizeObserver;
      const container = opts.canvas.parentElement;
      if (RO !== undefined && container !== null && resizeObserver === null) {
        const ro = new RO(onResize);
        ro.observe(container);
        resizeObserver = ro;
      }
      if (clockTimer === null) {
        clockTimer = setInterval(() => { paintedKey = null; schedule(); }, AXIS_CLOCK_MS);
        // Never keep a non-browser host (tests, SSR) alive on this timer.
        (clockTimer as unknown as { unref?: () => void }).unref?.();
      }
      try {
        await orchestrator.start();
      } catch (err) {
        detach();  // a failed start leaves no listener, observer or timer behind
        throw err;
      }
      schedule();
    },
    async stop() {
      detach();
      await orchestrator.stop();
      renderer.destroy();
    },
    refresh: () => orchestrator.refresh(),
    getState: () => orchestrator.getState(),
    refreshFoundBlocks: () => orchestrator.refreshFoundBlocks(),
    getPPLNSForShare: (h) => orchestrator.getPPLNSForShare(h),
    cellAtPoint(x, y) {
      return paintedLayout === null ? null : cellAtPoint(paintedLayout, x, y);
    },
    getLayout: () => paintedLayout,
    invalidate() {
      paintedKey = null;
      schedule();
    },
  };
}

// ── Plugin ────────────────────────────────────────────────────────

export const RealtimePlugin: PluginDescriptor = {
  id: 'explorer.realtime.default',
  version: '1.0.0',
  sdk: '^1.0',
  kind: 'loader',
  provides: ['realtime.orchestrator'],
  slots: ['explorer.data.realtime'],
  priority: 0,
  capabilities: {
    'realtime.orchestrator': { RealtimeOrchestrator, createRealtime },
  },
};
