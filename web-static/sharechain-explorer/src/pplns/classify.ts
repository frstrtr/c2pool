// Default LTC-family version-badge config. Coin descriptors may pass
// their own palette + classify. Per
// frstrtr/the/docs/c2pool-pplns-view-module-task.md §4.3.

import type {
  PplnsMiner,
  PplnsSnapshot,
  VersionBadgeConfig,
  CoinPplnsDescriptor,
} from './types.js';

export const LTC_VERSION_BADGES: VersionBadgeConfig = {
  palette: Object.freeze({
    v36:         { label: 'V36',      color: '#66bb6a', severity: 'ok' },
    'v35-to-v36': { label: 'V35\u2192V36', color: '#4dd0e1', severity: 'signaling' },
    'v35-only':  { label: 'V35 ONLY', color: '#ff6b6b', severity: 'warn' },
    unknown:     { label: '?',        color: '#555577', severity: 'muted' },
  }),
  classify(miner: Pick<PplnsMiner, 'version' | 'desiredVersion'>): string {
    const v = miner.version;
    const dv = miner.desiredVersion;
    if (typeof v !== 'number') return 'unknown';
    if (v >= 36) return 'v36';
    if (typeof dv === 'number' && dv >= 36) return 'v35-to-v36';
    return 'v35-only';
  },
};

/** Default LTC + DOGE merged descriptor. Coins like Dash override
 *  with `mergedChains: []`. */
export const LTC_COIN_PPLNS_DESCRIPTOR: CoinPplnsDescriptor = {
  mergedChains: [
    Object.freeze({
      symbol: 'DOGE',
      displayLabel: 'Dogecoin',
      color: '#ffd700',
      tooltipLabel: 'DOGE',
      addressExplorer: 'https://blockchair.com/dogecoin/address/',
    }),
  ],
  versionBadges: LTC_VERSION_BADGES,
  formatHashrate: formatHashrate,
  addressExplorer: 'https://blockchair.com/litecoin/address/',
};

// ── Dash family ──────────────────────────────────────────────────────
// DASH's share version is the network's: V16 on the p2pool-dash network,
// V36 on the v36 network (impl/dash/share_check.hpp: the chain admits the
// one type CoinParams::current_share_version names). No signalling
// boundary is active, so the badges are two states named after the live
// version: current (>= live) and below it. The live version is the one the
// node reports for the snapshot's miners (coinForSnapshot); V16 until one
// is reported. Same labels as dashboard.html liveShareVersionDescriptor.

/** Badges named after the live share version `live`. Keys do not depend
 *  on `live`, so a version filter survives a relabel. */
export function liveVersionBadges(live: number): VersionBadgeConfig {
  return {
    palette: Object.freeze({
      current: { label: `V${live}`,       color: '#66bb6a', severity: 'ok' },
      stale:   { label: `BELOW V${live}`, color: '#ff6b6b', severity: 'warn' },
      unknown: { label: '?',              color: '#555577', severity: 'muted' },
    }),
    classify(miner: Pick<PplnsMiner, 'version' | 'desiredVersion'>): string {
      const v = miner.version;
      if (typeof v !== 'number') return 'unknown';
      return v >= live ? 'current' : 'stale';
    },
  };
}

export const DASH_VERSION_BADGES: VersionBadgeConfig = liveVersionBadges(16);

export const DASH_COIN_PPLNS_DESCRIPTOR: CoinPplnsDescriptor = {
  // Dash is solo-merged or stand-alone; no auxiliary chains feed back
  // into its PPLNS payouts under c2pool-dash.
  mergedChains: [],
  versionBadges: DASH_VERSION_BADGES,
  liveVersionBadges,
  formatHashrate: formatHashrate,
  addressExplorer: 'https://blockchair.com/dash/address/',
};

// ── Stand-alone coins with NO merged child ───────────────────────────
// BTC/DGB/BCH mine no auxiliary chain that feeds back into their PPLNS
// payouts. DGB is scrypt and could in principle merge-mine DOGE, but this
// fork rejected the DOGE header-feed at the AuxPoW gate (NMC #980), so DGB
// declares no merged child like the others. These exist so the registry
// resolves them to an EMPTY-mergedChains descriptor instead of falling
// back to the DOGE-bearing LTC descriptor and rendering a spurious DOGE
// row on a coin that has no merged mining.

// A minimal, coin-agnostic badge config for stand-alone coins that have
// no active version-signaling boundary. Purely cosmetic; never implies a
// merged child.
export const STANDALONE_VERSION_BADGES: VersionBadgeConfig = {
  palette: Object.freeze({
    known:   { label: 'OK', color: '#66bb6a', severity: 'ok' },
    unknown: { label: '?',  color: '#555577', severity: 'muted' },
  }),
  classify(miner: Pick<PplnsMiner, 'version' | 'desiredVersion'>): string {
    return typeof miner.version === 'number' ? 'known' : 'unknown';
  },
};

export const BTC_COIN_PPLNS_DESCRIPTOR: CoinPplnsDescriptor = {
  mergedChains: [],
  versionBadges: STANDALONE_VERSION_BADGES,
  formatHashrate: formatHashrate,
  addressExplorer: 'https://blockchair.com/bitcoin/address/',
};

export const DGB_COIN_PPLNS_DESCRIPTOR: CoinPplnsDescriptor = {
  mergedChains: [],
  versionBadges: STANDALONE_VERSION_BADGES,
  formatHashrate: formatHashrate,
  addressExplorer: 'https://digiexplorer.info/address/',
};

export const BCH_COIN_PPLNS_DESCRIPTOR: CoinPplnsDescriptor = {
  mergedChains: [],
  versionBadges: STANDALONE_VERSION_BADGES,
  formatHashrate: formatHashrate,
  addressExplorer: 'https://blockchair.com/bitcoin-cash/address/',
};

// DOGE as a PRIMARY node (scrypt, aux-of-LTC that can also run stand-alone).
// It rides the LTC-family V35->V36 sharechain, so it reuses LTC_VERSION_BADGES;
// it declares NO merged child of its own. Without this entry a DOGE-primary
// node degrades to GENERIC and renders no DOGE address explorer.
export const DOGE_COIN_PPLNS_DESCRIPTOR: CoinPplnsDescriptor = {
  mergedChains: [],
  versionBadges: LTC_VERSION_BADGES,
  formatHashrate: formatHashrate,
  addressExplorer: 'https://blockchair.com/dogecoin/address/',
};

// NMC (SHA256d AuxPoW child under BTC). No primary c2pool binary today, but a
// registry entry keeps a merged-NMC display from degrading to GENERIC (no
// address explorer). Blockchair does not list Namecoin; Tokenview is a live
// NMC explorer (namecoin.org "Blockchain Explorers").
export const NMC_COIN_PPLNS_DESCRIPTOR: CoinPplnsDescriptor = {
  mergedChains: [],
  versionBadges: STANDALONE_VERSION_BADGES,
  formatHashrate: formatHashrate,
  addressExplorer: 'https://nmc.tokenview.io/en/address/',
};

// Fallback for a coin that is specified but not in the registry: NEVER
// resurrect LTC's DOGE row. A truly unknown coin has no declared merged
// child, so it degrades to an empty-mergedChains descriptor.
export const GENERIC_COIN_PPLNS_DESCRIPTOR: CoinPplnsDescriptor = {
  mergedChains: [],
  versionBadges: STANDALONE_VERSION_BADGES,
  formatHashrate: formatHashrate,
};

/** The share version the node reports for a snapshot: the highest
 *  `version` any miner carries. Undefined when none carries one. */
export function reportedShareVersion(
  snapshot: Pick<PplnsSnapshot, 'miners'> | null | undefined,
): number | undefined {
  let live: number | undefined;
  for (const m of snapshot?.miners ?? []) {
    const v = m.version;
    if (typeof v === 'number' && Number.isFinite(v) && v > 0 && (live === undefined || v > live)) {
      live = v;
    }
  }
  return live;
}

/** The descriptor a snapshot renders with: a coin whose badges follow the
 *  live share version (DASH) gets them named after the version the node
 *  reports; every other descriptor is returned unchanged. */
export function coinForSnapshot(
  coin: CoinPplnsDescriptor,
  snapshot: Pick<PplnsSnapshot, 'miners'> | null | undefined,
): CoinPplnsDescriptor {
  if (coin.liveVersionBadges === undefined) return coin;
  const live = reportedShareVersion(snapshot);
  if (live === undefined) return coin;
  return { ...coin, versionBadges: coin.liveVersionBadges(live) };
}

/** Default hashrate formatter: pick unit so the mantissa is ∈ [1,1000).
 *  Caps at P (petahash). Returns "0" for non-positive input. */
export function formatHashrate(hps: number): string {
  if (!(hps > 0)) return '0 H/s';
  const units = ['H/s', 'KH/s', 'MH/s', 'GH/s', 'TH/s', 'PH/s'];
  let idx = 0;
  let v = hps;
  while (v >= 1000 && idx < units.length - 1) {
    v /= 1000;
    idx++;
  }
  const digits = v >= 100 ? 0 : v >= 10 ? 1 : 2;
  return `${v.toFixed(digits)} ${units[idx]}`;
}

// -- Coin registry (task #111 coin-agnostic) -------------------------
// Maps a coin symbol to its PPLNS descriptor so a view renders the node's
// actual coin instead of a compile-time LTC hardcode. Match is
// case-insensitive; an unknown or absent coin falls back to the LTC
// descriptor (the historical default) so a mis-config degrades to prior
// behaviour rather than a blank view.
export const COIN_PPLNS_DESCRIPTORS: Readonly<Record<string, CoinPplnsDescriptor>> =
  Object.freeze({
    LTC:  LTC_COIN_PPLNS_DESCRIPTOR,
    DASH: DASH_COIN_PPLNS_DESCRIPTOR,
    BTC:  BTC_COIN_PPLNS_DESCRIPTOR,
    DGB:  DGB_COIN_PPLNS_DESCRIPTOR,
    BCH:  BCH_COIN_PPLNS_DESCRIPTOR,
    DOGE: DOGE_COIN_PPLNS_DESCRIPTOR,
    NMC:  NMC_COIN_PPLNS_DESCRIPTOR,
  });

export function descriptorForCoin(
  coin: string | null | undefined,
): CoinPplnsDescriptor {
  if (typeof coin !== "string" || coin.length === 0) {
    // No coin resolvable at all: keep the historical LTC default so the
    // primary LTC deployment (which may omit an explicit coin) still shows
    // its DOGE row.
    return LTC_COIN_PPLNS_DESCRIPTOR;
  }
  // A specified coin that is not registered degrades to a NON-merged
  // generic descriptor — never the DOGE-bearing LTC one — so an unknown
  // coin cannot resurrect the DOGE row.
  return COIN_PPLNS_DESCRIPTORS[coin.toUpperCase()] ?? GENERIC_COIN_PPLNS_DESCRIPTOR;
}
