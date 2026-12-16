/**
 * P2Pool Multi-Pool Dashboard Support
 * 
 * Enables a single dashboard UI to switch between multiple p2pool instances
 * (e.g., LTC and DGB running on different ports). Pool configurations are
 * stored in localStorage. The active pool's API base URL is used for all
 * d3.json() calls via a transparent override.
 *
 * Usage: Include this script AFTER d3.js but BEFORE any dashboard code.
 *        <script src="multipool.js"></script>
 *
 * The script:
 *  1. Auto-detects the current pool from /web/currency_info
 *  2. Renders pool selector tabs in the #pool-tabs container
 *  3. Overrides d3.json() to prepend the active pool's API base URL
 *  4. Provides pool configuration management (add/remove/switch)
 */
(function() {
    'use strict';

    var STORAGE_KEY = 'p2pool_multipool_config';
    var _origD3Json = d3.json.bind(d3);

    // ── API Base URL ─────────────────────────────────────────────────────
    // Empty string = same origin (default). Set to 'http://host:port' for
    // cross-origin pools (requires CORS headers, already present in web.py).
    window.multipoolApiBase = '';

    // ── Pinned API base (?api=/api/<id>) ─────────────────────────────────
    // A page opened with ?api=/api/<id> (dual.html frames each dashboard this
    // way) talks to that one same-origin route only: no pool tabs, no stored
    // pool switching. Anything that is not a plain /api/<id> path is ignored.
    window._multipoolPinned = false;
    try {
        var pinned = new URLSearchParams(window.location.search).get('api');
        if (pinned && /^\/api\/[a-z0-9_-]{1,32}$/.test(pinned)) {
            window.multipoolApiBase = pinned;
            window._multipoolPinned = true;
        }
    } catch (e) { /* no URLSearchParams: stay on the default */ }

    // ── A pinned page keeps its pin across page links ────────────────────
    // The pin lives only in this page's URL. A plain link to another page
    // (the nav bar, miner.html?address=..., share.html's way back) dropped
    // it, and the next page read the site root's node: on a multipool proxy
    // that is another share chain, so a miner page showed that chain's
    // numbers and a share page said "Share not found". c2pCarryApi() adds
    // ?api=<the pin> to a same-origin link to one of the pages that load this
    // script; every other link, and every link on an unpinned page, is
    // returned unchanged. The document listener applies it to <a href> just
    // before any click, middle-click, context menu or keyboard follow.
    var C2P_PINNED_PAGES = /^(dashboard|miners|miner|stratum|share)\.html$/;
    function c2pCarryApi(href) {
        var base = window.multipoolApiBase;
        if (!window._multipoolPinned || typeof href !== 'string' || typeof base !== 'string'
                || !/^\/api\/[a-z0-9_-]{1,32}$/.test(base)) {
            return href;
        }
        var u;
        try { u = new URL(href, window.location.href); } catch (e) { return href; }
        if (u.origin !== window.location.origin) return href;
        var page = u.pathname.substring(u.pathname.lastIndexOf('/') + 1);
        if (!C2P_PINNED_PAGES.test(page) || u.searchParams.has('api')) return href;
        u.searchParams.set('api', base);
        return u.pathname + u.search + u.hash;
    }
    window.c2pCarryApi = c2pCarryApi;
    function c2pCarryApiOnAnchor(e) {
        var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
        if (!a) return;
        var href = a.getAttribute('href');
        var carried = c2pCarryApi(href);
        if (carried !== href) a.setAttribute('href', carried);
    }
    ['mousedown', 'focusin', 'click'].forEach(function(type) {
        document.addEventListener(type, c2pCarryApiOnAnchor, true);
    });

    // ── d3.json override ─────────────────────────────────────────────────
    // Transparently routes relative API calls (../foo) and absolute path
    // calls (/foo) through the active pool's base URL when cross-origin
    // access is needed.
    d3.json = function(url, callback) {
        var base = window.multipoolApiBase;
        if (base && typeof url === 'string') {
            if (url.indexOf('../') === 0) {
                url = base + '/' + url.substring(3);
            } else if (url.charAt(0) === '/' && url.indexOf('//') !== 0) {
                // Absolute path like /global_stats → base + /global_stats
                url = base + url;
            }
        }
        return _origD3Json(url, callback);
    };

    // ── Configuration persistence ────────────────────────────────────────
    function getConfig() {
        try {
            var raw = localStorage.getItem(STORAGE_KEY);
            if (!raw) return { pools: [], activePool: null };
            var cfg = JSON.parse(raw);
            if (!cfg || !Array.isArray(cfg.pools)) return { pools: [], activePool: null };
            return cfg;
        } catch(e) {
            return { pools: [], activePool: null };
        }
    }

    function saveConfig(config) {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
    }

    // ── Pool CRUD ────────────────────────────────────────────────────────
    function addPool(id, name, symbol, url, color) {
        var config = getConfig();
        var existing = null;
        for (var i = 0; i < config.pools.length; i++) {
            if (config.pools[i].id === id) { existing = config.pools[i]; break; }
        }
        if (existing) {
            existing.name = name;
            existing.symbol = symbol;
            existing.url = url;
            if (color) existing.color = color;
        } else {
            config.pools.push({
                id: id,
                name: name || symbol,
                symbol: symbol,
                url: url,
                color: color || '#008de4'
            });
        }
        saveConfig(config);
        return config;
    }

    // ── Pool switching ───────────────────────────────────────────────────
    function switchToPool(poolId) {
        var config = getConfig();
        var pool = null;
        for (var i = 0; i < config.pools.length; i++) {
            if (config.pools[i].id === poolId) { pool = config.pools[i]; break; }
        }
        if (!pool) return;

        config.activePool = poolId;
        saveConfig(config);

        if (window._multipoolProxyMode) {
            // In proxy mode, always use the proxy API route
            if (!POOL_ID_RE.test(String(poolId))) return;
            window.multipoolApiBase = '/api/' + poolId;
        } else {
            // In direct mode, check if this pool is the current page's origin
            var currentOrigin = window.location.protocol + '//' + window.location.host;
            if (pool.url === currentOrigin || pool.url === '') {
                window.multipoolApiBase = '';
            } else {
                window.multipoolApiBase = pool.url;
            }
        }

        // Update UI
        renderTabs();

        // Refresh the dashboard data by reloading currency_info first,
        // then triggering a full data refresh.
        reloadCurrencyAndRefresh();
    }

    // ── Stratum URL host (/node_info) ────────────────────────────────────
    function stratumHostOf(ni) {
        // The configured host name, else external_ip when it is an address
        // (not 0.0.0.0), else the page's own host.
        if (ni && typeof ni.external_host === 'string' && ni.external_host)
            return ni.external_host;
        if (ni && typeof ni.external_ip === 'string' && ni.external_ip && ni.external_ip !== '0.0.0.0')
            return ni.external_ip;
        return window.location.hostname;
    }

    // ── Reload currency info and trigger full refresh ────────────────────
    function reloadCurrencyAndRefresh() {
        d3.json('../web/currency_info', function(info) {
            // Update global currency_info if it exists
            if (typeof window.currency_info !== 'undefined') {
                window.currency_info = info || {};
            }
            if (info) {
                var sym = info.symbol || 'COIN';
                var chainName = info.name || sym;
                d3.selectAll('.symbol-small').text(sym);
                d3.select('#currency-symbol').text(sym);
                d3.selectAll('.parent-symbol-hint').text(sym + '_ADDR');
                if (document.getElementById('parent_chain_peers_title'))
                    d3.select('#parent_chain_peers_title').text(chainName);
                if (info.block_period && typeof window.parentBlockPeriodMs !== 'undefined') {
                    window.parentBlockPeriodMs = info.block_period * 1000;
                }
                // Update page title
                document.title = 'c2pool ' + sym + ' Dashboard';
            }
        });

        // Reload version
        d3.json('../web/version', function(version) {
            if (version) {
                d3.select('#version').text(version);
                d3.select('#footer_version').text(version);
            }
        });

        // Reload node info (stratum URL)
        d3.json('../node_info', function(nodeInfo) {
            var el = document.getElementById('miner-url');
            if (el) {
                if (nodeInfo) {
                    el.textContent = 'stratum+tcp://' + stratumHostOf(nodeInfo) + ':' + nodeInfo.worker_port;
                } else {
                    el.textContent = 'unavailable';
                }
            }
        });

        // Trigger full data refresh (dashboard-specific functions)
        setTimeout(function() {
            if (typeof manualRefresh === 'function') {
                manualRefresh();
            }
            // For graphs page
            if (typeof loadHashrateGraph === 'function') {
                loadHashrateGraph();
            }
        }, 200);
    }

    // ── Color palette for chains ─────────────────────────────────────────
    var CHAIN_COLORS = {
        'ltc': '#345d9d',
        'dgb': '#0066cc',
        'btc': '#f7931a',
        'doge': '#c3a634',
        'bch': '#0ac18e',
        'dash': '#008de4',
        'zec': '#ecb244'
    };

    function getChainColor(symbol) {
        if (!symbol) return '#008de4';
        var key = symbol.toLowerCase();
        return CHAIN_COLORS[key] || '#008de4';
    }

    // ── Tab rendering ────────────────────────────────────────────────────
    function renderTabs() {
        var config = getConfig();
        var container = document.getElementById('pool-tabs');
        if (!container) return;
        container.innerHTML = '';

        // Sort pools: active first, then alphabetical
        var sorted = config.pools.slice().sort(function(a, b) {
            if (a.id === config.activePool) return -1;
            if (b.id === config.activePool) return 1;
            return a.symbol.localeCompare(b.symbol);
        });

        sorted.forEach(function(pool) {
            var tab = document.createElement('span');
            var isActive = pool.id === config.activePool;
            tab.className = 'pool-tab' + (isActive ? ' active' : '');
            tab.textContent = pool.symbol;
            tab.dataset.poolId = pool.id;
            tab.title = pool.name + ' — ' + (pool.url || 'this node');

            if (isActive) {
                tab.style.backgroundColor = pool.color || getChainColor(pool.symbol);
                tab.style.borderColor = pool.color || getChainColor(pool.symbol);
            }

            tab.addEventListener('click', function() {
                if (pool.id !== config.activePool) {
                    switchToPool(pool.id);
                }
            });

            container.appendChild(tab);
        });
    }

    // ── Coin switcher (optional nodes.json) ──────────────────────────────
    // A nodes.json beside the page (the node's --dashboard-dir) lists the
    // operator's coin nodes, the same file on every node:
    //   [{"coin": "LTC", "url": "https://ltc.example.org"},
    //    {"coin": "DASH", "url": "https://dash.example.org"}]
    // On a page with #pool-tabs that reads its own node (direct mode, no
    // ?api= pin), a button at the coin name opens a dropdown of coins. This
    // node's own coins (/api/node_topology, or the page's coin alone when
    // that is unavailable) are "this node" entries, marked current and not
    // links; a merged child the list gives a url is a link instead. Every
    // other listed coin is a link to its node's dashboard. An entry whose
    // coin or url breaks the rules below is skipped. A missing, unreadable or
    // malformed file, a reply other than 200, or a list with no link leaves
    // the strip exactly as renderTabs() drew it.
    var NODE_COIN_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$/;
    // http(s)://host[:port] with an optional /path, ?query or #frag; no user part.
    var NODE_URL_RE = /^https?:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?([\/?#][^\s\x00-\x1f\x7f"'<>`\\]*)?$/i;
    var NODE_URL_MAX = 2048;
    var NODE_ENTRIES_MAX = 16;

    // nodeMenu(list, own, local) -> [{symbol, url, current}] or null.
    // `own` is the page's coin, `local` this node's coins from node_topology.
    // One entry per coin (coins compare case-insensitively, the first entry
    // of a coin wins), in list order; only the first NODE_ENTRIES_MAX entries
    // are read. `own` is current (url ''), first when the list lacks it. This
    // node's other coins the list does not give a url follow `own` as current
    // entries. No link entry -> null.
    function nodeMenu(list, own, local) {
        if (!Array.isArray(list) || typeof own !== 'string' || !NODE_COIN_RE.test(own)) return null;
        var ownKey = own.toUpperCase();
        var entries = [], seen = Object.create(null), links = 0;
        for (var i = 0; i < list.length && i < NODE_ENTRIES_MAX; i++) {
            var e = list[i];
            if (!e || typeof e !== 'object') continue;
            var coin = e.coin, url = e.url;
            if (typeof coin !== 'string' || !NODE_COIN_RE.test(coin)) continue;
            if (typeof url !== 'string' || url.length > NODE_URL_MAX || !NODE_URL_RE.test(url)) continue;
            var key = coin.toUpperCase();
            if (seen[key]) continue;
            seen[key] = true;
            if (key === ownKey) {
                entries.push({ symbol: own, url: '', current: true });
            } else {
                entries.push({ symbol: coin, url: url, current: false });
                links++;
            }
        }
        if (!links) return null;
        if (!seen[ownKey]) {
            seen[ownKey] = true;
            entries.unshift({ symbol: own, url: '', current: true });
        }
        var at = 0;
        while (!entries[at].current || entries[at].symbol !== own) at++;
        (Array.isArray(local) ? local : []).forEach(function(c) {
            if (typeof c !== 'string' || !NODE_COIN_RE.test(c) || seen[c.toUpperCase()]) return;
            seen[c.toUpperCase()] = true;
            entries.splice(++at, 0, { symbol: c, url: '', current: true });
        });
        return entries;
    }

    // The button after this node's tab and its dropdown. Entries are written
    // as text and attributes, never as HTML. A plain click on a link opens that
    // node's dashboard; a click outside or Escape closes the dropdown.
    function renderNodeMenu(entries) {
        var box = document.getElementById('pool-tabs');
        var own = box && box.querySelector('.pool-tab.active');
        if (!own || box.querySelector('.pool-switch')) return;
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'pool-tab pool-switch';
        btn.textContent = '\u25BE';
        btn.title = 'Switch coin';
        btn.setAttribute('aria-label', 'Switch coin');
        btn.setAttribute('aria-haspopup', 'true');
        btn.setAttribute('aria-expanded', 'false');
        btn.style.font = 'inherit';
        btn.style.padding = '4px 8px';
        var menu = document.createElement('div');
        menu.className = 'pool-menu';
        menu.setAttribute('role', 'menu');
        menu.hidden = true;
        var ms = menu.style;
        ms.position = 'absolute'; ms.top = '100%'; ms.left = '0'; ms.marginTop = '4px'; ms.zIndex = '1000';
        ms.minWidth = '140px'; ms.maxWidth = 'calc(100vw - 32px)'; ms.maxHeight = '60vh'; ms.overflowY = 'auto';
        ms.padding = '4px 0'; ms.borderRadius = '6px'; ms.boxShadow = '0 4px 16px rgba(0,0,0,0.4)';
        ms.background = 'var(--card-bg, #1e2230)'; ms.border = '1px solid var(--border, rgba(255,255,255,0.15))';
        function setMenu(open) {
            menu.hidden = !open;
            btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }
        entries.forEach(function(t) {
            var item = document.createElement(t.current ? 'span' : 'a');
            item.className = 'pool-menu-item' + (t.current ? ' current' : '');
            item.setAttribute('role', 'menuitem');
            var s = item.style;
            s.display = 'block'; s.padding = '6px 14px'; s.whiteSpace = 'nowrap'; s.overflow = 'hidden';
            s.textOverflow = 'ellipsis'; s.textDecoration = 'none'; s.color = 'var(--text, #e8e8e8)';
            if (t.current) {
                item.setAttribute('aria-current', 'true');
                s.fontWeight = '700';
                item.textContent = t.symbol + ' \u00B7 this node';
                item.addEventListener('click', function() { setMenu(false); });
            } else {
                item.setAttribute('href', t.url);
                item.title = t.url;
                item.textContent = t.symbol;
                item.addEventListener('click', function(e) {
                    if (e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
                    if (e.preventDefault) e.preventDefault();
                    setMenu(false);
                    window.location.assign(t.url);
                });
            }
            menu.appendChild(item);
        });
        function toggle() { setMenu(menu.hidden); }
        btn.addEventListener('click', toggle);
        own.addEventListener('click', toggle);
        document.addEventListener('click', function(e) {
            if (!menu.hidden && !box.contains(e.target)) setMenu(false);
        });
        document.addEventListener('keydown', function(e) {
            if (e.key === 'Escape' && !menu.hidden) { setMenu(false); btn.focus(); }
        });
        box.style.position = 'relative';
        box.appendChild(btn);
        box.appendChild(menu);
    }

    // GET a same-origin JSON document: cb(value) on a 200 reply that parses,
    // cb(null) on anything else. An exception in cb is dropped.
    function getJson(url, cb) {
        function done(v) { try { cb(v); } catch (e) { /* keep the strip */ } }
        try {
            var xhr = new XMLHttpRequest();
            xhr.open('GET', url, true);
            xhr.setRequestHeader('Cache-Control', 'no-cache');
            xhr.timeout = 3000;
            xhr.onload = function() {
                var v = null;
                if (xhr.status === 200) {
                    try { v = JSON.parse(xhr.responseText); } catch (e) { v = null; }
                }
                done(v);
            };
            xhr.onerror = xhr.ontimeout = function() { done(null); };
            xhr.send();
        } catch (e) { /* no XHR: keep the strip */ }
    }

    function loadNodeMenu(own) {
        getJson('nodes.json', function(list) {
            if (!nodeMenu(list, own, [])) return;
            getJson('../api/node_topology', function(topo) {
                var coins = topo && Array.isArray(topo.coins) ? topo.coins : [];
                var entries = nodeMenu(list, own, coins.map(function(c) { return c && c.coin; }));
                if (entries) renderNodeMenu(entries);
            });
        });
    }

    // ── Proxy mode flag ──────────────────────────────────────────────────
    window._multipoolProxyMode = false;

    // ── Auto-detect: try proxy first, then direct ────────────────────────
    function autoDetectCurrentPool() {
        if (window._multipoolPinned) {
            // One pool, fixed by the page URL: hide the tab strip and keep the
            // header symbol filled from that pool's currency_info.
            var tabs = document.getElementById('pool-tabs');
            if (tabs) tabs.style.display = 'none';
            return;
        }
        var xhr = new XMLHttpRequest();
        xhr.open('GET', '/api/pools', true);
        xhr.timeout = 3000;
        xhr.onload = function() {
            if (xhr.status === 200) {
                try {
                    var pools = JSON.parse(xhr.responseText);
                    if (Array.isArray(pools) && pools.length > 0) {
                        initFromProxy(pools);
                        return;
                    }
                } catch(e) {}
            }
            initFromDirect();
        };
        xhr.onerror = function() { initFromDirect(); };
        xhr.ontimeout = function() { initFromDirect(); };
        xhr.send();
    }

    // A proxy pool id becomes part of a same-origin route (/api/<id>) and of
    // element ids, so only plain ids are accepted; any other entry is skipped.
    var POOL_ID_RE = /^[a-z0-9_-]{1,32}$/;

    function initFromProxy(proxyPools) {
        proxyPools = proxyPools.filter(function(pool) {
            return pool && typeof pool.id === 'string' && POOL_ID_RE.test(pool.id);
        });
        if (!proxyPools.length) { initFromDirect(); return; }
        window._multipoolProxyMode = true;

        // Register all pools from proxy with their backend URLs (for display)
        proxyPools.forEach(function(pool) {
            addPool(pool.id, pool.name, pool.symbol,
                    pool.direct_url || pool.url, pool.color);
        });

        var config = getConfig();
        // Set active pool if not set or if stored pool no longer exists
        var activeExists = config.activePool && config.pools.some(function(p) {
            return p.id === config.activePool;
        });
        if (!activeExists) {
            config.activePool = proxyPools[0].id;
            saveConfig(config);
        }

        // Set API base to the active pool's proxy route (a stored id that is
        // not a plain id falls back to the first listed pool).
        if (!POOL_ID_RE.test(String(config.activePool))) {
            config.activePool = proxyPools[0].id;
            saveConfig(config);
        }
        window.multipoolApiBase = '/api/' + config.activePool;

        renderTabs();

        // Refresh data through the correct proxy route
        reloadCurrencyAndRefresh();
    }

    function initFromDirect() {
        var currentOrigin = window.location.protocol + '//' + window.location.host;

        _origD3Json('../web/currency_info', function(info) {
            if (!info || !info.symbol) return;

            var poolId = info.symbol.toLowerCase();
            addPool(poolId, info.name || info.symbol, info.symbol, currentOrigin, getChainColor(info.symbol));

            var config = getConfig();
            if (!config.activePool) {
                config.activePool = poolId;
                saveConfig(config);
            }

            if (config.activePool !== poolId) {
                var activePool = null;
                for (var i = 0; i < config.pools.length; i++) {
                    if (config.pools[i].id === config.activePool) {
                        activePool = config.pools[i];
                        break;
                    }
                }
                if (activePool && activePool.url !== currentOrigin) {
                    window.multipoolApiBase = activePool.url;
                }
            }

            renderTabs();
            if (config.activePool === poolId && document.getElementById('pool-tabs')) loadNodeMenu(info.symbol);
        });
    }

    // ── Initialize on DOM ready ──────────────────────────────────────────
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', autoDetectCurrentPool);
    } else {
        autoDetectCurrentPool();
    }

    // ── Public API ───────────────────────────────────────────────────────
    window.multipool = {
        getConfig: getConfig,
        saveConfig: saveConfig,
        addPool: addPool,
        switchToPool: switchToPool,
        renderTabs: renderTabs,
        getChainColor: getChainColor,
        nodeMenu: nodeMenu
    };

})();
