// Collects observable page behaviour. It never reads form values, cookies,
// passwords or page text outside <script>; phishing is deliberately out of
// scope for this engine.

(() => {
  if (window.top !== window) return;
  if (!/^https?:$/.test(location.protocol)) return;

  const MAX_SCRIPTS = 24;
  const MAX_SCRIPT_CHARS = 48 * 1024;

  function inlineScripts() {
    return Array.from(document.scripts)
      .filter((script) => !script.src && script.textContent)
      .slice(0, MAX_SCRIPTS)
      .map((script) => script.textContent.slice(0, MAX_SCRIPT_CHARS));
  }

  function hidden(frame) {
    if (frame.hidden || frame.getAttribute('aria-hidden') === 'true') return true;
    const rect = frame.getBoundingClientRect();
    if (rect.width <= 2 || rect.height <= 2) return true;
    const style = getComputedStyle(frame);
    return style.display === 'none' || style.visibility === 'hidden';
  }

  function metaRefresh() {
    const meta = document.querySelector('meta[http-equiv="refresh" i]');
    if (!meta) return null;
    const match = /url\s*=\s*['"]?([^'";]+)/i.exec(meta.content || '');
    return match ? match[1].trim() : (meta.content || '').slice(0, 256);
  }

  function featureText() {
    return inlineScripts().join('\n').toLowerCase();
  }

  function privateIp(host) {
    if (/^(localhost|127\.)/.test(host)) return true;
    if (host === '::1' || host.startsWith('[::1')) return true;
    const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (!v4) return false;
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    );
  }

  function hostOf(url) {
    try {
      return new URL(url, location.href).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    } catch {
      return '';
    }
  }

  function knownMinerHost(url) {
    const host = hostOf(url);
    return [
      'coinhive.com',
      'coin-hive.com',
      'authedmine.com',
      'crypto-loot.com',
      'cryptoloot.pro',
      'coinimp.com',
      'webminepool.com',
      'webmine.pro',
      'minero.cc',
      'jsecoin.com',
    ].some((known) => host === known || host.endsWith(`.${known}`));
  }

  function minerRuntime(lower) {
    return (
      lower.includes('new coinhive.anonymous') ||
      lower.includes('cryptonightwasm') ||
      (lower.includes('coinhive') && lower.includes('miner.start')) ||
      (lower.includes('cryptonight') && lower.includes('miner.start'))
    );
  }

  function countMatches(text, pattern) {
    const matches = text.match(pattern);
    return matches ? matches.length : 0;
  }

  function executableLink(href) {
    try {
      const path = new URL(href, location.href).pathname.toLowerCase();
      return ['.exe', '.scr', '.hta', '.msi', '.bat', '.cmd', '.ps1'].some((ext) =>
        path.endsWith(ext)
      );
    } catch {
      return false;
    }
  }

  function collect() {
    const scripts = inlineScripts();
    const text = scripts.join('\n');
    const lower = text.toLowerCase();
    const resources = performance
      .getEntriesByType('resource')
      .map((entry) => entry.name)
      .slice(0, 200);
    const frames = Array.from(document.querySelectorAll('iframe')).slice(0, 40);
    const frameSrcs = frames.map((frame) => frame.src || '').filter(Boolean);
    const scriptSrcs = Array.from(document.scripts)
      .map((script) => script.src || '')
      .filter(Boolean)
      .slice(0, 100);
    const refresh = metaRefresh();
    // A normal search result is often an <a href="...exe">. That is a link a
    // user can choose, not a drive-by. Only an automatic navigation to an
    // executable counts: a hidden frame, or a meta refresh.
    const downloadUrls = [];
    for (const frame of frames) {
      if (hidden(frame) && executableLink(frame.src || '')) {
        downloadUrls.push(frame.src);
      }
    }
    if (refresh && executableLink(refresh)) {
      downloadUrls.push(refresh);
    }
    const allUrls = [...resources, ...frameSrcs, ...scriptSrcs, ...downloadUrls];
    const rawIps = allUrls.filter((url) => {
      const host = hostOf(url);
      return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) && !privateIp(host);
    });
    const hiddenCrossOrigin = frames.filter((frame) => {
      if (!hidden(frame) || !frame.src) return false;
      const host = hostOf(frame.src);
      return Boolean(host) && host !== location.hostname.toLowerCase();
    }).length;
    const minerHosts = allUrls.filter(knownMinerHost).length;
    const runtime = minerRuntime(lower);
    const websockets = (lower.match(/wss?:\/\/[^\s"'`]+/g) || []).slice(0, 20);
    const mining =
      (lower.includes('coinhive') || lower.includes('cryptonight') || lower.includes('minero')) &&
      (lower.includes('webassembly') || lower.includes('wasm') || lower.includes('worker'));
    const nav = performance.getEntriesByType('navigation')[0];

    return {
      url: location.href,
      scripts,
      script_srcs: scriptSrcs,
      iframes: frames.map((frame) => ({ src: frame.src || '', hidden: hidden(frame) })),
      resources,
      downloads: downloadUrls,
      auto_download: downloadUrls.length > 0,
      meta_refresh: refresh,
      // Prefer the main-world hook's actual call count; the inline source count
      // remains a fallback for pages that replace window.open themselves.
      popup_count: Math.max(
        Number(document.documentElement.dataset.wenlePopups || 0) || 0,
        countMatches(lower, /window\.open\s*\(/g)
      ),
      eval_atob:
        lower.includes('eval(') && lower.includes('atob(')
          ? countMatches(lower, /eval\s*\(\s*atob/g) || 1
          : 0,
      document_write_unescape:
        lower.includes('document.write') && lower.includes('unescape(')
          ? countMatches(lower, /unescape\s*\(/g) || 1
          : 0,
      hidden_iframes: frames.filter(hidden).length,
      hidden_cross_origin: hiddenCrossOrigin,
      raw_ip_connections: rawIps.length,
      network_raw_ip: Number(document.documentElement.dataset.wenleNetworkRaw || 0) || 0,
      network_reserved_ip:
        Number(document.documentElement.dataset.wenleNetworkReserved || 0) || 0,
      network_raw_urls: (() => {
        try {
          return JSON.parse(document.documentElement.dataset.wenleRawUrls || '[]');
        } catch {
          return [];
        }
      })(),
      websocket_connections:
        Number(document.documentElement.dataset.wenleWebsockets || 0) || 0,
      clipboard_reads: Number(document.documentElement.dataset.wenleClipboard || 0) || 0,
      crypto_mining: mining ? 1 : 0,
      miner_runtime: runtime,
      miner_hosts: minerHosts,
      websocket_urls: websockets,
      redirects: nav && typeof nav.redirectCount === 'number' ? nav.redirectCount : 0,
    };
  }

  let lastSent = 0;
  function send() {
    const now = Date.now();
    if (now - lastSent < 1000) return;
    lastSent = now;
    chrome.runtime
      .sendMessage({ type: 'scan', features: collect() })
      .catch(() => {
        // The extension may have been reloaded; the page stays untouched.
      });
  }

  send();
  // Late synchronous scripts and DOM mutations are common on ad-heavy pages.
  setTimeout(send, 1800);
})();
