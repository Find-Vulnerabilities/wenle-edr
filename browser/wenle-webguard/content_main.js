// Runs in the page's main world at document_start. It counts high-signal
// dynamic actions without reading page text, form values, cookies or
// clipboard contents. Counts are exposed only as data attributes on <html>.

(() => {
  try {
    const state = {
      popups: 0,
      networkRaw: 0,
      networkReserved: 0,
      rawUrls: [],
      websockets: 0,
      clipboardReads: 0,
    };
    const sync = () => {
      const root = document.documentElement;
      if (!root) return;
      root.dataset.wenlePopups = String(state.popups);
      root.dataset.wenleNetworkRaw = String(state.networkRaw);
      root.dataset.wenleNetworkReserved = String(state.networkReserved);
      root.dataset.wenleRawUrls = JSON.stringify(state.rawUrls.slice(0, 5));
      root.dataset.wenleWebsockets = String(state.websockets);
      root.dataset.wenleClipboard = String(state.clipboardReads);
    };
    const privateIp = (host) => {
      if (/^(localhost|127\.)/.test(host)) return true;
      if (host === '::1' || host.startsWith('[::1')) return true;
      const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
      if (!match) return false;
      const a = Number(match[1]);
      const b = Number(match[2]);
      return (
        a === 0 ||
        a === 10 ||
        a === 127 ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        a >= 224
      );
    };
    const reservedIp = (host) => {
      const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
      if (!match) return false;
      const a = Number(match[1]);
      const b = Number(match[2]);
      const c = Number(match[3]);
      return (
        a === 0 ||
        a >= 224 ||
        (a === 192 && b === 0 && c === 2) ||
        (a === 198 && b === 51 && c === 100) ||
        (a === 203 && b === 0 && c === 113) ||
        (a === 198 && (b === 18 || b === 19)) ||
        (a === 100 && b >= 64 && b <= 127)
      );
    };
    const recordUrl = (value) => {
      try {
        const text = typeof value === 'string' ? value : value && value.url;
        if (!text) return;
        const host = new URL(text, location.href).hostname.toLowerCase().replace(/^\[|\]$/g, '');
        if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host) && !privateIp(host)) {
          state.networkRaw += 1;
          if (reservedIp(host)) state.networkReserved += 1;
          state.rawUrls.push(String(text).slice(0, 300));
          sync();
        }
      } catch {
        // Relative or malformed URLs are ignored; static resources still cover
        // the ordinary cases.
      }
    };

    const originalOpen = window.open;
    window.open = function (...args) {
      state.popups += 1;
      sync();
      try {
        return originalOpen.apply(this, args);
      } catch {
        return null;
      }
    };

    const originalFetch = window.fetch;
    if (typeof originalFetch === 'function') {
      window.fetch = function (input, init) {
        recordUrl(input);
        return originalFetch.apply(this, arguments);
      };
    }

    if (window.XMLHttpRequest && window.XMLHttpRequest.prototype) {
      const originalOpenXhr = window.XMLHttpRequest.prototype.open;
      window.XMLHttpRequest.prototype.open = function (method, url, ...rest) {
        recordUrl(url);
        return originalOpenXhr.call(this, method, url, ...rest);
      };
    }

    const OriginalWebSocket = window.WebSocket;
    if (typeof OriginalWebSocket === 'function') {
      const WrappedWebSocket = function (url, ...rest) {
        state.websockets += 1;
        sync();
        recordUrl(url);
        return new OriginalWebSocket(url, ...rest);
      };
      WrappedWebSocket.prototype = OriginalWebSocket.prototype;
      Object.setPrototypeOf(WrappedWebSocket, OriginalWebSocket);
      window.WebSocket = WrappedWebSocket;
    }

    const clipboard = navigator.clipboard;
    if (clipboard && typeof clipboard.readText === 'function') {
      const originalReadText = clipboard.readText;
      clipboard.readText = function () {
        state.clipboardReads += 1;
        sync();
        return originalReadText.apply(this, arguments);
      };
    }

    sync();
  } catch {
    // A frozen page can still be assessed by static features.
  }
})();
