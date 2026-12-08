// Native-messaging bridge and warning navigation. All scoring happens in
// Rust; this service worker never pretends to be the classifier.

const NATIVE_HOST = 'com.wenle.webguard';
const BYPASS_KEY = 'wenle_bypass';
const WARNING_PAGE = 'warning.html';

let nativePort = null;
let pending = [];
const warnedTabs = new Map();
const trustedDownloads = new Map();

function ensurePort() {
  if (nativePort) return nativePort;
  nativePort = chrome.runtime.connectNative(NATIVE_HOST);
  nativePort.onMessage.addListener((message) => {
    const request = pending.shift();
    if (request) request.resolve(message);
  });
  nativePort.onDisconnect.addListener(() => {
    const error = chrome.runtime.lastError;
    const failed = pending;
    pending = [];
    nativePort = null;
    for (const request of failed) {
      request.resolve({ error: error ? error.message : 'native host disconnected' });
    }
  });
  return nativePort;
}

function nativeRequest(payload) {
  return new Promise((resolve) => {
    try {
      const port = ensurePort();
      pending.push({ resolve });
      port.postMessage(payload);
    } catch (error) {
      resolve({ error: String(error) });
    }
  });
}

function assess(features, authority) {
  return nativeRequest(authority ? { features, authority } : { features });
}

async function bypassed(url) {
  const stored = await chrome.storage.session.get(BYPASS_KEY);
  const map = stored[BYPASS_KEY] || {};
  return typeof map[url] === 'number' && map[url] > Date.now();
}

async function allowOnce(url) {
  const stored = await chrome.storage.session.get(BYPASS_KEY);
  const map = stored[BYPASS_KEY] || {};
  // Ten minutes is enough for one visit and short enough that a later
  // navigation is assessed again.
  map[url] = Date.now() + 10 * 60 * 1000;
  await chrome.storage.session.set({ [BYPASS_KEY]: map });
}

function warningUrl(tabId, target, score) {
  return (
    chrome.runtime.getURL(WARNING_PAGE) +
    `?target=${encodeURIComponent(target)}&score=${encodeURIComponent(score)}&tab=${tabId}`
  );
}

if (chrome.downloads && chrome.downloads.onChanged) {
  chrome.downloads.onChanged.addListener(async (delta) => {
    if (!delta.state || delta.state.current !== 'complete') return;
    try {
      const [item] = await chrome.downloads.search({ id: delta.id });
      if (!item || !item.filename) return;
      const result = await nativeRequest({
        type: 'verify_download',
        path: item.filename,
      });
      if (result && result.trusted && result.authority) {
        trustedDownloads.set(item.url, result.authority);
        if (item.finalUrl) trustedDownloads.set(item.finalUrl, result.authority);
      }
      // Deliberately do not cancel or erase here. A trusted signed download is
      // allowed; an untrusted one is left to the existing file scan path.
    } catch (error) {
      console.debug('wenle download verification failed', String(error));
    }
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== 'string') return false;

  if (message.type === 'scan') {
    (async () => {
      const tab = sender.tab;
      if (!tab || typeof tab.id !== 'number' || !message.features) {
        sendResponse({ skipped: true });
        return;
      }
      const target = message.features.url || tab.url || '';
      if (!/^https?:/i.test(target) || (await bypassed(target))) {
        sendResponse({ skipped: true });
        return;
      }
      let authority = null;
      const downloads = message.features.downloads || [];
      if (downloads.length > 0) {
        const tokens = downloads.map((url) => trustedDownloads.get(url));
        if (tokens.every((token) => token && token.pinned_spki && token.microsoft_root)) {
          authority = tokens[0];
        }
      }
      const result = await assess(message.features, authority);
      const decision =
        result && result.decision
          ? result.decision
          : result && result.verdict === 'malicious'
            ? 'warning'
            : 'clean';
      if (decision === 'warning') {
        const key = `${tab.id}:${target}`;
        if (!warnedTabs.has(key)) {
          warnedTabs.set(key, Date.now());
          await chrome.tabs.update(tab.id, {
            url: warningUrl(tab.id, target, result.score || 0),
          });
        }
      }
      // A trusted-download report is recorded but deliberately does not replace
      // the page with the warning interstitial.
      sendResponse({
        verdict: result ? result.verdict : 'clean',
        decision,
      });
    })().catch((error) => sendResponse({ error: String(error) }));
    return true;
  }

  if (message.type === 'continue') {
    (async () => {
      const target = message.target;
      if (!target || !/^https?:/i.test(target)) {
        sendResponse({ ok: false });
        return;
      }
      await allowOnce(target);
      const tabId = sender.tab && sender.tab.id;
      if (typeof tabId === 'number') {
        await chrome.tabs.update(tabId, { url: target });
      }
      sendResponse({ ok: true });
    })().catch((error) => sendResponse({ ok: false, error: String(error) }));
    return true;
  }

  return false;
});
