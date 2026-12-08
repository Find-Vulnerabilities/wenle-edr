// Native-messaging bridge and warning navigation. All scoring happens in
// Rust; this service worker never pretends to be the classifier.

const NATIVE_HOST = 'com.wenle.webguard';
const BYPASS_KEY = 'wenle_bypass';
const WARNING_PAGE = 'warning.html';

let nativePort = null;
let pending = [];
const warnedTabs = new Map();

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

function assess(features) {
  return new Promise((resolve) => {
    try {
      const port = ensurePort();
      pending.push({ resolve });
      port.postMessage({ features });
    } catch (error) {
      resolve({ error: String(error) });
    }
  });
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
      const result = await assess(message.features);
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
