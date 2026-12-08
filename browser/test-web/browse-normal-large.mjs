const port = process.env.CDP_PORT || '9238';
const base = `http://127.0.0.1:${port}`;
const urls = [
  'https://www.google.com/search?q=github',
  'https://www.bing.com/search?q=github',
  'https://search.yahoo.com/search?p=github',
  'https://duckduckgo.com/?q=github',
  'https://github.com',
  'https://gitlab.com',
  'https://stackoverflow.com',
  'https://en.wikipedia.org/wiki/Computer_security',
  'https://www.microsoft.com',
  'https://www.apple.com',
  'https://www.amazon.com',
  'https://www.ebay.com',
  'https://www.youtube.com',
  'https://www.reddit.com',
  'https://x.com',
  'https://www.facebook.com',
  'https://www.instagram.com',
  'https://www.linkedin.com',
  'https://www.cloudflare.com',
  'https://www.python.org',
  'https://nodejs.org',
  'https://www.rust-lang.org',
  'https://developer.mozilla.org/en-US/',
  'https://www.w3schools.com',
  'https://medium.com',
  'https://www.nytimes.com',
  'https://www.bbc.com',
  'https://www.cnn.com',
  'https://www.twitch.tv',
  'https://open.spotify.com',
  'https://www.dropbox.com',
  'https://www.notion.so',
  'https://slack.com',
  'https://zoom.us',
  'https://www.adobe.com',
  'https://www.oracle.com',
  'https://www.ibm.com',
  'https://www.intel.com',
  'https://www.nvidia.com',
  'https://www.samsung.com',
  'https://www.paypal.com',
  'https://stripe.com',
  'https://www.shopify.com',
  'https://wordpress.org',
  'https://archive.org',
  'https://sourceforge.net',
  'https://www.gnu.org',
  'https://www.kernel.org',
  'https://www.debian.org',
  'https://ubuntu.com',
];
const created = await fetch(`${base}/json/new?about:blank`, { method: 'PUT' }).then((r) => r.json());
const socket = new WebSocket(created.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.onopen = resolve;
  socket.onerror = reject;
});
let next = 1;
const pending = new Map();
socket.onmessage = (event) => {
  const message = JSON.parse(event.data);
  if (message.id && pending.has(message.id)) {
    const { resolve, reject } = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) reject(new Error(JSON.stringify(message.error)));
    else resolve(message.result);
  }
};
function call(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = next++;
    pending.set(id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params }));
  });
}
await call('Page.enable');
for (const [index, url] of urls.entries()) {
  await call('Page.navigate', { url });
  await new Promise((resolve) => setTimeout(resolve, 3000));
  if ((index + 1) % 10 === 0) console.log(`navigated ${index + 1}/${urls.length}`);
}
socket.close();
