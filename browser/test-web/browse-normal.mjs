const port = process.env.CDP_PORT || '9231';
const base = `http://127.0.0.1:${port}`;
const urls = [
  'https://www.google.com/search?q=github',
  'https://github.com',
  'https://en.wikipedia.org/wiki/Computer_security',
  'https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster-than-processing-an-unsorted-array',
  'https://www.microsoft.com',
  'https://www.bing.com/search?q=github',
  'https://www.youtube.com',
  'https://www.reddit.com',
  'https://www.amazon.com',
  'https://www.cloudflare.com',
  'https://www.python.org',
  'https://developer.mozilla.org/en-US/',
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
async function evaluate(expression) {
  const result = await call('Runtime.evaluate', { expression, returnByValue: true });
  return result.result.value;
}
await call('Page.enable');
await call('Runtime.enable');
for (const url of urls) {
  await call('Page.navigate', { url });
  await new Promise((resolve) => setTimeout(resolve, 8000));
  let title = '';
  let current = '';
  try {
    title = await evaluate('document.title');
    current = await evaluate('location.href');
  } catch {}
  console.log(JSON.stringify({ requested: url, current, title }));
}
socket.close();
