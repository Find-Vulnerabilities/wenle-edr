import fs from 'node:fs';

const port = process.env.CDP_PORT || '9236';
const base = `http://127.0.0.1:${port}`;
const manifest = JSON.parse(
  fs.readFileSync(
    'C:/Users/wensz/Downloads/wenle-av/browser/test-web/page-ai/corpus/manifest.json',
    'utf8'
  )
);
const urls = manifest.map(
  (row) => `http://127.0.0.1:8765/page-ai/corpus/${row.path}`
);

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
  await new Promise((resolve) => setTimeout(resolve, 2500));
  if ((index + 1) % 20 === 0) console.log(`navigated ${index + 1}/${urls.length}`);
}
socket.close();
