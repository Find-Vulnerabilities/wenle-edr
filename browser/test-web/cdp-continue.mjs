const port = process.env.CDP_PORT || '9223';
const base = `http://127.0.0.1:${port}`;
const targets = await (await fetch(`${base}/json`)).json();
const warning = targets.find((target) => target.url.includes('warning.html'));
if (!warning) {
  console.error('NO_WARNING_TARGET');
  process.exit(2);
}
const socket = new WebSocket(warning.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.onopen = resolve;
  socket.onerror = reject;
});
let next = 1;
function call(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = next++;
    const timer = setTimeout(() => reject(new Error(`timeout ${method}`)), 8000);
    const onMessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.id !== id) return;
      clearTimeout(timer);
      socket.removeEventListener('message', onMessage);
      if (message.error) reject(new Error(JSON.stringify(message.error)));
      else resolve(message.result);
    };
    socket.addEventListener('message', onMessage);
    socket.send(JSON.stringify({ id, method, params }));
  });
}
await call('Runtime.evaluate', {
  expression: `document.getElementById('more').click(); document.getElementById('continue').click()`,
});
await new Promise((resolve) => setTimeout(resolve, 3000));
const after = await (await fetch(`${base}/json`)).json();
const pages = after.filter((target) => target.type === 'page').map((target) => target.url);
console.log(JSON.stringify({ pages, warningStillOpen: pages.some((url) => url.includes('warning.html')) }, null, 2));
socket.close();
