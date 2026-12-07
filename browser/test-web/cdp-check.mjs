const port = process.env.CDP_PORT || '9223';
const base = `http://127.0.0.1:${port}`;

async function targets() {
  const response = await fetch(`${base}/json`);
  return response.json();
}

function connect(url) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(url);
    socket.onopen = () => resolve(socket);
    socket.onerror = (event) => reject(new Error(`websocket: ${event.message || 'failed'}`));
  });
}

function call(socket, method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = call.next++;
    const timer = setTimeout(() => reject(new Error(`timeout: ${method}`)), 8000);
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
call.next = 1;

async function evaluate(socket, expression) {
  const result = await call(socket, 'Runtime.evaluate', {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
  return result.result.value;
}

const list = await targets();
const warning = list.find((target) => target.url.includes('warning.html'));
if (!warning) {
  console.error('NO_WARNING_TARGET');
  console.error(JSON.stringify(list.map((target) => target.url), null, 2));
  process.exitCode = 2;
} else {
  const socket = await connect(warning.webSocketDebuggerUrl);
  const heading = await evaluate(socket, `document.querySelector('h1')?.textContent`);
  const moreText = await evaluate(socket, `document.getElementById('more')?.textContent`);
  const continueHiddenBefore = await evaluate(
    socket,
    `document.getElementById('continue-wrap')?.hidden`
  );
  await evaluate(socket, `document.getElementById('more').click()`);
  const continueHiddenAfter = await evaluate(
    socket,
    `document.getElementById('continue-wrap')?.hidden`
  );
  const continueText = await evaluate(socket, `document.getElementById('continue')?.textContent`);
  const screenshot = await call(socket, 'Page.captureScreenshot', { format: 'png' });
  const fs = await import('node:fs');
  fs.writeFileSync('browser/test-web/warning.png', Buffer.from(screenshot.data, 'base64'));
  console.log(JSON.stringify({
    heading,
    moreText,
    continueHiddenBefore,
    continueHiddenAfter,
    continueText,
  }, null, 2));
  socket.close();
}
