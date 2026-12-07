const params = new URLSearchParams(location.search);
const target = params.get('target') || '';
const score = params.get('score') || 'unknown';
const details = document.getElementById('details');
const more = document.getElementById('more');
const continueWrap = document.getElementById('continue-wrap');
const continueButton = document.getElementById('continue');
const scoreNode = document.getElementById('score');
const reasonsNode = document.getElementById('reasons');

scoreNode.textContent = score;

// The local test harness serves the malicious fixture and listens for this
// beacon. It is deliberately limited to the loopback test origin; production
// pages never see it.
if (/^http:\/\/127\.0\.0\.1:8765\//.test(target)) {
  fetch(
    `http://127.0.0.1:8765/warned?target=${encodeURIComponent(target)}&score=${encodeURIComponent(score)}`
  ).catch(() => {});
}

more.addEventListener('click', () => {
  const willShow = details.hidden || continueWrap.hidden;
  details.hidden = !willShow;
  continueWrap.hidden = !willShow;
  more.textContent = willShow ? 'Less' : 'More';
  if (willShow) {
    reasonsNode.textContent =
      'Obfuscated execution, hidden frames, forced navigation, executable downloads or script behaviour crossed the warning threshold.';
    continueButton.focus();
  }
});

continueButton.addEventListener('click', async () => {
  if (!target || !/^https?:/i.test(target)) return;
  continueButton.disabled = true;
  try {
    const result = await chrome.runtime.sendMessage({ type: 'continue', target });
    if (!result || !result.ok) {
      location.replace(target);
    }
  } catch {
    location.replace(target);
  }
});
