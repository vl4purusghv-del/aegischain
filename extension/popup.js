function render(result, host) {
  const el = document.getElementById("result");
  document.getElementById("host").textContent = host || "—";
  if (!result) {
    el.innerHTML = `<div class="verdict warn">No verdict — check that you're logged in.</div>`;
    return;
  }
  const cls = result.is_phishing ? "danger" : result.confidence >= 0.4 ? "warn" : "safe";
  const label = result.is_phishing ? "🔴 PHISHING" : result.confidence >= 0.4 ? "⚠️ Suspicious" : "🟢 Safe";
  let html = `<div class="verdict ${cls}">${label} · ${(result.confidence * 100).toFixed(0)}%</div>`;
  (result.risk_factors || []).slice(0, 4).forEach((f) => {
    html += `<div class="factor">• ${f}</div>`;
  });
  el.innerHTML = html;
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  let host = "";
  try { host = new URL(tab.url).hostname; } catch {}

  chrome.runtime.sendMessage({ type: "ACTIVE_RESULT" }, (res) => render(res, host));

  document.getElementById("recheck").addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "CHECK_URL", url: tab.url }, (res) => render(res, host));
  });

  chrome.storage.sync.get(["token"], ({ token }) => {
    document.getElementById("status").innerHTML = token
      ? "Connected."
      : 'Not connected — <a href="#" id="open-opt">set token</a>.';
    const link = document.getElementById("open-opt");
    if (link) link.addEventListener("click", (e) => { e.preventDefault(); chrome.runtime.openOptionsPage(); });
  });
}

init();
