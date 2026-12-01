/**
 * AI Crypto Shield — background service worker.
 * Проверяет URL активной вкладки через API и выставляет индикатор риска.
 */

const DEFAULT_API = "http://127.0.0.1:8443";

async function getConfig() {
  const { apiBase, token } = await chrome.storage.sync.get(["apiBase", "token"]);
  return { apiBase: apiBase || DEFAULT_API, token: token || "" };
}

async function checkUrl(url) {
  const { apiBase, token } = await getConfig();
  if (!token) return null;
  try {
    const resp = await fetch(`${apiBase}/api/v1/phishing/check`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ url }),
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

function setBadge(tabId, result) {
  if (!result) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }
  if (result.is_phishing) {
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });
    chrome.action.setBadgeText({ tabId, text: "!" });
  } else if (result.confidence >= 0.4) {
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#f59e0b" });
    chrome.action.setBadgeText({ tabId, text: "?" });
  } else {
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#10b981" });
    chrome.action.setBadgeText({ tabId, text: "OK" });
  }
}

async function handleTab(tabId, url) {
  if (!url || !url.startsWith("http")) return;
  const result = await checkUrl(url);
  if (!result) return;
  setBadge(tabId, result);
  await chrome.storage.session.set({ [`res_${tabId}`]: result });

  if (result.is_phishing) {
    chrome.notifications.create(`phish_${tabId}_${Date.now()}`, {
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: "⚠️ Phishing detected!",
      message: `Suspicious site: ${new URL(url).hostname}\n${result.recommendation}`,
    });
  }
}

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status === "complete") handleTab(tabId, tab.url);
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "CHECK_URL") {
    checkUrl(msg.url).then(sendResponse);
    return true;
  }
  if (msg.type === "ACTIVE_RESULT") {
    (async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab) return sendResponse(null);
      const cached = await chrome.storage.session.get(`res_${tab.id}`);
      sendResponse(cached[`res_${tab.id}`] || null);
    })();
    return true;
  }
});
