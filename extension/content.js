/**
 * AI Crypto Shield — content script.
 * Детектит формы запроса seed-фразы и подозрительные web3-паттерны на странице.
 */

(function () {
  const SEED_HINTS = [
    "seed phrase", "secret phrase", "recovery phrase", "mnemonic",
    "12 words", "24 words", "private key", "backup phrase",
  ];

  function looksLikeSeedForm() {
    const text = (document.body?.innerText || "").toLowerCase();
    const hasHint = SEED_HINTS.some((h) => text.includes(h));
    const inputs = Array.from(document.querySelectorAll("input, textarea"));
    const textInputs = inputs.filter(
      (i) => (i.type === "text" || i.tagName === "TEXTAREA") && !i.value
    );
    return hasHint && textInputs.length >= 1;
  }

  function reportStatus() {
    const seedForm = looksLikeSeedForm();
    chrome.runtime.sendMessage({
      type: "PAGE_STATUS",
      seedForm,
      host: location.hostname,
    });
  }

  // Небольшая задержка, чтобы SPA успели отрисоваться
  setTimeout(reportStatus, 1500);

  // Баннер для seed-форм на подозрительных доменах
  if (looksLikeSeedForm()) {
    const banner = document.createElement("div");
    banner.id = "acs-seed-banner";
    banner.style.cssText = `
      position: fixed; z-index: 2147483647; bottom: 16px; right: 16px;
      background: #111827; color: #e5e7eb; border: 1px solid #ef4444;
      border-radius: 10px; padding: 12px 16px; font: 13px system-ui;
      box-shadow: 0 8px 24px rgba(0,0,0,.5); max-width: 320px;
    `;
    banner.innerHTML = `
      <b style="color:#fca5a5">🔑 Seed phrase requested</b><br>
      Make sure this is the official ${location.hostname} site before pasting your phrase.
      <div style="margin-top:8px">
        <a href="#" id="acs-dismiss" style="color:#93c5fd">Dismiss</a>
      </div>`;
    document.documentElement.appendChild(banner);
    banner.querySelector("#acs-dismiss").addEventListener("click", () => banner.remove());
  }
})();
