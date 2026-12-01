chrome.storage.sync.get(["apiBase", "token"], ({ apiBase, token }) => {
  if (apiBase) document.getElementById("apiBase").value = apiBase;
  if (token) document.getElementById("token").value = token;
});

document.getElementById("save").addEventListener("click", () => {
  const apiBase = document.getElementById("apiBase").value.trim() || "http://127.0.0.1:8443";
  const token = document.getElementById("token").value.trim();
  chrome.storage.sync.set({ apiBase, token }, () => {
    const msg = document.getElementById("msg");
    msg.textContent = "✓ Saved";
    msg.className = "note ok";
  });
});
