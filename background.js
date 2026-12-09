// ThreatX Web Guard — background service worker.
// Forwards page reports to the ThreatX desktop app and shows the verdict on the toolbar icon.
const APP = "http://127.0.0.1:47800";

async function post(report) {
  const resp = await fetch(`${APP}/api/page`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(report),
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

async function setBadge(tabId, verdict) {
  const styles = {
    malicious: { text: "!", color: "#FF3B5C" },
    suspicious: { text: "?", color: "#FFB020" },
    clean: { text: "", color: "#34D399" },
    offline: { text: "off", color: "#6B7280" },
  };
  const s = styles[verdict] || styles.clean;
  try {
    await chrome.action.setBadgeText({ tabId, text: s.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: s.color });
  } catch { /* tab closed */ }
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.type !== "threatx-page" || !sender.tab) return;
  const tabId = sender.tab.id;
  (async () => {
    let result;
    try {
      result = await post(msg.report);
    } catch (e) {
      result = { verdict: "offline", reasons: ["The ThreatX app is not running or the browser extension module is turned off."] };
    }
    await chrome.storage.session.set({ [`tab-${tabId}`]: { url: msg.report.url, ...result, at: Date.now() } });
    await setBadge(tabId, result.verdict);
    if (result.verdict === "malicious") {
      chrome.notifications.create(`threatx-${tabId}-${Date.now()}`, {
        type: "basic",
        iconUrl: "icons/icon128.png",
        title: "ThreatX: dangerous page",
        message: (result.reasons || []).slice(0, 2).join(" · ").slice(0, 250) || new URL(msg.report.url).hostname,
        priority: 2,
      });
    }
  })();
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove(`tab-${tabId}`));
