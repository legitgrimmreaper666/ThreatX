// ThreatX Web Guard — content script.
// Collects what a page loads (scripts, frames, form targets) plus a few suspicious-code signals,
// and hands it to the background worker, which forwards it to the ThreatX app on 127.0.0.1.
(() => {
  const MINER = /coinhive|coin-hive|cryptonight|cryptoloot|webminepool|minero\.cc|deepminer|coinimp|jsecoin|monerominer|webmine\.pro|crypto-?miner/i;
  const OBFUSCATED = /eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/i;
  const HEX_BLOB = /(\\x[0-9a-f]{2}){300,}/i;

  const abs = (u) => {
    try { return new URL(u, location.href).href; } catch { return null; }
  };
  const host = (u) => {
    try { return new URL(u, location.href).hostname; } catch { return ""; }
  };

  function collect() {
    const scripts = [...document.scripts].map((s) => s.src).filter(Boolean).map(abs).filter(Boolean);
    const iframes = [...document.querySelectorAll("iframe[src]")].map((f) => abs(f.getAttribute("src"))).filter(Boolean);
    const forms = [...document.forms];
    const formActions = forms.map((f) => abs(f.getAttribute("action") || location.href)).filter(Boolean);
    const flags = [];

    // Crypto-miners (by script URL or inline code)
    for (const s of document.scripts) {
      const text = s.src || (s.textContent || "").slice(0, 20000);
      if (MINER.test(text)) { flags.push({ type: "cryptominer", detail: (s.src || "inline script").slice(0, 200) }); break; }
    }

    // Obfuscated inline code
    for (const s of document.scripts) {
      if (s.src) continue;
      const t = s.textContent || "";
      if (t.length > 500 && (OBFUSCATED.test(t) || HEX_BLOB.test(t))) {
        flags.push({ type: "obfuscatedScript", detail: `inline script of ${t.length.toLocaleString()} characters` });
        break;
      }
    }

    // Password forms that post to another site, or without encryption
    for (const f of forms) {
      if (!f.querySelector('input[type="password"]')) continue;
      const action = abs(f.getAttribute("action") || location.href) || "";
      const actionHost = host(action);
      if (actionHost && actionHost !== location.hostname && !actionHost.endsWith("." + location.hostname.split(".").slice(-2).join("."))) {
        flags.push({ type: "credentialFormOffsite", detail: `password form sends to ${actionHost}` });
      }
      if (action.startsWith("http://") || location.protocol === "http:") {
        flags.push({ type: "insecurePasswordForm", detail: action.slice(0, 200) });
      }
    }

    // Invisible frames from other sites
    for (const f of document.querySelectorAll("iframe[src]")) {
      const src = abs(f.getAttribute("src"));
      if (!src || host(src) === location.hostname) continue;
      const st = getComputedStyle(f);
      const tiny = (f.offsetWidth <= 2 && f.offsetHeight <= 2) || st.display === "none" || st.visibility === "hidden" || st.opacity === "0";
      if (tiny) { flags.push({ type: "hiddenIframe", detail: host(src) }); break; }
    }

    return {
      url: location.href,
      title: document.title.slice(0, 200),
      scripts: [...new Set(scripts)].slice(0, 300),
      iframes: [...new Set(iframes)].slice(0, 100),
      formActions: [...new Set(formActions)].slice(0, 50),
      flags,
    };
  }

  let lastScriptCount = -1;
  function send() {
    const report = collect();
    if (report.scripts.length === lastScriptCount && lastScriptCount !== -1) return;
    lastScriptCount = report.scripts.length;
    chrome.runtime.sendMessage({ type: "threatx-page", report }).catch(() => {});
  }

  send();
  // Pages often load more scripts after the first paint — check once more.
  setTimeout(send, 5000);
})();
