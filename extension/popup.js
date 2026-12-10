const labels = {
  malicious: "Dangerous page",
  suspicious: "Suspicious page",
  clean: "No known threats",
  offline: "ThreatX app not reachable",
};

(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const data = tab ? (await chrome.storage.session.get(`tab-${tab.id}`))[`tab-${tab.id}`] : null;
  const verdictEl = document.getElementById("verdict");
  if (!data) {
    verdictEl.textContent = "Not checked yet (reload the page)";
  } else {
    verdictEl.textContent = labels[data.verdict] || data.verdict;
    verdictEl.className = `verdict ${data.verdict}`;
    document.getElementById("url").textContent = data.url;
    const ul = document.getElementById("reasons");
    for (const r of data.reasons || []) {
      const li = document.createElement("li");
      li.textContent = r;
      ul.appendChild(li);
    }
  }
  try {
    const r = await fetch("http://127.0.0.1:47800/api/ping");
    const j = await r.json();
    document.getElementById("status").textContent = `Connected to ThreatX ${j.version} on this PC.`;
  } catch {
    document.getElementById("status").textContent = "Start ThreatX and make sure “Browser extension bridge” is ticked in Settings.";
  }
})();
