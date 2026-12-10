"""Phone push notifications via ntfy (https://ntfy.sh) and/or Telegram.

Telegram (recommended on Samsung phones):
  TELEGRAM_BOT_TOKEN    the token @BotFather gives you, e.g. 7123456789:AAH...
  TELEGRAM_CHAT_ID      your chat ID (the hub dashboard's "Find my Telegram chat ID" button shows it)

ntfy:
Configured with environment variables (docker-compose.yml → environment):
  NTFY_TOPIC            required to switch it on, e.g. threatx-7Hq2mX9pLs4vB8nR3kD1
  NTFY_URL              server, default https://ntfy.sh (or your own ntfy server)
  NTFY_TOKEN            optional access token (tk_…) if your topic/server needs one
  NTFY_MIN_SEVERITY     Info | Low | Medium | High | Critical   (default Low)
  NTFY_CATEGORIES       comma-separated categories to send, empty = all (e.g. NasLoginFailure,BruteForce)
  NTFY_MUTED_COUNTRIES  comma-separated country codes not to send (LAN = your own network)
  NTFY_COOLDOWN_MINUTES don't repeat the same threat within this many minutes (default 10)
  NTFY_PC_EVENTS        true/false — also send threats reported by your PCs (default true)
  HUB_PUBLIC_URL        optional, e.g. http://192.168.1.50:8787 — tapping a notification opens the dashboard
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone

import httpx

log = logging.getLogger("threatx.notify")

SEVERITIES = ["Info", "Low", "Medium", "High", "Critical"]
PRIORITY = {"Info": 1, "Low": 2, "Medium": 3, "High": 4, "Critical": 5}
EMOJI = {"Info": "information_source", "Low": "large_blue_circle", "Medium": "warning", "High": "warning", "Critical": "rotating_light"}
CATEGORY_NAMES = {
    "Malware": "Malware", "MaliciousIP": "Malicious IP", "MaliciousDomain": "Malicious domain", "Phishing": "Phishing",
    "MaliciousWebContent": "Malicious web content", "BruteForce": "Brute-force login", "PortScan": "Port scan",
    "DDoS": "DDoS / flood", "BotnetActivity": "Botnet activity", "ManInTheMiddle": "Man-in-the-middle",
    "DnsHijack": "DNS hijacking", "RogueDhcp": "Rogue DHCP", "SuspiciousCertificate": "Suspicious certificate",
    "AccountChange": "Account change", "LogTampering": "Log tampering", "NasLoginFailure": "NAS login attempt",
    "RouterAlert": "Router alert", "IntrusionAttempt": "Intrusion attempt", "SuspiciousProcess": "Suspicious program",
    "Persistence": "Persistence", "CredentialTheft": "Credential theft", "DefenseEvasion": "Defence evasion",
    "RemoteAccess": "Remote access", "Anomaly": "Unusual behaviour",
}


class Notifier:
    def __init__(self, env: dict | None = None):
        e = env if env is not None else os.environ
        self.topic = e.get("NTFY_TOPIC", "").strip()
        self.url = (e.get("NTFY_URL", "") or "https://ntfy.sh").strip().rstrip("/")
        self.token = e.get("NTFY_TOKEN", "").strip()
        sev = (e.get("NTFY_MIN_SEVERITY", "") or "Low").strip().capitalize()
        self.min_severity = sev if sev in SEVERITIES else "Low"
        self.categories = {x.strip() for x in e.get("NTFY_CATEGORIES", "").split(",") if x.strip()}
        self.muted = {x.strip().upper() for x in e.get("NTFY_MUTED_COUNTRIES", "").split(",") if x.strip()}
        self.cooldown = float(e.get("NTFY_COOLDOWN_MINUTES", "10") or 10) * 60
        self.pc_events = (e.get("NTFY_PC_EVENTS", "true") or "true").strip().lower() not in ("false", "0", "no")
        self.click = e.get("HUB_PUBLIC_URL", "").strip()
        self.tg_token = e.get("TELEGRAM_BOT_TOKEN", "").strip()
        self.tg_chat = e.get("TELEGRAM_CHAT_ID", "").strip()
        self._last: dict[str, float] = {}
        self.sent = 0
        self.last_error: str | None = None
        self.last_reply: str | None = None

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.tg_token and self.tg_chat)

    @property
    def enabled(self) -> bool:
        return bool(self.topic) or self.telegram_enabled

    def status(self) -> str:
        if not self.enabled:
            hint = " — Telegram token set, now add TELEGRAM_CHAT_ID" if self.tg_token else ""
            return "off (set TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID, or NTFY_TOPIC)" + hint
        targets = []
        if self.telegram_enabled:
            targets.append("Telegram")
        if self.topic:
            targets.append(f"ntfy {self.topic[:6]}…")
        s = f"on → {' + '.join(targets)} (min {self.min_severity}, {self.sent} sent)"
        return s + (f", last error: {self.last_error}" if self.last_error else "")

    def should_notify(self, ev: dict, from_pc: bool = False, now: float | None = None) -> bool:
        if not self.enabled:
            return False
        if from_pc and not self.pc_events:
            return False
        now = time.time() if now is None else now
        sev = ev.get("severity", "Medium")
        level = SEVERITIES.index(sev) if sev in SEVERITIES else 2
        if level < SEVERITIES.index(self.min_severity):
            return False
        if self.categories and ev.get("category") not in self.categories:
            return False
        if (ev.get("countryCode") or "").upper() in self.muted:
            return False
        key = f"{ev.get('category')}|{ev.get('sourceIp')}|{ev.get('title')}"
        last = self._last.get(key)
        if last is not None and now - last < self.cooldown:
            return False
        self._last[key] = now
        if len(self._last) > 5000:
            self._last.clear()
        return True

    def build(self, ev: dict) -> dict:
        """The ntfy JSON publish body (sent to the server's root URL)."""
        sev = ev.get("severity", "Medium")
        cat = CATEGORY_NAMES.get(ev.get("category", ""), ev.get("category", "Threat"))
        lines = [ev.get("description") or ""]
        src = ev.get("sourceIp")
        if src:
            where = ", ".join(x for x in (ev.get("city"), ev.get("country")) if x)
            lines.append(f"Source: {src}" + (f" ({where})" if where else "") + (f" · {ev['asnOrg']}" if ev.get("asnOrg") else ""))
        if ev.get("userName"):
            lines.append(f"User: {ev['userName']}")
        if ev.get("abuseScore") is not None:
            lines.append(f"AbuseIPDB score: {ev['abuseScore']}%")
        lines.append(f"Device: {ev.get('origin', '?')}")
        try:
            ts = datetime.fromisoformat(ev["timestampUtc"].replace("Z", "+00:00")).astimezone()
            lines.append(f"Time: {ts:%a %d %b %H:%M:%S}")
        except Exception:
            pass
        body = {
            "topic": self.topic,
            "title": f"{sev.upper()} · {cat}: {ev.get('title', '')}"[:250],
            "message": "\n".join(l for l in lines if l)[:3900],
            "priority": PRIORITY.get(sev, 3),
            "tags": [EMOJI.get(sev, "warning"), "threatx"],
        }
        if self.click:
            body["click"] = self.click
        return body

    def build_text(self, ev: dict) -> str:
        """Plain-text message for Telegram."""
        icon = {"Critical": "\U0001F534", "High": "\U0001F7E0", "Medium": "\U0001F7E1", "Low": "\U0001F535"}.get(ev.get("severity", ""), "\u26AA")
        b = self.build(ev)
        text = f"{icon} {b['title']}\n\n{b['message']}"
        if self.click:
            text += f"\n\nDashboard: {self.click}"
        return text[:4000]

    async def send(self, client: httpx.AsyncClient, ev: dict) -> bool:
        """Sends to every configured channel. True if at least one accepted it."""
        results = []
        if self.telegram_enabled:
            results.append(await self._send_telegram(client, ev))
        if self.topic:
            results.append(await self._send_ntfy(client, ev))
        if any(results):
            self.sent += 1
        return any(results)

    async def _send_telegram(self, client: httpx.AsyncClient, ev: dict) -> bool:
        try:
            r = await client.post(f"https://api.telegram.org/bot{self.tg_token}/sendMessage",
                                  json={"chat_id": self.tg_chat, "text": self.build_text(ev), "disable_web_page_preview": True},
                                  timeout=15)
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            self.last_reply = f"Telegram: HTTP {r.status_code} {str(data)[:200]}"
            if not data.get("ok"):
                self.last_error = f"Telegram refused: {data.get('description') or r.text[:150]}"
                log.warning(self.last_error)
                return False
            self.last_error = None
            return True
        except Exception as ex:
            self.last_error = f"Telegram: {ex}"
            log.warning("Telegram send failed: %s", ex)
            return False

    async def find_telegram_chats(self, client: httpx.AsyncClient) -> list[dict]:
        """Chats that recently messaged the bot (send your bot any message first)."""
        if not self.tg_token:
            raise ValueError("TELEGRAM_BOT_TOKEN is not set")
        r = await client.get(f"https://api.telegram.org/bot{self.tg_token}/getUpdates", timeout=15)
        data = r.json()
        if not data.get("ok"):
            raise ValueError(data.get("description") or "Telegram refused the token")
        chats = {}
        for u in data.get("result", []):
            msg = u.get("message") or u.get("edited_message") or u.get("channel_post") or {}
            chat = msg.get("chat") or {}
            if "id" in chat:
                name = chat.get("title") or " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x) or chat.get("username") or ""
                chats[chat["id"]] = {"id": chat["id"], "name": name, "type": chat.get("type")}
        return list(chats.values())

    async def _send_ntfy(self, client: httpx.AsyncClient, ev: dict) -> bool:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        try:
            r = await client.post(self.url + "/", json=self.build(ev), headers=headers, timeout=15)
            self.last_reply = f"HTTP {r.status_code} from {r.url.host}: {r.text[:300]}"
            if r.status_code >= 300:
                self.last_error = f"HTTP {r.status_code}: {r.text[:120]}"
                log.warning("ntfy publish failed: %s", self.last_error)
                return False
            # A genuine ntfy reply is JSON echoing the message id and our topic. Anything else means
            # something on the network (a filter, proxy or captive portal) answered instead of ntfy.
            try:
                reply = r.json()
            except ValueError:
                reply = {}
            if not isinstance(reply, dict) or not reply.get("id") or reply.get("topic") != self.topic:
                self.last_error = f"unexpected reply (not from ntfy?): {self.last_reply}"
                log.warning("ntfy publish: %s", self.last_error)
                return False
            self.last_error = None
            log.info("ntfy accepted message %s on topic %s", reply.get("id"), reply.get("topic"))
            return True
        except Exception as ex:
            self.last_error = str(ex)
            log.warning("ntfy publish failed: %s", ex)
            return False

    def test_event(self) -> dict:
        return {
            "id": "ntfy-test", "timestampUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "category": "NasLoginFailure", "severity": "Medium", "title": "Test notification from your ThreatX hub",
            "description": "If you can read this on your phone, ThreatX phone alerts are working.", "origin": "ThreatX hub",
        }
