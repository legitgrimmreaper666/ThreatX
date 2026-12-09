"""Run with:  pip install -r requirements.txt pytest  &&  pytest -q   (from the hub folder)"""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="threatx-hub-test-")
os.environ["HUB_TOKEN"] = "test-token-123"
os.environ["SYSLOG_PORT"] = "15514"

from app.parsers import Analyzer, parse_syslog  # noqa: E402


def analyze(lines, sender="192.168.1.50", now=1000.0, analyzer=None):
    a = analyzer or Analyzer()
    out = []
    for i, l in enumerate(lines):
        out += a.analyze(parse_syslog(l, sender), now=now + i)
    return out


def test_syslog_framing():
    m = parse_syslog("<14>Nov 30 20:15:01 DS224 Connection: User [admin] from [203.0.113.5] failed to log in via [DSM] due to authorization failure.", "10.0.0.2")
    assert (m.host, m.app) == ("DS224", "Connection") and m.message.startswith("User [admin]")
    m = parse_syslog("<134>1 2026-11-30T20:15:01+10:30 DS224 Connection - - - User [x] from [1.2.3.4] failed to sign in to [DSM] via [password] due to authorization failure.", "10.0.0.2")
    assert m.host == "DS224" and "failed to sign in" in m.message
    m = parse_syslog("187 <14>Nov 30 20:15:01 router kernel: hello", "10.0.0.1")
    assert m.host == "router" and m.app == "kernel"


def test_dsm_failed_login_and_brute_force():
    line = "<14>Nov 30 20:15:01 DS224 Connection: User [admin] from [203.0.113.5] failed to sign in to [DSM] via [password] due to authorization failure."
    events = analyze([line] * 5)
    fails = [e for e in events if e["title"].startswith("Failed")]
    brute = [e for e in events if "Brute-force" in e["title"]]
    assert len(fails) == 5
    assert fails[0]["category"] == "NasLoginFailure" and fails[0]["sourceIp"] == "203.0.113.5" and fails[0]["userName"] == "admin"
    assert fails[0]["protocol"] == "DSM" and fails[0]["severity"] == "Low"  # 203.0.113.0/24 is a documentation range, not "global"
    assert len(brute) == 1 and brute[0]["severity"] == "High"


def test_dsm_public_ip_and_old_wording():
    events = analyze(["<14>Nov 30 20:15:01 DS224 Connection: User [root] from [45.9.20.1] failed to log in via [SSH] due to authorization failure."])
    assert events[0]["severity"] == "Medium" and events[0]["protocol"] == "SSH"


def test_dsm_auto_block_and_internet_signin():
    events = analyze([
        "<14>Nov 30 20:15:01 DS224 Connection: Host [45.9.20.1] was blocked via [SSH].",
        "<14>Nov 30 20:16:01 DS224 Connection: User [me] from [8.8.4.4] signed in to [DSM] successfully via [password].",
        "<14>Nov 30 20:17:01 DS224 Connection: User [me] from [192.168.1.20] signed in to [DSM] successfully via [password].",
    ])
    assert events[0]["title"] == "DS224 auto-blocked 45.9.20.1" and events[0]["action"].startswith("Blocked")
    assert len(events) == 2 and events[1]["userName"] == "me" and events[1]["action"] == "Allowed"


def test_sshd():
    events = analyze(["<38>Nov 30 20:15:01 DS224 sshd[1234]: Failed password for invalid user oracle from 45.9.20.1 port 51234 ssh2"])
    assert events[0]["category"] == "NasLoginFailure" and events[0]["sourcePort"] == 51234 and events[0]["protocol"] == "SSH"


def test_router_scan_and_flood_from_iptables():
    a = Analyzer()
    lines = [f"<4>Nov 30 20:15:01 RT-AX86U kernel: DROP IN=eth0 OUT= SRC=45.9.20.1 DST=101.0.0.2 LEN=44 PROTO=TCP SPT=40000 DPT={p} SYN" for p in range(20, 40)]
    events = analyze(lines, sender="192.168.1.1", analyzer=a)
    assert [e["category"] for e in events] == ["PortScan"]
    assert events[0]["origin"] == "Router RT-AX86U"
    flood = [f"<4>Nov 30 20:15:01 RT-AX86U kernel: DROP SRC=45.9.20.2 DST=101.0.0.2 PROTO=UDP SPT=1 DPT=53" for _ in range(300)]
    out = []
    for l in flood:
        out += a.analyze(parse_syslog(l, "192.168.1.1"), now=2000.0)
    assert [e["category"] for e in out] == ["DDoS"]


def test_router_attack_keyword_and_login_fail():
    events = analyze([
        "<4>Nov 30 20:15:01 router: [DoS attack: SYN/ACK Scan] from source: 45.9.20.1, port 443",
        "<4>Nov 30 20:15:05 router: Admin login failed from 192.168.1.77",
    ], sender="192.168.1.1")
    assert events[0]["category"] in ("DDoS", "PortScan") and events[0]["sourceIp"] == "45.9.20.1"
    assert events[1]["category"] == "RouterAlert" and events[1]["sourceIp"] == "192.168.1.77"


def test_noise_ignored():
    assert analyze(["<14>Nov 30 20:15:01 DS224 System: System successfully ran a scheduled task."]) == []


def test_api_end_to_end():
    from fastapi.testclient import TestClient
    from app import main
    with TestClient(main.app) as c:
        assert c.get("/api/health").status_code == 401
        h = {"Authorization": "Bearer test-token-123"}
        assert c.get("/api/health", headers=h).json()["ok"] is True
        # a PC pushes an event
        ev = {"id": "abc123", "category": "PortScan", "severity": "High", "title": "Port scan from 45.9.20.1",
              "timestampUtc": "2026-11-30T09:00:00Z", "origin": "MY-PC", "sourceIp": "45.9.20.1"}
        r = c.post("/api/events", json=ev, headers=h).json()
        assert r["hubId"] and not r["duplicate"]
        assert c.post("/api/events", json=ev, headers=h).json()["duplicate"] is True
        # test event + pull
        c.post("/api/test", headers=h)
        events = c.get("/api/events?since_id=0&limit=50", headers=h).json()["events"]
        assert len(events) == 2 and events[0]["hubId"] < events[1]["hubId"]
        assert c.get(f"/api/events?since_id={events[0]['hubId']}", headers=h).json()["events"][0]["title"].startswith("TEST")
        # stats + backup upload
        assert c.get("/api/stats?days=3650", headers=h).json()["total"] == 2
        r = c.post("/api/backup", headers=h, files={"file": ("ThreatX-backup-PC-2026-11-30.zip", b"PK\x03\x04data", "application/zip")},
                   data={"client": "MY-PC"}).json()
        assert r["stored"] == "backups/MY-PC/ThreatX-backup-PC-2026-11-30.zip" and r["bytes"] == 8
        # path traversal attempt is neutralised
        r = c.post("/api/backup", headers=h, files={"file": ("../../evil.zip", b"x", "application/zip")}, data={"client": "../.."}).json()
        assert ".." not in r["stored"]
        assert "ThreatX" in c.get("/").text


def test_ntfy_filters_and_message():
    from app.notify import Notifier
    n = Notifier({"NTFY_TOPIC": "threatx-test", "NTFY_MIN_SEVERITY": "Medium", "NTFY_MUTED_COUNTRIES": "lan", "HUB_PUBLIC_URL": "http://192.168.1.50:8787"})
    ev = {"category": "NasLoginFailure", "severity": "High", "title": "Brute-force attack on DS224 from 45.9.20.1",
          "description": "6 failed DSM sign-ins in 10 minutes.", "sourceIp": "45.9.20.1", "city": "Amsterdam",
          "country": "Netherlands", "asnOrg": "Example AS", "origin": "NAS DS224", "timestampUtc": "2026-12-09T06:00:00Z"}
    assert n.should_notify(ev, now=1000)
    assert not n.should_notify(ev, now=1100)            # cooldown
    assert n.should_notify(ev, now=1000 + 601)          # after 10 min
    assert not n.should_notify({**ev, "severity": "Low", "title": "x"}, now=5000)       # below minimum
    assert not n.should_notify({**ev, "countryCode": "LAN", "title": "y"}, now=5000)    # muted
    body = n.build(ev)
    assert body["topic"] == "threatx-test" and body["priority"] == 4 and body["click"] == "http://192.168.1.50:8787"
    assert body["title"].startswith("HIGH · NAS login attempt: Brute-force") and "Amsterdam, Netherlands" in body["message"]
    assert not Notifier({}).should_notify(ev)           # off without a topic


def test_ntfy_end_to_end_with_fake_server():
    """Runs a tiny fake ntfy server and checks the hub really publishes to it."""
    import json, threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    received = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append((self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            body = received[-1][2]
            self.send_response(200); self.end_headers()
            self.wfile.write(json.dumps({"id": "abc123", "event": "message", "topic": body["topic"]}).encode())
        def log_message(self, *a): pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    from fastapi.testclient import TestClient
    from app import main
    from app.notify import Notifier
    main.notifier = Notifier({"NTFY_TOPIC": "tx-e2e", "NTFY_URL": f"http://127.0.0.1:{srv.server_port}", "NTFY_TOKEN": "tk_abc"})
    with TestClient(main.app) as c:
        h = {"Authorization": "Bearer test-token-123"}
        assert c.post("/api/test-notification", headers=h).json()["sent"] is True
        c.post("/api/events", headers=h, json={"id": "pc-evt-1", "category": "Malware", "severity": "Critical", "title": "Malware detected: X",
                                               "timestampUtc": "2026-12-09T06:00:00Z", "origin": "MY-PC"})
        assert "notifications" in c.get("/api/health", headers=h).json()
    srv.shutdown()
    assert len(received) == 2 and received[0][0] == "/" and received[0][1] == "Bearer tk_abc"
    assert received[0][2]["topic"] == "tx-e2e" and received[1][2]["priority"] == 5


def test_ntfy_rejects_fake_success():
    """A 200 reply that isn't ntfy's (e.g. a filter page) must not count as sent."""
    import asyncio, httpx
    from app.notify import Notifier
    n = Notifier({"NTFY_TOPIC": "tx-x", "NTFY_URL": "http://fake.test"})
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="<html>Blocked by your network</html>"))
    async def go():
        async with httpx.AsyncClient(transport=transport) as c:
            return await n.send(c, n.test_event())
    assert asyncio.run(go()) is False and "unexpected reply" in n.last_error


def test_telegram_send_and_chat_lookup():
    import asyncio, httpx, json as _json
    from app.notify import Notifier
    seen = []
    def handler(req):
        seen.append(req)
        if req.url.path.endswith("/getUpdates"):
            return httpx.Response(200, json={"ok": True, "result": [{"update_id": 1, "message": {"chat": {"id": 987654321, "first_name": "Sam", "type": "private"}, "text": "/start"}}]})
        body = _json.loads(req.content)
        assert body["chat_id"] == "987654321" and "MEDIUM" in body["text"]
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 5}})
    n = Notifier({"TELEGRAM_BOT_TOKEN": "123:ABC", "TELEGRAM_CHAT_ID": "987654321"})
    assert n.enabled and n.telegram_enabled and "Telegram" in n.status()
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await n.send(c, n.test_event()), await n.find_telegram_chats(c)
    ok, chats = asyncio.run(go())
    assert ok and n.sent == 1 and chats == [{"id": 987654321, "name": "Sam", "type": "private"}]
    assert seen[0].url.path == "/bot123:ABC/sendMessage"
    # token set but no chat yet -> off, with a hint
    assert "add TELEGRAM_CHAT_ID" in Notifier({"TELEGRAM_BOT_TOKEN": "123:ABC"}).status()
    # wrong token -> clear error
    bad = Notifier({"TELEGRAM_BOT_TOKEN": "1:x", "TELEGRAM_CHAT_ID": "1"})
    async def go2():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(401, json={"ok": False, "description": "Unauthorized"}))) as c:
            return await bad.send(c, bad.test_event())
    assert asyncio.run(go2()) is False and "Unauthorized" in bad.last_error
