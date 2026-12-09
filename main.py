"""ThreatX hub — runs in Docker on your Synology NAS.

* Receives syslog from DSM (Log Center → Log Sending) and from your router on port 5514 (UDP and TCP).
* Turns failed NAS / SSH / router sign-ins, auto-blocks, scans and floods into ThreatX events.
* Adds location + network owner (and AbuseIPDB reputation if you set a key).
* Serves events to the ThreatX Windows app, accepts each PC's events, and stores daily backups.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse

from .enrich import Enricher
from .notify import Notifier
from .parsers import Analyzer, new_event, parse_syslog
from .store import EventStore, prune_backups, safe_name

VERSION = "1.0.0"
DATA = Path(os.environ.get("DATA_DIR", "/data"))
SYSLOG_PORT = int(os.environ.get("SYSLOG_PORT", "5514"))
RETENTION_DAYS = int(os.environ.get("HUB_RETENTION_DAYS", "365"))
BACKUP_RETENTION_DAYS = int(os.environ.get("BACKUP_RETENTION_DAYS", "60"))
NAS_HOSTS = {h.strip() for h in os.environ.get("NAS_HOSTNAMES", "").split(",") if h.strip()}

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("threatx.hub")


def _load_token() -> str:
    tok = os.environ.get("HUB_TOKEN", "").strip()
    if tok and tok != "change-me":
        return tok
    f = DATA / "hub_token.txt"
    DATA.mkdir(parents=True, exist_ok=True)
    if f.exists():
        return f.read_text().strip()
    tok = secrets.token_urlsafe(32)
    f.write_text(tok)
    log.warning("HUB_TOKEN not set in .env — generated one and saved it to %s", f)
    return tok


TOKEN = _load_token()
store = EventStore(DATA / "threatx-hub.db")
enricher = Enricher(DATA, os.environ.get("MAXMIND_ACCOUNT_ID", ""), os.environ.get("MAXMIND_LICENSE_KEY", ""),
                    os.environ.get("ABUSEIPDB_KEY", ""))
analyzer = Analyzer(nas_hosts=NAS_HOSTS)
notifier = Notifier()
queue: asyncio.Queue = asyncio.Queue(maxsize=50000)
stats = {"syslogReceived": 0, "eventsCreated": 0, "startedAt": time.time(), "lastSyslogFrom": None, "lastSyslogAt": None}


# ----------------------------------------------------------------------------- syslog listeners

class SyslogUdp(asyncio.DatagramProtocol):
    def datagram_received(self, data: bytes, addr):
        for line in data.decode("utf-8", "replace").splitlines():
            if line.strip():
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait((line, addr[0]))


async def syslog_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")[0]
    try:
        while line := await reader.readline():
            text = line.decode("utf-8", "replace").strip()
            if text:
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait((text, peer))
    finally:
        writer.close()


async def worker():
    async with httpx.AsyncClient() as client:
        while True:
            line, sender = await queue.get()
            try:
                stats["syslogReceived"] += 1
                stats["lastSyslogFrom"], stats["lastSyslogAt"] = sender, time.time()
                msg = parse_syslog(line, sender)
                log.debug("syslog %s %s: %s", msg.host, msg.app, msg.message)
                for ev in analyzer.analyze(msg):
                    await enricher.enrich(client, ev)
                    if store.add(ev):
                        stats["eventsCreated"] += 1
                        log.info("[%s] %s", ev["severity"], ev["title"])
                        if notifier.should_notify(ev):
                            await notifier.send(client, ev)
            except Exception:
                log.exception("Failed to process syslog line: %s", line[:300])


async def housekeeping():
    while True:
        try:
            if enricher.needs_update():
                log.info("Downloading location databases…")
                await asyncio.to_thread(enricher.update)
        except Exception as ex:
            log.error("Location database update failed: %s", ex)
        cutoff = (datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
        n = store.prune(cutoff)
        b = prune_backups(DATA / "backups", BACKUP_RETENTION_DAYS)
        if n or b:
            log.info("Housekeeping: removed %d old events, %d old backups", n, b)
        await asyncio.sleep(6 * 3600)


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI):
    loop = asyncio.get_running_loop()
    udp, _ = await loop.create_datagram_endpoint(SyslogUdp, local_addr=("0.0.0.0", SYSLOG_PORT))
    tcp = await asyncio.start_server(syslog_tcp, "0.0.0.0", SYSLOG_PORT)
    tasks = [asyncio.create_task(worker()), asyncio.create_task(housekeeping())]
    log.info("ThreatX hub %s ready — syslog on %d/udp+tcp, %d events stored", VERSION, SYSLOG_PORT, store.count())
    log.info("Phone notifications (ntfy): %s", notifier.status())
    try:
        yield
    finally:
        for t in tasks:
            t.cancel()
        udp.close()
        tcp.close()


app = FastAPI(title="ThreatX hub", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None)


def auth(request: Request):
    header = request.headers.get("authorization", "")
    supplied = header[7:].strip() if header.lower().startswith("bearer ") else request.headers.get("x-threatx-token", "")
    if not supplied or not secrets.compare_digest(supplied, TOKEN):
        raise HTTPException(status_code=401, detail="Invalid or missing hub token")


# ----------------------------------------------------------------------------- API

@app.get("/api/health", dependencies=[Depends(auth)])
def health():
    return {
        "ok": True, "version": VERSION, "events": store.count(), "geo": enricher.status,
        "syslogReceived": stats["syslogReceived"], "eventsCreated": stats["eventsCreated"],
        "lastSyslogFrom": stats["lastSyslogFrom"],
        "lastSyslogAt": datetime.fromtimestamp(stats["lastSyslogAt"], timezone.utc).isoformat() if stats["lastSyslogAt"] else None,
        "uptimeSeconds": int(time.time() - stats["startedAt"]),
        "notifications": notifier.status(),
    }


@app.get("/api/events", dependencies=[Depends(auth)])
def get_events(since_id: int = 0, limit: int = 500):
    return {"events": store.since(since_id, limit)}


@app.post("/api/events", dependencies=[Depends(auth)])
async def post_event(request: Request):
    e = await request.json()
    if not isinstance(e, dict) or not e.get("id") or not e.get("category"):
        raise HTTPException(status_code=400, detail="Event must be a ThreatX event JSON object with id and category")
    e.pop("hubId", None)
    hub_id = store.add(e)
    if hub_id and notifier.should_notify(e, from_pc=True):
        async with httpx.AsyncClient() as client:
            await notifier.send(client, e)
    return {"hubId": hub_id, "duplicate": hub_id is None}


@app.get("/api/stats", dependencies=[Depends(auth)])
def get_stats(days: int = 7):
    since = (datetime.now(timezone.utc) - timedelta(days=max(1, days))).strftime("%Y-%m-%dT%H:%M:%S")
    return store.stats(since)


@app.post("/api/backup", dependencies=[Depends(auth)])
async def backup(file: UploadFile = File(...), client: str = Form("unknown")):
    folder = DATA / "backups" / safe_name(client)
    folder.mkdir(parents=True, exist_ok=True)
    name = safe_name(file.filename or "backup.zip", "backup.zip")
    if not name.endswith(".zip"):
        name += ".zip"
    dest = folder / name
    size = 0
    with open(dest, "wb") as out:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > 2 * 1024 ** 3:
                out.close()
                dest.unlink(missing_ok=True)
                raise HTTPException(status_code=413, detail="Backup too large")
            out.write(chunk)
    log.info("Stored backup %s (%d bytes)", dest, size)
    return {"stored": str(dest.relative_to(DATA)), "bytes": size}


@app.post("/api/test", dependencies=[Depends(auth)])
async def test_event():
    """Creates a harmless test event so you can check that ThreatX receives hub events."""
    ev = new_event("NasLoginFailure", "Medium", "TEST: failed DSM sign-in from 203.0.113.50",
                   "This is a test event created from the hub dashboard. 203.0.113.50 is a documentation address — nothing happened.",
                   "Hub test", sourceIp="203.0.113.50", userName="admin", direction="Inbound", protocol="DSM",
                   extra={"Test": "yes"})
    async with httpx.AsyncClient() as client:
        await enricher.enrich(client, ev)
    hub_id = store.add(ev)
    return {"hubId": hub_id, "event": ev}


@app.post("/api/test-notification", dependencies=[Depends(auth)])
async def test_notification():
    """Sends a test push to your phone (ignores the severity/category filters)."""
    if not notifier.enabled:
        raise HTTPException(status_code=400, detail="Phone notifications are off: add TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID (or NTFY_TOPIC) to docker-compose.yml and rebuild the project")
    async with httpx.AsyncClient() as client:
        ok = await notifier.send(client, notifier.test_event())
    if not ok:
        raise HTTPException(status_code=502, detail=f"Not delivered: {notifier.last_error}")
    return {"sent": True, "status": notifier.status(), "reply": notifier.last_reply}


@app.get("/api/telegram-chat-id", dependencies=[Depends(auth)])
async def telegram_chat_id():
    """Lists chats that have messaged your bot, so you can copy your chat ID."""
    try:
        async with httpx.AsyncClient() as client:
            chats = await notifier.find_telegram_chats(client)
    except Exception as ex:
        raise HTTPException(status_code=400, detail=str(ex))
    return {"chats": chats}


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return (Path(__file__).parent / "dashboard.html").read_text(encoding="utf-8")


@app.exception_handler(HTTPException)
async def http_error(_request: Request, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
