"""Turns syslog lines from Synology DSM and routers into ThreatX events.

Everything here is pure (no I/O) so it can be unit-tested.
"""
from __future__ import annotations

import ipaddress
import re
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

# ----------------------------------------------------------------------------- syslog framing

_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<procid>\S+) (?P<msgid>\S+) "
    r"(?P<sd>-|(?:\[.*?\])+) ?(?P<msg>.*)$", re.S)
_RFC3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?P<host>\S+) (?P<rest>.*)$", re.S)
_TAG = re.compile(r"^(?P<app>[\w./\-]+)(?:\[\d+\])?: ?(?P<msg>.*)$", re.S)


@dataclass
class SyslogMessage:
    host: str
    app: str
    message: str
    sender_ip: str
    raw: str


def parse_syslog(line: str, sender_ip: str) -> SyslogMessage:
    line = line.strip().lstrip("\ufeff")
    # RFC 6587 octet counting: "123 <34>..."
    m = re.match(r"^\d+ (<\d{1,3}>.*)$", line, re.S)
    if m:
        line = m.group(1)
    m = _RFC5424.match(line)
    if m:
        msg = m.group("msg").lstrip("\ufeff")
        return SyslogMessage(m.group("host"), m.group("app"), msg, sender_ip, line)
    m = _RFC3164.match(line)
    if m:
        rest = m.group("rest")
        t = _TAG.match(rest)
        if t:
            return SyslogMessage(m.group("host"), t.group("app"), t.group("msg"), sender_ip, line)
        return SyslogMessage(m.group("host"), "", rest, sender_ip, line)
    # Unframed message (some routers)
    return SyslogMessage(sender_ip, "", re.sub(r"^<\d{1,3}>", "", line), sender_ip, line)


# ----------------------------------------------------------------------------- helpers

def is_public(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return a.is_global


def valid_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return None


def new_event(category: str, severity: str, title: str, description: str, origin: str, **kw) -> dict:
    e = {
        "id": uuid.uuid4().hex,
        "timestampUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "detector": "Hub",
        "origin": origin,
        "action": kw.pop("action", "Detected"),
    }
    for k, v in kw.items():
        if v is not None and v != "":
            e[k] = v
    return e


# ----------------------------------------------------------------------------- patterns

# Synology DSM connection logs (DSM 6 and 7 wordings)
DSM_FAILED = re.compile(
    r"[Uu]ser \[(?P<user>[^\]]*)\] from \[(?P<ip>[^\]]+)\] failed to (?:log|sign) in(?: to)?(?: via)? \[(?P<svc>[^\]]+)\]"
    r"(?: via \[(?P<method>[^\]]+)\])?(?: due to (?P<reason>[^.]+))?")
DSM_SUCCESS = re.compile(
    r"[Uu]ser \[(?P<user>[^\]]*)\] from \[(?P<ip>[^\]]+)\] (?:logged|signed) in(?: to)?(?: via)? \[(?P<svc>[^\]]+)\]")
DSM_BLOCKED = re.compile(
    r"(?:Host|IP address|IP) \[(?P<ip>[^\]]+)\] (?:was|has been) blocked(?: by auto block)?(?: via \[(?P<svc>[^\]]+)\])?", re.I)
SSHD_FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)")
SSHD_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")

# Routers
ROUTER_ATTACK = re.compile(
    r"(?P<kind>SYN[ _-]?flood|ICMP[ _-]?flood|UDP[ _-]?flood|ping[ _-]?of[ _-]?death|smurf|land[ _-]?attack|tear[ _-]?drop|"
    r"D?DoS|port[ _-]?scan|scan attack|IP[ _-]?spoof|attack)", re.I)
ROUTER_LOGIN_FAIL = re.compile(r"(?:log ?in|sign ?in|auth\w*)[^\n]{0,40}?(?:fail\w*|denied|invalid|incorrect)", re.I)
IPTABLES = re.compile(r"SRC=(?P<src>[0-9a-fA-F:.]+) DST=(?P<dst>[0-9a-fA-F:.]+).*?PROTO=(?P<proto>\w+)(?:.*?SPT=(?P<spt>\d+))?(?:.*?DPT=(?P<dpt>\d+))?", re.S)
DROP_WORD = re.compile(r"\b(DROP|DROPPED|BLOCK|BLOCKED|REJECT|DENY|DENIED)\b", re.I)
IPV4 = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")


# ----------------------------------------------------------------------------- analyzer

@dataclass
class Analyzer:
    """Stateful: keeps short windows of failures and drops to spot brute force, scans and floods."""

    brute_threshold: int = 5          # failures per IP within 10 minutes
    scan_threshold: int = 15          # distinct ports per IP within 60 s
    flood_threshold: int = 300        # drops per IP within 10 s
    nas_hosts: set[str] = field(default_factory=set)
    _fails: dict = field(default_factory=lambda: defaultdict(deque))
    _ports: dict = field(default_factory=lambda: defaultdict(deque))
    _drops: dict = field(default_factory=lambda: defaultdict(deque))
    _reported: dict = field(default_factory=dict)

    def _once(self, key: str, window: float, now: float) -> bool:
        last = self._reported.get(key)
        if last is not None and now - last < window:
            return False
        self._reported[key] = now
        return True

    def analyze(self, m: SyslogMessage, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        text = m.message
        nas = self._is_nas(m)
        origin = f"{'NAS' if nas else 'Router'} {m.host}"
        out: list[dict] = []

        # ---- Synology / sshd sign-in failures
        fm = DSM_FAILED.search(text) or SSHD_FAILED.search(text) or SSHD_INVALID.search(text)
        if fm:
            ip = valid_ip(fm.group("ip"))
            user = fm.groupdict().get("user") or "?"
            svc = fm.groupdict().get("svc") or "SSH"  # only the DSM pattern names the service; the others are sshd
            reason = fm.groupdict().get("reason")
            public = is_public(ip)
            cat = "NasLoginFailure" if nas else "RouterAlert"
            out.append(new_event(
                cat, "Medium" if public else "Low",
                f"Failed {svc} sign-in on {m.host} from {ip}",
                f"Sign-in as '{user}' to {svc} on {m.host} failed" + (f" ({reason.strip()})" if reason else "") + "."
                + (" The attempt came from the internet." if public else " The attempt came from your local network."),
                origin, sourceIp=ip, userName=user, direction="Inbound", protocol=svc,
                sourcePort=int(fm.group("port")) if "port" in fm.groupdict() and fm.group("port") else None,
                extra={"Device": m.host, "Raw log": text[:300]}))
            out += self._brute(ip, user, svc, m.host, origin, cat, now)
            return out

        bm = DSM_BLOCKED.search(text)
        if bm:
            ip = valid_ip(bm.group("ip"))
            svc = bm.group("svc") or "all services"
            if self._once(f"blocked|{ip}", 600, now):
                out.append(new_event(
                    "NasLoginFailure" if nas else "RouterAlert", "Medium",
                    f"{m.host} auto-blocked {ip}",
                    f"{m.host} blocked {ip} from {svc} after repeated failed sign-ins (Synology Auto Block).",
                    origin, sourceIp=ip, direction="Inbound", action=f"Blocked by {m.host}",
                    extra={"Device": m.host, "Raw log": text[:300]}))
            return out

        sm = DSM_SUCCESS.search(text)
        if sm:
            ip = valid_ip(sm.group("ip"))
            if is_public(ip):
                out.append(new_event(
                    "NasLoginFailure" if nas else "RouterAlert", "Low",
                    f"Sign-in to {m.host} from the internet ({ip})",
                    f"User '{sm.group('user')}' signed in to {sm.group('svc')} on {m.host} from {ip}. If this wasn't you, change the password and enable 2-factor sign-in.",
                    origin, sourceIp=ip, userName=sm.group("user"), direction="Inbound", action="Allowed",
                    extra={"Device": m.host}))
            return out

        # ---- Firewall drop lines (iptables style) → scans and floods only (single drops are noise)
        ipt = IPTABLES.search(text)
        if ipt and DROP_WORD.search(text):
            src = valid_ip(ipt.group("src"))
            if src and is_public(src):
                out += self._drops_and_scans(src, ipt.group("dpt"), ipt.group("proto"), m.host, origin, now)
            return out

        # ---- Router attack keywords
        am = ROUTER_ATTACK.search(text)
        if am and not nas:
            ip = next((valid_ip(x) for x in IPV4.findall(text) if is_public(x)), None) or next((valid_ip(x) for x in IPV4.findall(text)), None)
            kind = am.group("kind")
            k = kind.lower().replace("_", " ").replace("-", " ")
            cat = "PortScan" if "scan" in k else "DDoS" if any(w in k for w in ("flood", "dos", "smurf", "death", "land", "tear")) else "RouterAlert"
            if self._once(f"attack|{k}|{ip}", 300, now):
                out.append(new_event(
                    cat, "High",
                    f"Router reported {kind}" + (f" from {ip}" if ip else ""),
                    f"{m.host} logged: {text[:400]}",
                    origin, sourceIp=ip, direction="Inbound", action="Reported by router",
                    extra={"Device": m.host}))
            return out

        if ROUTER_LOGIN_FAIL.search(text) and not nas:
            ip = next((valid_ip(x) for x in IPV4.findall(text)), None)
            out.append(new_event(
                "RouterAlert", "Medium" if is_public(ip) else "Low",
                f"Failed sign-in to router {m.host}" + (f" from {ip}" if ip else ""),
                f"{m.host} logged: {text[:400]}", origin, sourceIp=ip, direction="Inbound",
                extra={"Device": m.host}))
            out += self._brute(ip, "?", "router admin", m.host, origin, "RouterAlert", now)
        return out

    def _is_nas(self, m: SyslogMessage) -> bool:
        if m.host in self.nas_hosts or m.sender_ip in self.nas_hosts:
            return True
        t = m.message
        return bool(DSM_FAILED.search(t) or DSM_SUCCESS.search(t) or DSM_BLOCKED.search(t)) or m.app.lower() in (
            "connection", "synoaccess", "synoscgi", "sshd", "dsm", "webapi")

    def _brute(self, ip, user, svc, host, origin, cat, now) -> list[dict]:
        key = ip or "unknown"
        q = self._fails[key]
        q.append(now)
        while q and now - q[0] > 600:
            q.popleft()
        if len(q) >= self.brute_threshold and self._once(f"brute|{key}", 1800, now):
            public = is_public(ip)
            return [new_event(
                cat, "Critical" if public else "High",
                f"Brute-force attack on {host}" + (f" from {ip}" if ip else ""),
                f"{len(q)} failed {svc} sign-ins in 10 minutes (latest user '{user}'). "
                + ("Someone on the internet is guessing passwords. Make sure Auto Block and 2-factor sign-in are on, and avoid exposing DSM directly to the internet."
                   if public else "A device on your own network is guessing passwords — check it for malware."),
                origin, sourceIp=ip, userName=user, direction="Inbound",
                extra={"Device": host, "Attempts (10 min)": str(len(q))})]
        return []

    def _drops_and_scans(self, src, dpt, proto, host, origin, now) -> list[dict]:
        out = []
        drops = self._drops[src]
        drops.append(now)
        while drops and now - drops[0] > 10:
            drops.popleft()
        if dpt:
            ports = self._ports[src]
            ports.append((now, int(dpt)))
            while ports and now - ports[0][0] > 60:
                ports.popleft()
            distinct = {p for _, p in ports}
            if len(distinct) >= self.scan_threshold and self._once(f"scan|{src}", 1800, now):
                out.append(new_event(
                    "PortScan", "High", f"Port scan against your network from {src}",
                    f"{host} dropped probes from {src} to {len(distinct)} different ports in a minute "
                    f"(e.g. {', '.join(str(p) for p in sorted(distinct)[:12])}).",
                    origin, sourceIp=src, protocol=proto, direction="Inbound", action=f"Blocked by {host}",
                    extra={"Device": host, "Ports probed": str(len(distinct))}))
        if len(drops) >= self.flood_threshold and self._once(f"flood|{src}", 600, now):
            out.append(new_event(
                "DDoS", "High", f"Traffic flood against your network from {src}",
                f"{host} dropped {len(drops)} packets from {src} in 10 seconds.",
                origin, sourceIp=src, protocol=proto, direction="Inbound", action=f"Blocked by {host}",
                extra={"Device": host, "Packets in 10 s": str(len(drops))}))
        if len(self._drops) > 20000:
            self._drops.clear()
            self._ports.clear()
        return out
