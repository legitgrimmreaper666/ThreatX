"""Adds location / network-owner data (DB-IP Lite or MaxMind GeoLite2) and AbuseIPDB reputation."""
from __future__ import annotations

import gzip
import io
import logging
import shutil
import tarfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import maxminddb

from .parsers import is_public

log = logging.getLogger("threatx.enrich")


class Enricher:
    def __init__(self, data_dir: Path, maxmind_account: str = "", maxmind_key: str = "", abuseipdb_key: str = ""):
        self.dir = data_dir
        self.mm_account = maxmind_account
        self.mm_key = maxmind_key
        self.abuse_key = abuseipdb_key
        self._lock = threading.Lock()
        self._city = None
        self._asn = None
        self._abuse_cache: dict[str, tuple[float, dict | None]] = {}
        self._abuse_day = ""
        self._abuse_count = 0
        self.status = "No location database yet"
        self.open()

    # ------------------------------------------------------------------ geo databases
    def _names(self) -> tuple[str, str]:
        if self.mm_account and self.mm_key:
            return "GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"
        return "dbip-city-lite.mmdb", "dbip-asn-lite.mmdb"

    def open(self) -> None:
        city_name, asn_name = self._names()
        with self._lock:
            for r in (self._city, self._asn):
                if r is not None:
                    r.close()
            self._city = self._asn = None
            for attr, name in (("_city", city_name), ("_asn", asn_name)):
                p = self.dir / name
                if p.exists():
                    try:
                        setattr(self, attr, maxminddb.open_database(str(p)))
                    except Exception as ex:  # corrupt download
                        log.error("Cannot open %s: %s", name, ex)
            self.status = f"{city_name}" if self._city else "No location database yet"

    def needs_update(self) -> bool:
        city_name, _ = self._names()
        p = self.dir / city_name
        max_age = 7 * 86400 if self.mm_account else 30 * 86400
        return not p.exists() or time.time() - p.stat().st_mtime > max_age

    def update(self) -> None:
        """Downloads the location databases (blocking; run in a thread)."""
        city_name, asn_name = self._names()
        tmp_files: list[tuple[Path, Path]] = []
        with httpx.Client(timeout=300, follow_redirects=True, headers={"User-Agent": "ThreatX-Hub/1.0"}) as client:
            if self.mm_account and self.mm_key:
                for edition, name in (("GeoLite2-City", city_name), ("GeoLite2-ASN", asn_name)):
                    r = client.get(f"https://download.maxmind.com/geoip/databases/{edition}/download?suffix=tar.gz",
                                   auth=(self.mm_account, self.mm_key))
                    r.raise_for_status()
                    with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:gz") as tar:
                        member = next(m for m in tar.getmembers() if m.name.endswith(".mmdb"))
                        tmp = self.dir / (name + ".new")
                        with tar.extractfile(member) as src, open(tmp, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                    tmp_files.append((tmp, self.dir / name))
            else:
                now = datetime.now(timezone.utc)
                months = [now.strftime("%Y-%m"), (now.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")]
                for kind, name in (("city", city_name), ("asn", asn_name)):
                    ok = False
                    for month in months:
                        r = client.get(f"https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz")
                        if r.status_code != 200:
                            continue
                        tmp = self.dir / (name + ".new")
                        tmp.write_bytes(gzip.decompress(r.content))
                        tmp_files.append((tmp, self.dir / name))
                        ok = True
                        break
                    if not ok:
                        raise RuntimeError(f"DB-IP {kind} database not available")
        with self._lock:
            for r in (self._city, self._asn):
                if r is not None:
                    r.close()
            self._city = self._asn = None
            for tmp, final in tmp_files:
                tmp.replace(final)
        self.open()
        log.info("Location databases updated: %s", self.status)

    def geo(self, ip: str | None) -> dict:
        if not ip:
            return {}
        if not is_public(ip):
            return {"countryCode": "LAN", "country": "Local network"}
        with self._lock:
            out: dict = {}
            try:
                c = self._city.get(ip) if self._city else None
                a = self._asn.get(ip) if self._asn else None
            except ValueError:
                return {}
        if c:
            country = c.get("country") or c.get("registered_country") or {}
            out["countryCode"] = country.get("iso_code")
            out["country"] = (country.get("names") or {}).get("en")
            subs = c.get("subdivisions") or []
            if subs:
                out["region"] = (subs[0].get("names") or {}).get("en")
            out["city"] = ((c.get("city") or {}).get("names") or {}).get("en")
            loc = c.get("location") or {}
            out["latitude"] = loc.get("latitude")
            out["longitude"] = loc.get("longitude")
        if a:
            out["asn"] = a.get("autonomous_system_number")
            out["asnOrg"] = a.get("autonomous_system_organization")
        return {k: v for k, v in out.items() if v is not None}

    # ------------------------------------------------------------------ AbuseIPDB
    async def abuse(self, client: httpx.AsyncClient, ip: str) -> dict | None:
        if not self.abuse_key or not is_public(ip):
            return None
        hit = self._abuse_cache.get(ip)
        if hit and time.time() - hit[0] < 86400:
            return hit[1]
        today = time.strftime("%Y-%m-%d")
        if today != self._abuse_day:
            self._abuse_day, self._abuse_count = today, 0
        if self._abuse_count >= 900:
            return None
        self._abuse_count += 1
        try:
            r = await client.get("https://api.abuseipdb.com/api/v2/check",
                                 params={"ipAddress": ip, "maxAgeInDays": 90},
                                 headers={"Key": self.abuse_key, "Accept": "application/json"}, timeout=15)
            if r.status_code != 200:
                return None
            d = r.json()["data"]
            res = {"abuseScore": d.get("abuseConfidenceScore"), "abuseReports": d.get("totalReports"),
                   "usageType": d.get("usageType"), "isp": d.get("isp"), "isTor": d.get("isTor")}
            self._abuse_cache[ip] = (time.time(), res)
            return res
        except Exception as ex:
            log.warning("AbuseIPDB check failed: %s", ex)
            return None

    async def enrich(self, client: httpx.AsyncClient, event: dict) -> dict:
        ip = event.get("sourceIp")
        if not ip:
            return event
        for k, v in self.geo(ip).items():
            event.setdefault(k, v)
        if event.get("severity") in ("Medium", "High", "Critical") and "abuseScore" not in event:
            a = await self.abuse(client, ip)
            if a:
                for k, v in a.items():
                    if v is not None:
                        event.setdefault(k, v)
        return event
