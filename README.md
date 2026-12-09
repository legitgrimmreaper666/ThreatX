# ThreatX

A Windows threat monitor. ThreatX watches your network connections, Windows security logs and public
threat-intelligence feeds, and shows anything suspicious in a timeline, with a tray icon, notifications,
per-app firewall blocking, automatic blocking rules (port scans, brute force, remote-access probes,
blocklisted IPs, intrusion attempts, chosen countries) and daily log backups. An optional hub for a Synology NAS (Docker) collects
failed NAS and router sign-ins and can send phone alerts through Telegram or ntfy.

> ThreatX is a hobby project and a second layer of visibility. It is **not** a replacement for Microsoft
> Defender or another antivirus, and it cannot guarantee to detect every threat.

## Download and install

1. Open **[Releases](../../releases)** and download `ThreatX-Setup-x.y.z.exe` from the latest release.
2. Run it. The installer is **not code-signed**, so Windows SmartScreen shows *"Windows protected your PC"*.
   Click **More info → Run anyway**. Your browser may also warn that the file isn't commonly downloaded;
   choose **Keep**.
3. Approve the administrator prompt. ThreatX needs admin rights to read the Security log and manage
   firewall rules.

To check your download is genuine, compare its SHA-256 hash with the one in the release notes:

```powershell
Get-FileHash "$env:USERPROFILE\Downloads\ThreatX-Setup-1.1.3.exe" -Algorithm SHA256
```

**Requirements:** Windows 10 (1809+) or Windows 11, 64-bit. Everything else is optional:

| Optional | What it adds |
| --- | --- |
| [Npcap](https://npcap.com) | Packet-level checks (ARP spoofing, payload signatures) |
| [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) | Detailed process, registry and network events for intrusion detection |
| [Suricata](https://suricata.io) | Network IDS alerts with Emerging Threats Open rules |
| AbuseIPDB / VirusTotal API keys (free) | IP reputation scores and file-hash lookups |

## What ThreatX changes on your PC

So you know exactly what it does:

- Turns on Windows audit policies for sign-ins, process creation and scheduled tasks, and enlarges some event logs.
- Enables Windows Firewall logging of dropped packets and the DNS Client event log.
- Creates a scheduled task named **ThreatX** that starts it at sign-in (can be turned off in Settings).
- Adds firewall rules named **ThreatX Block …** / **ThreatX App Block …** only when you, or a blocking rule you switched on,
  block something. Automatic blocks expire after 24 hours by default; all blocks are listed on the Firewall Rules tab.
- Stores its data in `C:\ProgramData\ThreatX`. API keys are encrypted with Windows DPAPI.

Uninstalling removes the scheduled task and all ThreatX firewall rules.

## Privacy

ThreatX runs locally. It sends data off your PC only for features you turn on:

- IP addresses to **AbuseIPDB** and file hashes (not files) to **VirusTotal**, when you add API keys.
- Public threat feeds (abuse.ch, Spamhaus, OpenPhish) and the DB-IP location database are downloaded, nothing is uploaded.
- Events to **your own** NAS hub, if you set one up.

There is no telemetry and no account.

## Build from source

```powershell
winget install Microsoft.DotNet.SDK.10
winget install JRSoftware.InnoSetup
# open a NEW PowerShell window, then:
cd C:\Dev\ThreatX
Get-ChildItem -Recurse | Unblock-File
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```

Output: `installer\Output\ThreatX-Setup-<version>.exe` and `publish\ThreatX.exe`.

## NAS hub (optional)

1. Copy the `hub` folder to the NAS, for example `docker/ThreatX/hub`, and create an empty `data` folder inside it.
2. Copy `.env.example` to `.env` and set `HUB_TOKEN` to a long random string.
3. Synology Container Manager → **Project → Create** → choose the `hub` folder → use the existing `docker-compose.yml` → Build.
4. Open `http://<NAS IP>:8787`, and in ThreatX → Settings → NAS hub enter the same address and token.
5. In DSM, **Log Center → Log Sending**: send to `<NAS IP>`, port `5514`, UDP. Do the same in your router's syslog settings if it has them.

Hub tests: `cd hub && pip install -r requirements.txt pytest && pytest -q`

## Project layout

| Path | What |
| --- | --- |
| `src/ThreatX/Core` | Engine, models, settings, threat log, backups, firewall blocking, Windows setup |
| `src/ThreatX/Intel` | Threat feeds, .mmdb geo reader, AbuseIPDB / VirusTotal lookups |
| `src/ThreatX/Detectors` | Defender, sign-ins, connections, firewall log, DNS, MITM, packet capture, files, intrusion detection, hub client |
| `src/ThreatX/IDS/threatx-sysmon.xml` | Sysmon configuration |
| `src/ThreatX/*.xaml`, `UI/`, `Themes/` | Window, dialogs, dark theme, tray icon |
| `extension/` | ThreatX Web Guard browser extension (Chrome/Edge, load unpacked) |
| `hub/` | NAS hub: syslog receiver, NAS/router sign-in parsing, API, dashboard, phone alerts |
| `installer/ThreatX.iss` | Inno Setup installer script |
| `scripts/build.ps1` | Build script |

## Credits

IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0) or MaxMind GeoLite2.
Threat intelligence from abuse.ch (Feodo Tracker, URLhaus, ThreatFox, MalwareBazaar), Spamhaus DROP,
OpenPhish and AbuseIPDB. Network IDS rules from Proofpoint Emerging Threats Open.

## Licence

MIT. See [LICENSE](LICENSE).
