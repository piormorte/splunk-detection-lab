# 🔎 Splunk Detection Lab

> A home SOC lab: Windows telemetry (**Sysmon** or **native Windows Security events**) goes to **Splunk**, safe attack simulations generate activity, and **MITRE ATT&CK-mapped detections** written in SPL catch it.

[![Splunk](https://img.shields.io/badge/Splunk-SIEM-000000?logo=splunk&logoColor=white)](https://www.splunk.com/)
[![Sysmon](https://img.shields.io/badge/Sysmon-telemetry-0078D4?logo=windows&logoColor=white)](https://learn.microsoft.com/sysinternals/downloads/sysmon)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-5%20detections-B31B1B)](docs/detections.md)
[![Docker](https://img.shields.io/badge/Docker-compose-2496ED?logo=docker&logoColor=white)](docker-compose.yml)

> ✅ **Status:** tested end to end on Windows 11 with native event logs: all five detections fire on the simulations. Evidence screenshots are being added to [`docs/evidence/`](docs/evidence).

## 🧩 Architecture

```text
 Windows 11 host                                   Docker (WSL 2)
┌───────────────────────────────┐                ┌──────────────────────────────┐
│ simulate.ps1 (safe attacks)   │                │ Splunk (splunk-lab)          │
│        │                      │                │                              │
│        ▼                      │   TCP 9997     │  indexes: sysmon,            │
│ Sysmon + Windows event logs ──┼── Universal ──►│           wineventlog        │
│ (Security, PowerShell)        │   Forwarder    │  app: detection_lab          │
└───────────────────────────────┘  (localhost)   │   ├─ field extractions       │
                                                 │   ├─ 5 detections (SPL)      │
                                                 │   └─ dashboard               │
                                                 └──────────────────────────────┘
```

Everything listens on `127.0.0.1` only: the lab is never exposed to the network.

## 🚨 Detections

| ID | Detection | MITRE ATT&CK | Source |
|---|---|---|---|
| DL-001 | PowerShell with an encoded command | T1059.001 | Sysmon 1 / Security 4688 |
| DL-002 | Burst of discovery commands (3+ tools in 5 min) | T1033 · T1087.001 · T1082 · T1016 | Sysmon 1 / Security 4688 |
| DL-003 | Scheduled task created (`schtasks /create` or task registered) | T1053.005 | Sysmon 1 / Security 4688 + 4698 |
| DL-004 | Registry Run key modified | T1547.001 | Sysmon 13 / Security 4657 |
| DL-005 | Local user account created | T1136.001 | Security 4720 |

Each detection has its SPL, rationale, triage steps and false positives in [`docs/detections.md`](docs/detections.md).

Example, DL-002:

```spl
(index=sysmon EventID=1) OR (index=wineventlog EventID=4688)
| eval process=lower(coalesce(Image, NewProcessName)), user=coalesce(User, SubjectUserName),
       tool=mvindex(split(process, "\\"), -1)
| search tool IN ("whoami.exe", "net.exe", "systeminfo.exe", "ipconfig.exe", ...)
| bin _time span=5m
| stats dc(tool) AS distinct_tools values(tool) AS tools BY _time Computer user
| where distinct_tools >= 3
```

## 🧪 Safe attack simulations

[`simulations/simulate.ps1`](simulations/simulate.ps1) reproduces each technique with harmless actions, and `-Cleanup` undoes all of them:

| Simulation | What it actually does |
|---|---|
| T1059.001 | Runs `Write-Output` through `powershell -EncodedCommand` |
| Discovery | Runs `whoami`, `hostname`, `systeminfo`, `ipconfig`, `net user` |
| T1053.005 | Creates a scheduled task that only runs `echo` |
| T1547.001 | Adds a Run key value that only runs `echo` (current user) |
| T1136.001 | Creates a **disabled** local user with a random password that is never logged |

Nothing is downloaded and no real exploit or credential access is performed.

## 🧠 Design notes

- **Two telemetry sources, one rule.** Each detection normalizes Sysmon and native Security fields with `coalesce()` (`Image` / `NewProcessName`, `TargetObject` / `ObjectName`...), so it works on hosts with or without Sysmon.
- **No Splunkbase add-ons needed.** Windows events are forwarded as XML and the [`detection_lab`](splunk/apps/detection_lab) app extracts the fields (`CommandLine`, `Image`, `TargetObject`…) with its own `props.conf` / `transforms.conf`.
- **License-friendly.** The forwarder only sends the Security and PowerShell events the lab uses, staying far below 500 MB/day. Detections are reports, so they work on the Free license too.
- **Secrets stay out of git.** The Splunk password lives in `.env` (ignored); the test account's password is never printed or placed on a command line.

## ▶️ Run it

Step by step for Windows 11: [`docs/setup.md`](docs/setup.md). In short:

```powershell
Copy-Item .env.example .env   # set SPLUNK_PASSWORD
docker compose up -d          # Splunk at http://127.0.0.1:8000
# install the Universal Forwarder (+ Sysmon, optional), copy forwarder/*.conf
.\setup\enable-native-audit.ps1   # as Administrator
powershell -ExecutionPolicy Bypass -File .\simulations\simulate.ps1
powershell -ExecutionPolicy Bypass -File .\simulations\simulate.ps1 -Cleanup
```

## 📂 Structure

```text
splunk-detection-lab/
├── docker-compose.yml               # Splunk container (localhost only)
├── .env.example                     # SPLUNK_PASSWORD template
├── splunk/apps/detection_lab/       # Splunk app
│   └── default/
│       ├── indexes.conf             # sysmon, wineventlog
│       ├── inputs.conf              # receiving port 9997
│       ├── props.conf, transforms.conf  # XML field extraction
│       ├── savedsearches.conf       # DL-001 … DL-005
│       ├── data/ui/nav/default.xml  # app menu
│       └── data/ui/views/detection_lab.xml  # dashboard
├── forwarder/                       # Universal Forwarder inputs/outputs
├── setup/enable-native-audit.ps1    # native Windows auditing (when Sysmon is not available)
├── simulations/simulate.ps1         # safe technique simulations + cleanup
└── docs/                            # setup, detections, evidence
```

## 🧯 Problems I hit (and fixed)

- **Sysmon would not install** (`wevtutil im` failed with error 6801, a broken Windows transaction log). After the standard repairs (`fsutil resource setautoreset`, DISM, SFC) did not fix it, I moved the lab to native Security events and made every rule source-agnostic.
- **Non-English Windows.** Audit subcategory names and the *Everyone* group are translated, so `auditpol` and audit rules use GUIDs and the SID `S-1-1-0`.
- **No fields extracted at first.** The forwarder labelled XML events `source=WinEventLog:*`, not `XmlWinEventLog:*` as expected, and `*` in a `source::` stanza does not cross `/` (`Microsoft-Windows-PowerShell/Operational`). The fix was `[source::...WinEventLog:...]`.
- **Forwarder account.** Universal Forwarder 9.x installs under a virtual account by default; reading the Security log needs `USE_LOCAL_SYSTEM=1`.

## 🛣️ Roadmap

- evidence screenshots for every detection;
- sliding-window version of DL-002 with `streamstats`;
- more detections: log clearing (T1070.001), LSASS access (T1003.001), Office spawning a shell (T1566.001), new service (T1543.003);
- Sigma versions of each rule;
- investigation write-up of a full simulated intrusion.

## 🔐 Scope and ethics

Run the simulations only on a machine you own and control. They are harmless by design, but the point of this lab is defense: detect, investigate, respond.

## 👤 Author

**Yuri Martins** ([piormorte](https://github.com/piormorte)): cybersecurity student focused on SOC, Blue Team and detection engineering.

[LinkedIn](https://www.linkedin.com/in/yuri-martins-581500431/) · [Mini SOC Lab](https://github.com/piormorte/mini-soc-lab) · [Studies](https://github.com/piormorte/studies) · [TryHackMe](https://tryhackme.com/p/piormorte)
