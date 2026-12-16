# Setup guide (Windows 11)

About 1–2 hours the first time. You need roughly 10 GB of free disk space and 16 GB of RAM.

## 1. Docker Desktop (with WSL 2)

In an **Administrator** PowerShell:

```powershell
wsl --install --no-distribution     # Docker Desktop needs WSL 2
winget install -e --id Docker.DockerDesktop
```

Restart Windows (from the Start menu: Docker's own *Restart* button only restarts Docker). Open Docker Desktop once, accept the agreement and wait until it says *Engine running*.

## 2. Start Splunk

```powershell
cd splunk-detection-lab
Copy-Item .env.example .env
notepad .env        # set SPLUNK_PASSWORD (8+ characters)
docker compose up -d
docker ps           # wait until splunk-lab shows "(healthy)", about 3-5 minutes
```

Open <http://127.0.0.1:8000> and log in as `admin` with the password from `.env`.

Starting the container means you accept the [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html). Splunk starts on a 60-day trial; when it ends, switch to the Free license in *Settings → Licensing*. The lab keeps working on Free.

## 3. Windows telemetry

The detections work with either source. Native auditing is enough on its own; Sysmon adds richer data.

### 3a. Native auditing (required)

In an **Administrator** PowerShell, from the project folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\enable-native-audit.ps1
```

It turns on process creation with command line (4688), scheduled task (4698), account management (4720/4732), registry auditing limited to the two Run keys (4657) and PowerShell script block logging (4104). `-Undo` turns it all off again.

### 3b. Sysmon (optional)

1. Download Sysmon from Microsoft Sysinternals: <https://learn.microsoft.com/sysinternals/downloads/sysmon>
2. Download a community config, for example [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (`sysmonconfig-export.xml`).
3. In an **Administrator** PowerShell: `.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml`

If it fails with `wevtutil.exe im failed (exit 6801)`, Windows cannot register event manifests (a broken transaction log). Try `fsutil resource setautoreset true C:\` and restart; if it still fails, skip Sysmon: step 3a covers every detection.

## 4. Splunk Universal Forwarder

1. Download the Universal Forwarder for Windows (x64 MSI) from splunk.com (free account required).
2. Install it as **Local System**, which it needs to read the Security log. Version 9.x defaults to a virtual account, so in an Administrator PowerShell:

```powershell
msiexec /i splunkforwarder-<version>-windows-x64.msi AGREETOLICENSE=Yes USE_LOCAL_SYSTEM=1 GENRANDOMPASSWORD=1 LAUNCHSPLUNK=0 /quiet
```

3. Copy the two files from [`forwarder/`](../forwarder) to `C:\Program Files\SplunkUniversalForwarder\etc\system\local\`.
4. Start (or restart) it: `Restart-Service SplunkForwarder`
5. In Splunk, search `index=wineventlog | stats count BY EventID`. Events should appear within a minute or two.

Without Sysmon, the forwarder logs `Failed to find Event Log with channel ...Sysmon...` once at start. That is expected; you can also set `disabled = 1` on the Sysmon stanza.

## 5. Run the simulations

In an **Administrator** Windows PowerShell, from the project folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\simulations\simulate.ps1
```

Open the **Detection Lab** app in Splunk: the dashboard and the five reports (*Reports* tab) should show hits. Take your screenshots for [`docs/evidence/`](evidence), then undo everything:

```powershell
powershell -ExecutionPolicy Bypass -File .\simulations\simulate.ps1 -Cleanup
```

## Stopping and removing the lab

```powershell
docker compose down        # stop (keeps your data)
docker compose down -v     # stop and delete all indexed data
.\setup\enable-native-audit.ps1 -Undo   # as Administrator
```

To remove Sysmon: `.\Sysmon64.exe -u`. The forwarder is removed from *Settings → Apps*.

## Troubleshooting

| Problem | What to check |
|---|---|
| Docker: *WSL not installed* | Run `wsl --install --no-distribution` as Administrator and restart Windows. |
| No events in `index=wineventlog` | Is the forwarder service running as Local System? It retries the connection on its own: if Splunk was still starting, wait a minute or restart the service. |
| Events arrive but fields like `CommandLine` are empty | The inputs must use `renderXml = true`. The app extracts fields from any `source` matching `...WinEventLog:...` (`*` would not match the `/` in channel names). |
| 4688 events without `CommandLine` | The command line policy is off: run `setup\enable-native-audit.ps1` again. |
| DL-004 never fires (native logs) | The audit rule on the Run key is missing: run `setup\enable-native-audit.ps1`. |
| `auditpol` says the subcategory does not exist | Your Windows is not in English: use the GUIDs, as the setup script does. |
| Splunk Web does not open | `docker logs splunk-lab`: the first start takes a few minutes. |
