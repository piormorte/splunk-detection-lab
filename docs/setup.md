# Setup guide (Windows 11)

About 1–2 hours the first time. You need roughly 10 GB of free disk space and 16 GB of RAM.

## 1. Docker Desktop

1. Install Docker Desktop (it uses WSL 2): `winget install -e --id Docker.DockerDesktop`
2. Restart, open Docker Desktop once and wait until it says *Engine running*.

## 2. Start Splunk

```powershell
cd splunk-detection-lab
Copy-Item .env.example .env
notepad .env        # set SPLUNK_PASSWORD (8+ characters)
docker compose up -d
docker logs -f splunk-lab   # wait for "Ansible playbook complete", then Ctrl+C
```

Open <http://127.0.0.1:8000> and log in as `admin` with the password from `.env`.

Starting the container means you accept the [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html). Splunk starts on a 60-day trial; when it ends, switch to the Free license in *Settings → Licensing*. The lab keeps working on Free.

## 3. Sysmon

1. Download Sysmon from Microsoft Sysinternals: <https://learn.microsoft.com/sysinternals/downloads/sysmon>
2. Download a community config, for example [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (`sysmonconfig-export.xml`). It already logs process creation (event 1) and Run key changes (event 13).
3. In an **Administrator** PowerShell, from the folder where you extracted Sysmon:

```powershell
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

Check it works: *Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational*.

## 4. Windows audit and PowerShell logging

In an Administrator PowerShell:

```powershell
# Logs account creation (4720) and group changes (4732)
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
# PowerShell script block logging (4104)
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -Value 1
```

## 5. Splunk Universal Forwarder

1. Download the Universal Forwarder for Windows (x64 MSI) from splunk.com (free account required).
2. Install it with the defaults. It runs as *Local System*, which it needs to read the Security log. When asked for a receiving indexer, you can skip it: the config file below sets it.
3. Copy the two files from [`forwarder/`](../forwarder) to `C:\Program Files\SplunkUniversalForwarder\etc\system\local\`.
4. Restart the forwarder:

```powershell
& 'C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe' restart
```

5. In Splunk, search `index=sysmon | head 10`. Events should appear within a minute.

## 6. Run the simulations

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
```

To remove Sysmon: `.\Sysmon64.exe -u`. The forwarder is removed from *Settings → Apps*.

## Troubleshooting

| Problem | What to check |
|---|---|
| No events in `index=sysmon` | Forwarder running? `splunk.exe list forward-server` should show `127.0.0.1:9997` as active. |
| Events arrive but fields like `CommandLine` are empty | The input must use `renderXml = true`, and the events must have `source=XmlWinEventLog:*`. |
| DL-005 never fires | Step 4 (`auditpol`) was skipped, or the simulation was not run as Administrator. |
| Splunk Web does not open | `docker logs splunk-lab`: first start takes a few minutes. |
