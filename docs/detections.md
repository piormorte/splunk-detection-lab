# Detections

Every rule accepts Sysmon **or** native Windows Security events: fields are normalized with `coalesce()`, so the same search works on hosts with or without Sysmon. Each rule lives in [`savedsearches.conf`](../splunk/apps/detection_lab/default/savedsearches.conf) and shows up as a report in the **Detection Lab** app. For each one: what it detects, why it matters, how to triage it and what can cause false positives.

| ID | Technique | Data source | Severity |
|---|---|---|---|
| DL-001 | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell | Sysmon 1 / Security 4688 | High |
| DL-002 | [T1033](https://attack.mitre.org/techniques/T1033/), [T1087.001](https://attack.mitre.org/techniques/T1087/001/), [T1082](https://attack.mitre.org/techniques/T1082/), [T1016](https://attack.mitre.org/techniques/T1016/) Discovery | Sysmon 1 / Security 4688 | Medium |
| DL-003 | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) Scheduled Task | Sysmon 1 / Security 4688 + 4698 | Medium |
| DL-004 | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) Registry Run Keys | Sysmon 13 / Security 4657 | High |
| DL-005 | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | Security 4720 | High |

---

## DL-001 Encoded PowerShell command

```spl
(index=sysmon EventID=1) OR (index=wineventlog EventID=4688)
| eval process=lower(coalesce(Image, NewProcessName)), parent=coalesce(ParentImage, ParentProcessName), user=coalesce(User, SubjectUserName)
| where match(process, "(powershell|pwsh)\.exe$") AND match(CommandLine, "(?i)\s-(e|ec|enc|encodedcommand)\s")
| table _time Computer user parent process CommandLine
```

**Why it matters:** `-EncodedCommand` takes a Base64 script, which hides the real command from a quick look at the logs. Malware loaders and phishing payloads use it constantly.

**Triage:** decode the Base64 (it is UTF-16LE), look at the parent process (Office, a browser or `wscript.exe` as parent is a strong signal), and check script block logs (event 4104) for the decoded content.

**False positives:** some management and deployment tools use encoded commands. Build an allowlist by parent process and signer, not by command line.

## DL-002 Discovery command burst

```spl
(index=sysmon EventID=1) OR (index=wineventlog EventID=4688)
| eval process=lower(coalesce(Image, NewProcessName)), user=coalesce(User, SubjectUserName), tool=mvindex(split(process, "\\"), -1)
| search tool IN ("whoami.exe", "net.exe", "net1.exe", "systeminfo.exe", "ipconfig.exe", "hostname.exe", "quser.exe", "nltest.exe")
| bin _time span=5m
| stats dc(tool) AS distinct_tools values(tool) AS tools values(CommandLine) AS commands BY _time Computer user
| where distinct_tools >= 3
```

**Why it matters:** one `whoami` means little, but several discovery tools in a few minutes is what an attacker (or a script) does right after getting a foothold. Counting *distinct* tools in a time window cuts most of the noise.

**Triage:** who ran it and from which parent process? Is it an admin's interactive session, or a process spawned by something unusual? Look for what happened right after: new connections, new accounts, persistence.

**False positives:** IT staff troubleshooting, inventory scripts. Tune the threshold or exclude known admin accounts and tools.

**Known limit:** with native logs, `net user` also starts `net1.exe`, so one command counts as two tools; the threshold of 3 still needs at least two real commands. `bin` uses fixed 5-minute buckets, so a burst that crosses a bucket boundary can be split. A sliding window (`streamstats time_window=5m`) is the next improvement.

## DL-003 Scheduled task created

```spl
(index=sysmon EventID=1) OR (index=wineventlog (EventID=4688 OR EventID=4698))
| eval process=lower(coalesce(Image, NewProcessName)), user=coalesce(User, SubjectUserName), eid=tonumber(EventID)
| where eid=4698 OR (match(process, "schtasks\.exe$") AND match(CommandLine, "(?i)/create"))
| eval evidence=if(eid=4698, "Security 4698: task registered", "process: schtasks /create"), detail=coalesce(CommandLine, TaskName)
| table _time Computer user evidence detail
```

**Why it matters:** scheduled tasks let code run later, at logon or with SYSTEM rights. They are one of the most used persistence methods on Windows.

**Triage:** read the `/tr` (what it runs) and `/sc` / `/ru` (when and as whom). Paths in `AppData`, `Temp` or `ProgramData`, or script interpreters (`powershell`, `mshta`, `rundll32`), are red flags. The rule also catches Security event 4698 (task registered), which fires whatever tool created the task.

**False positives:** software installers and updaters. Most come from signed installers with predictable task names.

## DL-004 Registry Run key modified

```spl
(index=sysmon EventID=13 TargetObject="*\\CurrentVersion\\Run*") OR (index=wineventlog EventID=4657 ObjectName="*\\CurrentVersion\\Run*")
| eval key=coalesce(TargetObject, ObjectName), value_name=ObjectValueName, value=coalesce(Details, NewValue), process=coalesce(Image, ProcessName), user=coalesce(User, SubjectUserName)
| table _time Computer user process key value_name value
```

**Why it matters:** anything under `Run` / `RunOnce` starts automatically at logon. It is simple, works without admin rights (in `HKCU`) and is very common in commodity malware.

**Triage:** what process wrote the value (`process`) and what will it run (`value`)? Unsigned binaries or scripts in user-writable folders are suspicious.

**False positives:** legitimate apps adding themselves to startup (chat apps, cloud sync clients). Baseline the usual values per machine.

## DL-005 Local user account created

```spl
index=wineventlog EventID=4720
| table _time Computer SubjectUserName TargetUserName
```

**Why it matters:** creating a local account is a classic way to keep access after the original entry point is closed.

**Triage:** was the creation expected (change ticket, known admin)? Check event 4732 for the new account being added to *Administrators*, and look for logons with it (4624).

**False positives:** provisioning by IT. In most environments new local accounts are rare enough that every one deserves a look.

---

## Next detections to add

- Security log cleared (T1070.001, event 1102)
- LSASS access by an unusual process (T1003.001, Sysmon 10)
- Office application spawning a shell (T1566.001)
- New service installed (T1543.003, event 7045)
- Sigma versions of each rule, converted to SPL
