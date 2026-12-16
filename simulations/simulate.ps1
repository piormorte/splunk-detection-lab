<#
.SYNOPSIS
    Safe attack simulations for the Splunk Detection Lab.

.DESCRIPTION
    Runs harmless actions that look like common attacker techniques, so the lab's
    detections (DL-001 to DL-005) have something to find. Nothing here downloads,
    exploits or damages anything, and every change can be undone with -Cleanup.

    Run it only on your own lab machine.

.PARAMETER Technique
    Which simulation to run: All (default), T1059.001, Discovery, T1053.005,
    T1547.001 or T1136.001.

.PARAMETER Cleanup
    Undo the changes made by the simulations (scheduled task, Run key, test user).

.EXAMPLE
    .\simulate.ps1                      # run everything (open PowerShell as Administrator)
    .\simulate.ps1 -Technique Discovery # run one simulation
    .\simulate.ps1 -Cleanup             # remove everything the simulations created
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'T1059.001', 'Discovery', 'T1053.005', 'T1547.001', 'T1136.001')]
    [string]$Technique = 'All',
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'

$TaskName = 'DetLab-Test'
$RunKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunValueName = 'DetLabTest'
$TestUser = 'DetLabUser'

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Step([string]$Message) {
    Write-Host "[detection-lab] $Message" -ForegroundColor Cyan
}

function Invoke-EncodedPowerShell {
    # T1059.001: PowerShell with an encoded command (DL-001)
    Write-Step 'T1059.001: running PowerShell with -EncodedCommand'
    $command = 'Write-Output "Detection Lab: encoded PowerShell test"'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    & powershell.exe -NoProfile -EncodedCommand $encoded
}

function Invoke-Discovery {
    # T1033, T1087.001, T1082, T1016: discovery burst (DL-002)
    Write-Step 'Discovery: whoami, hostname, systeminfo, ipconfig, net user'
    & whoami.exe /all | Out-Null
    & hostname.exe | Out-Null
    & systeminfo.exe | Out-Null
    & ipconfig.exe /all | Out-Null
    & net.exe user | Out-Null
}

function Invoke-ScheduledTask {
    # T1053.005: scheduled task created with schtasks.exe (DL-003)
    Write-Step "T1053.005: creating scheduled task '$TaskName'"
    & schtasks.exe /create /tn $TaskName /tr 'cmd.exe /c echo detection-lab' /sc once /st 23:59 /f | Out-Null
}

function Invoke-RunKey {
    # T1547.001: Run key persistence (DL-004)
    Write-Step "T1547.001: writing Run key value '$RunValueName'"
    New-ItemProperty -Path $RunKeyPath -Name $RunValueName -Value 'cmd.exe /c echo detection-lab' -PropertyType String -Force | Out-Null
}

function Invoke-LocalAccount {
    # T1136.001: local account created (DL-005)
    if (-not (Test-IsAdmin)) {
        Write-Warning 'T1136.001 needs an Administrator PowerShell. Skipping.'
        return
    }
    Write-Step "T1136.001: creating disabled local user '$TestUser'"
    # Random password, never printed or put on a command line (so it never reaches the logs).
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'a1!') -AsPlainText -Force
    New-LocalUser -Name $TestUser -Password $password -Description 'Detection Lab test account' -AccountNeverExpires | Out-Null
    Disable-LocalUser -Name $TestUser
}

function Invoke-Cleanup {
    Write-Step 'Cleanup: removing everything the simulations created'
    & schtasks.exe /delete /tn $TaskName /f 2>$null | Out-Null
    Remove-ItemProperty -Path $RunKeyPath -Name $RunValueName -ErrorAction SilentlyContinue
    if (Get-LocalUser -Name $TestUser -ErrorAction SilentlyContinue) {
        if (Test-IsAdmin) { Remove-LocalUser -Name $TestUser }
        else { Write-Warning "Run -Cleanup as Administrator to remove the user '$TestUser'." }
    }
    Write-Step 'Cleanup done.'
}

if ($Cleanup) {
    Invoke-Cleanup
    return
}

switch ($Technique) {
    'T1059.001' { Invoke-EncodedPowerShell }
    'Discovery' { Invoke-Discovery }
    'T1053.005' { Invoke-ScheduledTask }
    'T1547.001' { Invoke-RunKey }
    'T1136.001' { Invoke-LocalAccount }
    'All' {
        Invoke-EncodedPowerShell
        Invoke-Discovery
        Invoke-ScheduledTask
        Invoke-RunKey
        Invoke-LocalAccount
    }
}

Write-Step 'Done. Search in Splunk within a minute or two, then run .\simulate.ps1 -Cleanup'
