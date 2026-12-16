<#
.SYNOPSIS
    Enables the native Windows auditing the lab needs when Sysmon is not available.

.DESCRIPTION
    - Process Creation auditing (4688) with the full command line
    - Other Object Access Events (4698, scheduled task created)
    - User Account Management (4720, 4732)
    - Registry auditing (4657), limited to the two Run keys through an audit rule (SACL)
    - PowerShell script block logging (4104)

    Uses audit subcategory GUIDs and the Everyone SID (S-1-1-0) instead of names,
    because names are translated on non-English Windows ("Todos", "Criação de processo"...).

    Run in an Administrator PowerShell. -Undo turns everything off again.
#>
[CmdletBinding()]
param([switch]$Undo)

$ErrorActionPreference = 'Stop'
$state = if ($Undo) { 'disable' } else { 'enable' }

$subcategories = [ordered]@{
    'Process Creation (4688)'           = '{0CCE922B-69AE-11D9-BED3-505054503030}'
    'Other Object Access Events (4698)' = '{0CCE9227-69AE-11D9-BED3-505054503030}'
    'User Account Management (4720)'    = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Registry (4657)'                   = '{0CCE921E-69AE-11D9-BED3-505054503030}'
}
foreach ($name in $subcategories.Keys) {
    & auditpol.exe /set /subcategory:"$($subcategories[$name])" /success:$state | Out-Null
    Write-Host "[audit] $name : $state"
}

$cmdKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$psKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$value = [int](-not $Undo)
foreach ($k in $cmdKey, $psKey) { New-Item $k -Force | Out-Null }
Set-ItemProperty $cmdKey -Name ProcessCreationIncludeCmdLine_Enabled -Value $value -Type DWord
Set-ItemProperty $psKey -Name EnableScriptBlockLogging -Value $value -Type DWord
Write-Host "[audit] command line in 4688 and script block logging: $state"

$everyone = New-Object System.Security.Principal.SecurityIdentifier 'S-1-1-0'
foreach ($key in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    $acl = Get-Acl $key -Audit
    $rule = New-Object System.Security.AccessControl.RegistryAuditRule($everyone, 'SetValue', 'None', 'None', 'Success')
    if ($Undo) { [void]$acl.RemoveAuditRule($rule) } else { $acl.AddAuditRule($rule) }
    Set-Acl $key $acl
    Write-Host "[audit] audit rule on $key : $state"
}
