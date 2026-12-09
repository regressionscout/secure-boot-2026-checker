# Copyright (c) 2026 Regression Scout
# SPDX-License-Identifier: MIT
#requires -Version 5.1

[CmdletBinding()]
param([switch]$Json)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Complete-Check([System.Collections.Specialized.OrderedDictionary]$Evidence, [string]$Result) {
    $Evidence.Insert(1, 'result', $Result)
    [pscustomobject]$Evidence
}

# Each block reads Windows or firmware state and returns a result with evidence.
$checks = [ordered]@{
    'sb26-secure-boot-enabled' = {
        try {
          $enabled = SecureBoot\Confirm-SecureBootUEFI
          if ($enabled -isnot [bool]) { throw 'state_unknown' }
        } catch {
          $evidence = [ordered]@{ check = 'sb26-secure-boot-enabled'; observed = 'not_exposed'; errorId = [string]$_.FullyQualifiedErrorId
            reason = 'Windows cannot read Secure Boot state here: legacy BIOS firmware, a virtual machine without UEFI Secure Boot, or the read was refused.' }
          return (Complete-Check $evidence 'UNABLE')
        }
        $reason = if ($enabled) { 'Secure Boot is on.' } else { 'Secure Boot is off, so the new certificates do not protect startup.' }
        $evidence = [ordered]@{ check = 'sb26-secure-boot-enabled'; enabled = $enabled; reason = $reason }
        if (-not $enabled) { return (Complete-Check $evidence 'FAIL') }
        return (Complete-Check $evidence 'PASS')
    }

    'sb26-kek-2023' = {
        try {
          $bytes = (SecureBoot\Get-SecureBootUEFI -Name KEK).Bytes
          if ($bytes -isnot [byte[]] -or $bytes.Length -eq 0) { throw 'kek_empty' }
        } catch {
          $evidence = [ordered]@{ check = 'sb26-kek-2023'; observed = 'kek_unreadable'; errorId = [string]$_.FullyQualifiedErrorId
            reason = 'Windows cannot read the firmware KEK: no UEFI Secure Boot variables on this machine, or the read was refused.' }
          return (Complete-Check $evidence 'UNABLE')
        }
        # Microsoft's documented check (KB5025885) matches certificate names in the variable as ASCII.
        $text = [Text.Encoding]::ASCII.GetString($bytes)
        $kek2023 = $text.Contains('Microsoft Corporation KEK 2K CA 2023')
        $reason = if ($kek2023) { 'The KEK holds Microsoft Corporation KEK 2K CA 2023, so Windows can keep applying signed db and dbx updates.' } else { 'The KEK does not hold Microsoft Corporation KEK 2K CA 2023. KEK CA 2011 expired in June 2026, so new db and dbx updates cannot be applied until the KEK is updated (by Windows or an OEM firmware update).' }
        $evidence = [ordered]@{ check = 'sb26-kek-2023'; kek2023 = $kek2023; kek2011 = $text.Contains('Microsoft Corporation KEK CA 2011'); reason = $reason }
        if (-not $kek2023) { return (Complete-Check $evidence 'FAIL') }
        return (Complete-Check $evidence 'PASS')
    }

    'sb26-db-2023' = {
        try {
          $bytes = (SecureBoot\Get-SecureBootUEFI -Name db).Bytes
          if ($bytes -isnot [byte[]] -or $bytes.Length -eq 0) { throw 'db_empty' }
        } catch {
          $evidence = [ordered]@{ check = 'sb26-db-2023'; observed = 'db_unreadable'; errorId = [string]$_.FullyQualifiedErrorId
            reason = 'Windows cannot read the firmware db: no UEFI Secure Boot variables on this machine, or the read was refused.' }
          return (Complete-Check $evidence 'UNABLE')
        }
        # Microsoft's documented check (KB5025885) matches certificate names in the variable as ASCII.
        $text = [Text.Encoding]::ASCII.GetString($bytes)
        $found = [ordered]@{}
        foreach ($name in @('Windows UEFI CA 2023', 'Microsoft UEFI CA 2023', 'Microsoft Option ROM UEFI CA 2023',
            'Microsoft Windows Production PCA 2011', 'Microsoft Corporation UEFI CA 2011')) { $found[$name] = $text.Contains($name) }
        $pca2011Revoked = $null
        try {
          $dbx = (SecureBoot\Get-SecureBootUEFI -Name dbx).Bytes
          if ($dbx -is [byte[]]) { $pca2011Revoked = [Text.Encoding]::ASCII.GetString($dbx).Contains('Microsoft Windows Production PCA 2011') }
        } catch { $pca2011Revoked = $null }
        $missing = @()
        if (-not $found['Windows UEFI CA 2023']) { $missing += 'Windows UEFI CA 2023' }
        if ($found['Microsoft Corporation UEFI CA 2011']) {
          foreach ($name in @('Microsoft UEFI CA 2023', 'Microsoft Option ROM UEFI CA 2023')) { if (-not $found[$name]) { $missing += $name } }
        }
        $reason = if ($missing.Count -eq 0) { 'db holds every required 2023 CA.' } else { 'db is missing ' + ($missing -join ', ') + '. Boot software signed only by the 2023 CAs will not be trusted until Windows (or an OEM firmware update) adds them.' }
        $evidence = [ordered]@{ check = 'sb26-db-2023'; present = @($found.Keys | Microsoft.PowerShell.Core\Where-Object { $found[$_] }); missing = $missing
          dbxRevokesPca2011 = $pca2011Revoked; reason = $reason }
        if ($missing.Count -gt 0) { return (Complete-Check $evidence 'FAIL') }
        return (Complete-Check $evidence 'PASS')
    }

    'sb26-servicing-status' = {
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'
        try {
          $servicing = Microsoft.PowerShell.Management\Get-ItemProperty -LiteralPath ($key + '\Servicing')
        } catch {
          $evidence = [ordered]@{ check = 'sb26-servicing-status'; observed = 'servicing_not_reported'; errorId = [string]$_.FullyQualifiedErrorId
            reason = 'This Windows build does not report Secure Boot certificate servicing (no SecureBoot\Servicing registry key). Install a current cumulative update and run again.' }
          return (Complete-Check $evidence 'UNABLE')
        }
        $available = $null
        try { $available = (Microsoft.PowerShell.Management\Get-ItemProperty -LiteralPath $key).AvailableUpdates } catch { $available = $null }
        $pending = @()
        if ($null -ne $available) {
          # A Hashtable, not [ordered]: an int index into an OrderedDictionary is a position, not a key.
          $bits = @{ 0x0004 = 'KEK update'; 0x0040 = 'add Windows UEFI CA 2023 to db'; 0x0080 = 'add Windows Production PCA 2011 to dbx'
            0x0100 = 'install the 2023-signed boot manager'; 0x0200 = 'apply the boot manager SVN update to the firmware'
            0x0800 = 'add Microsoft Option ROM UEFI CA 2023 to db'; 0x1000 = 'add Microsoft UEFI CA 2023 to db' }
          foreach ($bit in @(0x0004, 0x0040, 0x0080, 0x0100, 0x0200, 0x0800, 0x1000)) { if (([int]$available -band $bit) -ne 0) { $pending += $bits[$bit] } }
        }
        $status = [string]$servicing.UEFICA2023Status
        $errorCode = $servicing.UEFICA2023Error
        $outcome = 'UNABLE'
        $reason = 'Windows does not report a certificate update status (UEFICA2023Status is missing or unrecognised).'
        $errorText = ''
        if ($null -ne $errorCode -and [int64]$errorCode -ne 0) {
          $errorText = (' Windows recorded error 0x{0:X8} (event {1}), the first error it met; see the Secure Boot update events.' -f ([int64]$errorCode -band 0xFFFFFFFFL), $servicing.UEFICA2023ErrorEvent)
        }
        if ($status -eq 'Updated') {
          $outcome = 'PASS'; $reason = 'Windows reports the 2023 certificate update as Updated.' + $errorText
        } elseif ($errorText) {
          $outcome = 'FAIL'; $reason = "The certificate update is $(if ($status) { $status } else { 'not reported' }), not Updated." + $errorText
        } elseif ($status -eq 'InProgress') {
          $outcome = 'FAIL'; $reason = 'The certificate update is still in progress. A restart and the next Secure-Boot-Update task run (at startup and every 12 hours) usually finish it.'
        } elseif ($status -eq 'NotStarted') {
          $outcome = 'FAIL'; $reason = 'The certificate update has not started: Windows Update, Intune or Group Policy has not triggered it on this machine yet.'
        }
        $evidence = [ordered]@{ check = 'sb26-servicing-status'; status = $status; error = $errorCode; errorEvent = $servicing.UEFICA2023ErrorEvent
          availableUpdates = $(if ($null -ne $available) { '0x{0:X4}' -f [int]$available } else { $null }); pendingActions = $pending; reason = $reason }
        if ($outcome -eq 'UNABLE') { return (Complete-Check $evidence 'UNABLE') }
        if ($outcome -eq 'FAIL') { return (Complete-Check $evidence 'FAIL') }
        return (Complete-Check $evidence 'PASS')
    }

    'sb26-boot-manager-2023' = {
        $capable = $null
        try {
          $value = (Microsoft.PowerShell.Management\Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing').WindowsUEFICA2023Capable
          if ($null -ne $value) { $capable = [int]$value }
        } catch { $capable = $null }
        $reasons = @{
          0 = 'Windows UEFI CA 2023 is not in db, so this device still boots the boot manager signed by Windows Production PCA 2011.'
          1 = 'Windows UEFI CA 2023 is in db, but the device still boots the 2011-signed boot manager.'
          2 = 'The device boots the boot manager signed by Windows UEFI CA 2023.' }
        $note = ' Microsoft documents WindowsUEFICA2023Capable as a reference value, not a status ("do not use this key when getting status"); the certificate update status check decides status.'
        $known = $null -ne $capable -and $reasons.ContainsKey($capable)
        $reason = if ($known) { 'For reference: ' + $reasons[$capable] + $note } else { 'Windows does not report WindowsUEFICA2023Capable.' + $note }
        $evidence = [ordered]@{ check = 'sb26-boot-manager-2023'; windowsUefiCa2023Capable = $capable; reason = $reason }
        if (-not $known) { return (Complete-Check $evidence 'UNABLE') }
        return (Complete-Check $evidence 'PASS')
    }

    'sb26-update-events' = {
        $meanings = @{
          1032 = 'an update was not applied because of the BitLocker configuration'; 1795 = 'the firmware returned an error updating a Secure Boot variable'
          1796 = 'an update failed with an unexpected error (retried at the next restart)'; 1797 = 'Windows UEFI CA 2023 is not in db'
          1798 = 'the boot manager is not signed with Windows UEFI CA 2023'; 1799 = 'the 2023-signed boot manager was installed (the update is not finished)'
          1800 = 'a restart is required to continue the update'; 1801 = 'certificates were updated but not yet applied to the firmware'
          1802 = 'the update was blocked for a known firmware issue'; 1803 = 'no PK-signed KEK exists for this device'
          1808 = 'the device has updated Secure Boot CA/keys' }
        $newest = $null
        try {
          $newest = @(Microsoft.PowerShell.Diagnostics\Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-TPM-WMI'; Id = [int[]]@($meanings.Keys) } -MaxEvents 1)[0]
        } catch {
          if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            $evidence = [ordered]@{ check = 'sb26-update-events'; observed = 'log_unreadable'; errorId = [string]$_.FullyQualifiedErrorId
              reason = 'Windows cannot read the Secure Boot update events from the System log.' }
            return (Complete-Check $evidence 'UNABLE')
          }
        }
        if ($null -eq $newest) {
          $evidence = [ordered]@{ check = 'sb26-update-events'; observed = 'no_events'
            reason = 'Windows has logged no Secure Boot certificate update event on this machine yet.' }
          return (Complete-Check $evidence 'UNABLE')
        }
        $id = [int]$newest.Id
        $failure = @(1795, 1796, 1801, 1802, 1803) -contains $id
        $reason = 'Newest Secure Boot update event {0}: {1}.' -f $id, $meanings[$id]
        if (-not $failure -and $id -ne 1808) { $reason += ' Not a failure on its own; the certificate update status check says whether the update finished.' }
        $evidence = [ordered]@{ check = 'sb26-update-events'; eventId = $id; failure = $failure; at = $newest.TimeCreated.ToUniversalTime().ToString('o')
          reason = $reason }
        if ($failure) { return (Complete-Check $evidence 'FAIL') }
        return (Complete-Check $evidence 'PASS')
    }

    'sb26-bitlocker-after-boot' = {
        function Find-SinceBoot([string]$provider, [int[]]$ids, [datetime]$since) {
          try { Microsoft.PowerShell.Diagnostics\Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $provider; Id = $ids; StartTime = $since } }
          catch { if ([string]$_.FullyQualifiedErrorId -notmatch '^NoMatching(Events|Providers)Found') { throw } }
        }
        try {
          if ($env:SystemDrive -notmatch '^[A-Za-z]:\z') { throw 'os_volume_unknown' }
          # Read BitLocker status directly through WMI to avoid the startup cost of loading the BitLocker and CIM modules.
          $searcher = [wmisearcher]("SELECT ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume WHERE DriveLetter = '" + $env:SystemDrive + "'")
          $searcher.Scope = [System.Management.ManagementScope]'root\CIMV2\Security\MicrosoftVolumeEncryption'
          $volume = @($searcher.Get())
          if ($volume.Count -ne 1) { throw 'os_volume_not_found' }
          $protection = @{ 0 = 'Off'; 1 = 'On' }[[int]$volume[0].ProtectionStatus]
          $volumeStatus = @('FullyDecrypted', 'FullyEncrypted', 'EncryptionInProgress', 'DecryptionInProgress', 'EncryptionPaused', 'DecryptionPaused')[[int]$volume[0].ConversionStatus]
          if ($null -eq $protection -or $null -eq $volumeStatus) { throw 'protection_unknown' }
          $boot = [System.Management.ManagementDateTimeConverter]::ToDateTime(@(([wmisearcher]'SELECT LastBootUpTime FROM Win32_OperatingSystem').Get())[0].LastBootUpTime)
          $recovery = @(Find-SinceBoot 'Microsoft-Windows-BitLocker-Driver' @(24597, 24599, 24600, 24601, 24603, 24604, 24605, 24606, 24608, 24609) $boot)
          $blocked = @(Find-SinceBoot 'Microsoft-Windows-TPM-WMI' @(1032) $boot)
        } catch {
          $evidence = [ordered]@{ check = 'sb26-bitlocker-after-boot'; observed = 'bitlocker_unavailable'; errorId = [string]$_.FullyQualifiedErrorId
            reason = 'Windows cannot report BitLocker state or startup events for the OS volume (BitLocker not installed, or the read was refused).' }
          return (Complete-Check $evidence 'UNABLE')
        }
        $reason = 'BitLocker protection is on'
        if ($protection -ne 'On') { $reason = "BitLocker protection is off or suspended on the OS volume ($volumeStatus). If it was suspended for the update, resume it after the restart" }
        if ($protection -ne 'On' -and $volumeStatus -eq 'FullyDecrypted') { $reason = 'The OS volume is not BitLocker-encrypted' }
        if ($recovery.Count -gt 0) { $reason += '; a BitLocker startup-recovery event was logged: {0}' -f $recovery[0].Id } else { $reason += '; no BitLocker startup-recovery event was logged' }
        if ($blocked.Count -gt 0) { $reason += '; Windows held back a Secure Boot update because it would have triggered BitLocker recovery (event 1032)' }
        $reason += '.'
        $evidence = [ordered]@{ check = 'sb26-bitlocker-after-boot'; protectionStatus = $protection; volumeStatus = $volumeStatus; lastBoot = $boot.ToUniversalTime().ToString('o')
          recoveryEvents = @($recovery | Microsoft.PowerShell.Core\ForEach-Object { [int]$_.Id }); bitLockerBlockedUpdate = $blocked.Count -gt 0; reason = $reason }
        if ($protection -ne 'On') { return (Complete-Check $evidence 'FAIL') }
        return (Complete-Check $evidence 'PASS')
    }

    'sb26-desktop-after-restart' = {
        try {
          $sessionId = (Microsoft.PowerShell.Management\Get-Process -Id $PID).SessionId
          if ($null -eq $sessionId -or $sessionId -le 0) { throw 'session_unavailable' }
          $names = @(Microsoft.PowerShell.Management\Get-Process | Microsoft.PowerShell.Core\Where-Object { $_.SessionId -eq $sessionId } | Microsoft.PowerShell.Core\ForEach-Object { [string]$_.ProcessName })
          if ($names.Count -eq 0) { throw 'processes_unavailable' }
        } catch {
          $evidence = [ordered]@{ check = 'sb26-desktop-after-restart'; observed = 'session_unreadable'; errorId = [string]$_.FullyQualifiedErrorId
            reason = 'This step could not read its own signed-in Windows session.' }
          return (Complete-Check $evidence 'UNABLE')
        }
        $explorer = $names -contains 'explorer'
        $shells = @()
        foreach ($winlogon in @('HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon')) {
          try { $shell = ([string](Microsoft.PowerShell.Management\Get-ItemProperty -LiteralPath $winlogon).Shell).Trim(); if ($shell) { $shells += $shell } } catch { }
        }
        if (-not $explorer -and @($shells | Microsoft.PowerShell.Core\Where-Object { $_ -notmatch '^(.*\\)?explorer(\.exe)?\z' }).Count -gt 0) {
          $evidence = [ordered]@{ check = 'sb26-desktop-after-restart'; observed = 'custom_shell'; shells = $shells
            reason = 'This session runs a custom shell (kiosk or replacement shell), so Explorer is not expected and the desktop check does not apply.' }
          return (Complete-Check $evidence 'UNABLE')
        }
        $reason = if ($explorer) { 'The signed-in user''s desktop (Explorer) is running.' } else { 'Explorer is not running in the signed-in session: the desktop did not load after the restart.' }
        $evidence = [ordered]@{ check = 'sb26-desktop-after-restart'; explorerRunning = $explorer; reason = $reason }
        if (-not $explorer) { return (Complete-Check $evidence 'FAIL') }
        return (Complete-Check $evidence 'PASS')
    }
}

$prerequisiteReason = if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    'This checker must be run on Windows.'
} else {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            'Run this checker from an elevated PowerShell window (Run as administrator).'
        }
    } finally {
        $identity.Dispose()
    }
}

$results = @(if ($prerequisiteReason) {
    Complete-Check ([ordered]@{ check = 'prerequisites'; reason = $prerequisiteReason }) 'UNABLE'
} else {
    foreach ($entry in $checks.GetEnumerator()) {
        try {
            & $entry.Value
        } catch {
            Complete-Check ([ordered]@{ check = $entry.Key; errorId = [string]$_.FullyQualifiedErrorId
                reason = 'Windows could not complete this check.' }) 'UNABLE'
        }
    }
})

if ($Json) {
    Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $results -Depth 5
} else {
    $results | Microsoft.PowerShell.Utility\Format-Table -AutoSize -Wrap -Property (
        @{ Label = 'Check'; Expression = { $_.check } },
        @{ Label = 'Result'; Expression = { $_.result } },
        @{ Label = 'Reason'; Expression = { $_.reason } }
    )
}

if ($results.Result -contains 'FAIL') { exit 1 }
if ($results.Result -contains 'UNABLE') { exit 2 }
exit 0
