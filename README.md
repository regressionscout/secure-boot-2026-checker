# Secure Boot 2026 readiness checker

The Regression Scout team built this free, MIT-licensed PowerShell script for Windows admins checking one machine. Microsoft is replacing Secure Boot certificates issued in 2011 that expire starting June 2026. The replacement certificates keep Windows able to trust updated boot software and apply future Secure Boot updates. [Microsoft KB5062710](https://support.microsoft.com/help/5062710)

The checker reads Secure Boot state, the firmware certificate databases, Windows servicing status and events, the boot manager reference value, BitLocker protection and startup events, and Explorer in the signed-in session. It is read-only. It makes no changes to the machine, reads no BitLocker recovery keys or protectors, and makes no network requests. [Microsoft KB5068202](https://support.microsoft.com/help/5068202) · [Microsoft KB5085046](https://support.microsoft.com/help/5085046) · [Microsoft KB5025885](https://support.microsoft.com/help/5025885)

## Run the checker

On the machine you want to check, open Windows PowerShell 5.1 or PowerShell 7 using **Run as administrator** from the signed-in desktop. In the directory containing the script, run either command:

```powershell
.\Test-SecureBoot2026Readiness.ps1
.\Test-SecureBoot2026Readiness.ps1 -Json
$LASTEXITCODE
```

Use Windows PowerShell from the same elevated window to run the downloaded unsigned script.

```powershell
powershell -ExecutionPolicy Bypass -File .\Test-SecureBoot2026Readiness.ps1
```

Alternatively, run `Unblock-File -LiteralPath .\Test-SecureBoot2026Readiness.ps1` and then run the script directly if your execution policy allows local unsigned scripts.

The default output is a table with **Check**, **Result**, and **Reason**. Use `-Json` for an array of check results and the evidence each check collected. If elevation is missing, the checker reports `UNABLE` and exits with code 2.

| Result | Meaning |
| --- | --- |
| PASS | The observation meets the check's rule. For the boot manager reference check, Windows returned a documented value. |
| FAIL | The observation fails the check's rule. Read the Reason column for what Windows reported. |
| UNABLE | The checker could not determine the result, for example because the firmware data was inaccessible, the log had no matching event, or the desktop check did not apply. |

The exit code is **0** when all checks pass, **1** when any check fails, and **2** when one or more checks are unable to determine a result and none fail.

## Limitations

The checker treats a machine as not ready by design if Secure Boot is off or Windows reports that the OS volume has no BitLocker encryption. Either condition reports `FAIL` and exits with code 1. If Windows cannot read the BitLocker state, that check reports `UNABLE`.

An all-`PASS` result means Windows reports that the certificate update finished. Verification of dbx or Secure Version Number (SVN) revocations and firmware defaults is outside the scope of the checks.

The checker reports the current state of one machine. Firmware checks need a real UEFI environment that exposes Secure Boot variables. A VM can provide those variables if configured with UEFI Secure Boot. Run from the signed-in interactive session you want to check for Explorer. Boot time reflects the machine's most recent startup.

The Secure Boot event check uses the newest matching System log event and the event IDs documented by Microsoft. BitLocker startup-recovery event IDs come from an older Microsoft reference and may vary on current Windows. Those events are advisory evidence. [Microsoft KB5016061](https://support.microsoft.com/kb/5016061) · [Microsoft BitLocker event reference](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc734005(v=ws.10))

Testing across a fleet before and after the update, with evidence? That is what Regression Scout does: https://regressionscout.com
