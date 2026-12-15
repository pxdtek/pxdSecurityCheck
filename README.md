# pxd Security Check

One page that says how safe a Windows PC is: 28 checks, each with a **Pass**, **Warn** or **Fail**, a plain-English reason and how to fix it, and a score out of 100. It only reads: nothing on the PC is ever changed.

<p align="center">
  <img src="docs/screenshots/main.png" width="760" alt="pxd Security Check under the dark pxd title bar: a score ring showing 84, Mostly good, 20 passed, 7 warnings, 1 failed, a notice that two checks were read in a limited way without administrator rights with a Restart as administrator button, then the Protection checks: the firewall failing for public networks, threats found last month, and Defender, tamper protection, virus definitions, scans and SmartScreen passing, on a made-up workstation">
</p>

## Features

- **Protection:** which antivirus is in charge (Windows Security Center) and whether it's on and up to date; Microsoft Defender's real-time protection, **tamper protection**, virus definition age and last scan; **threats Defender found**, by name, and whether they were dealt with; Windows Firewall for each kind of network (or the firewall that replaces it); SmartScreen.
- **Updates and support:** whether this **Windows version still gets security updates** (build and edition against Microsoft's end-of-servicing dates, including LTSC and Server), when the last update installed, a restart that's waiting, activation, and whether **Chrome, Edge and Firefox** are on a current version.
- **Accounts and sign-in:** User Account Control level, **who the administrators are** (and whether the built-in Administrator is on), the Guest account, **automatic sign-in and a password stored for it** (only whether one is there: the password is never read), and the local password and lockout policy.
- **Device security:** **BitLocker for every fixed drive**, Secure Boot, the TPM (present, version, ready), Core isolation (memory integrity) and LSA protection / Credential Guard.
- **Network and sharing:** Remote Desktop and Network Level Authentication, SMBv1, **programs listening on every network connection** (with the remote-access and database ports attackers look for picked out), PowerShell 2.0 and AutoPlay.
- **A reason and a fix for everything.** Each warning or failure says what's wrong in plain English and how to fix it yourself. Where Windows has a Settings page for it, **Open the setting** takes you there; the app never changes anything for you.
- **Works without administrator rights.** Almost everything is readable as a normal user (BitLocker through Explorer, the TPM through its device, Secure Boot from the registry). The page says which checks were limited and offers **Restart as administrator** for the rest.
- **Score:** a pass counts its full weight, a warning half, a failure nothing; checks that don't apply (another antivirus is in charge, say) aren't counted. Important checks (antivirus, firewall, updates, UAC) weigh more.
- **Copy report** and **Save report** give the results as plain text for a ticket. **Problems only** hides what passed.
- **Send feedback** from the bottom bar: report a problem, ask a question or suggest an idea without leaving the app. You get a ticket number and a page to follow it, plus an answer by email if you leave an address. Diagnostic info (app version, system, whether it runs as administrator, and its settings) is included only if you leave it ticked, and you can read it first.
- **pxd standard:** dark pxd title bar, remembers its window, one copy at a time, installed and kept up to date by **[pxd Toolkit](https://github.com/pxdtek/pxdToolkit)**.

| Problems only |
| --- |
| <img src="docs/screenshots/problems.png" width="760" alt="Problems only: the failing firewall, threats found, a restart waiting, Firefox ten versions behind and the password policy, each with how to fix it and an Open the setting button where Windows has one"> |

## Run it from PowerShell (no install)

```powershell
irm pxdtek.com/sc | iex
```

The console edition in [cli/pxdSecurityCheck.ps1](cli/pxdSecurityCheck.ps1) runs the same 28 checks with the same rules, thresholds and weights, in colour, on any Windows PC with Windows PowerShell 5.1 or PowerShell 7. At the end, **S** saves the report to a file, **P** switches to problems only and **A** runs it again as administrator. Nothing is saved unless you ask (the pxd Toolkit console's in-memory mode is honoured).

It also works **as SYSTEM** (ScreenConnect Backstage, remote shells): the signed-in user's settings (AutoPlay, per-user browsers) are read from their part of the registry, the same way pxd Report does it.

Non-interactive, for remote shells and scripts:

```powershell
& ([scriptblock]::Create((irm pxdtek.com/sc))) -ProblemsOnly
& ([scriptblock]::Create((irm pxdtek.com/sc))) -Report C:\Temp\security.txt
& ([scriptblock]::Create((irm pxdtek.com/sc))) -Json C:\Temp\security.json -Quiet
```

## Supported systems

| System | Status | Notes |
| --- | --- | --- |
| Windows 11, x64 | **Tested** | As a standard user and through the PowerShell edition (5.1 and 7). |
| Windows 10, x64 | Should work, untested | Same WMI classes and registry values. |
| Windows Server 2016 and later | Should work, untested | No Security Center there, so the antivirus check reads Defender directly. |

## Install

- **With [pxd Toolkit](https://github.com/pxdtek/pxdToolkit)** (recommended): pick pxd Security Check and press Install. The Toolkit keeps it up to date.
- **By hand:** download `pxdSecurityCheck-<version>-win-x64.zip` from [Releases](https://github.com/pxdtek/pxdSecurityCheck/releases), unzip it anywhere and run `pxdSecurityCheck.exe`. It needs the [.NET 10 Runtime](https://dotnet.microsoft.com/download/dotnet/10.0).

It opens as a normal user. Each time it starts, it checks for a newer release (at pxdtek.com, or GitHub when pxdtek.com can't be reached) and installs it into its own folder before opening; it just opens when offline. Set `PXD_NO_UPDATE=1` to turn that off. Its window position is kept in `%APPDATA%\pxdSecurityCheck`.

`pxdSecurityCheck.exe --report <file>` runs the checks without a window and writes the text report.

The exe isn't code-signed, so SmartScreen may warn the first time: choose **More info → Run anyway**.

## Build

```powershell
dotnet build -c Release
# the exe's icon and docs/icon.png (optional; a fresh clone builds without them)
bin\Release\net10.0-windows\pxdSecurityCheck.exe --write-icon Assets\pxdSecurityCheck.ico
bin\Release\net10.0-windows\pxdSecurityCheck.exe --write-icon docs\icon.png
```

The rules live in `Core\Rules.cs` (the app) and `cli\pxdSecurityCheck.ps1` (the PowerShell edition); change both together. `Core\Reader.cs` reads the PC, read only.

## Testing

Nothing in the tests opens a window, a Settings page or a UAC prompt.

```powershell
pxdSecurityCheck.exe --self-test <folder>            # rules, this PC (read only), both PowerShell editions, window
pxdSecurityCheck.exe --self-test <folder> --sample   # README screenshots from made-up data
```

The self-test checks every rule on canned inputs (pass, warn and fail cases for each check, the end-of-support table, the score), reads this PC (read only) and writes its results to `this-pc.txt`, runs `cli\pxdSecurityCheck.ps1 -Json` in Windows PowerShell and PowerShell 7 and checks they agree with the app on every verdict, renders the window to PNGs on Avalonia's headless platform (nothing appears on screen), and checks the window placement, single-instance hand-over and update-before-start. `report.txt` has the results; exit code 0 means everything passed.

The PowerShell edition on its own, without any prompt:

```powershell
powershell -NoProfile -NonInteractive -Command "& ([scriptblock]::Create([IO.File]::ReadAllText('cli\pxdSecurityCheck.ps1'))) -Report test.txt"
pwsh -NoProfile -NonInteractive -Command "& ([scriptblock]::Create([IO.File]::ReadAllText('cli\pxdSecurityCheck.ps1'))) -Report test.txt"
```
