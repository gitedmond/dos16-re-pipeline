# Headless Deterministic DOSBox-X Test Harness (Layers 1 to 3)

This directory contains the complete Windows-ready source files, DOSBox-X patch,
COM shims, PowerShell 5.1 drivers, and Python parity diff tooling for running
a legacy 16-bit DOS application (`ISI\SYSTEM\AC3.EXE`) headlessly and comparing
it screen-by-screen against a modern re-implementation.

## Hard Rules Enforced
- Headless only: `SDL_VIDEODRIVER=dummy`, `SDL_AUDIODRIVER=dummy`, `Start-Process -WindowStyle Hidden`.
- No host-level input (`SendKeys`, `SendInput`, `AppActivate`, etc.) and no host screenshots.
- Patched `dosbox-x.exe` builds into its own output folder (`C:\Tools\DOSBox-X-iw\bin\x64\Release\`), leaving any stock `dosbox-x.exe` untouched.
- Emulator termination is by verified PID + start-time ticks + executable path only.
- Original application tree (`<root>\original\binaries\ISI`) is never modified or executed directly.
- All PowerShell scripts are ASCII-only and Windows PowerShell 5.1 compatible.

## Directory Layout on Windows (`<root>`, e.g. `C:\Tools\legacy-iw`)

Copy `dosbox\`, `analysis\`, and `specs\` into `<root>`, and place your read-only
application tree at `<root>\original\binaries\ISI\...`.

## Step 1: Patch and Build DOSBox-X (Layer 1)

From a Visual Studio Developer PowerShell prompt:
```powershell
.\harness\dosbox-x-patch\Apply-DosboxPatch.ps1 `
    -DosboxSourceDir C:\src\dosbox-x `
    -OutRoot C:\Tools\DOSBox-X-iw `
    -Toolset v145
```
Verify that launching `C:\Tools\DOSBox-X-iw\bin\x64\Release\dosbox-x.exe` with
`DBXA_DIR` unset behaves as a normal DOSBox-X.

## Step 2: Run Layer 2 Acceptance Tests

```powershell
# 1. Smoke test (10-line script)
.\analysis\Invoke-LegacyScript.ps1 -Name smoke1 -ScriptPath .\specs\parity\scripts\smoke_main.txt -Root C:\Tools\legacy-iw

# 2. Determinism check (run twice and compare SHA-256 hashes of snapshots)
.\analysis\Invoke-LegacyScript.ps1 -Name smoke2 -ScriptPath .\specs\parity\scripts\smoke_main.txt -Root C:\Tools\legacy-iw
Get-FileHash C:\Tools\legacy-iw\captures\smoke1\main.txt, C:\Tools\legacy-iw\captures\smoke2\main.txt

# 3. Core A/B check (-Core normal vs -Core dynamic)
.\analysis\Invoke-LegacyScript.ps1 -Name ab_norm -ScriptPath .\specs\parity\scripts\smoke_main.txt -Core normal -Root C:\Tools\legacy-iw
.\analysis\Invoke-LegacyScript.ps1 -Name ab_dyn  -ScriptPath .\specs\parity\scripts\smoke_main.txt -Core dynamic -Root C:\Tools\legacy-iw
Get-FileHash C:\Tools\legacy-iw\captures\ab_norm\main.txt, C:\Tools\legacy-iw\captures\ab_dyn\main.txt

# 4. Concurrent slot pooling (run two jobs in parallel)
$j1 = Start-Job { .\analysis\Invoke-LegacyScript.ps1 -Name conc1 -ScriptPath .\specs\parity\scripts\smoke_main.txt -Root C:\Tools\legacy-iw }
$j2 = Start-Job { .\analysis\Invoke-LegacyScript.ps1 -Name conc2 -ScriptPath .\specs\parity\scripts\smoke_main.txt -Root C:\Tools\legacy-iw }
Wait-Job $j1, $j2 | Receive-Job

# 5. Hang detection test (omit INT75.COM)
.\analysis\Invoke-LegacyScript.ps1 -Name hang_test -ScriptPath .\specs\parity\scripts\smoke_main.txt -NoInt75 -HangSeconds 10 -Root C:\Tools\legacy-iw

# 6. Printer capture test
.\analysis\Invoke-LegacyScript.ps1 -Name print_test -ScriptPath .\specs\parity\scripts\print_script.txt -CapturePrinter -Root C:\Tools\legacy-iw
```

## Step 3: Run Layer 3 Parity Scenario

```powershell
.\analysis\Invoke-ParityScenario.ps1 `
    -Name smoke_parity `
    -ScriptPath .\specs\parity\scripts\smoke_main.txt `
    -ModernExe C:\path\to\modern-app.exe `
    -ModernBase C:\path\to\modern-data `
    -Root C:\Tools\legacy-iw
```
Reports are written to `<root>\specs\parity\reports\<Name>.md` and
`<root>\specs\parity\reports\<Name>.md.colour.json`.
