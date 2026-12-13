param(
    [Parameter(Mandatory = $true)]
    [string]$Name,

    [string]$ScriptPath = "",
    [string[]]$Script = @(),
    [int]$TimeoutMinutes = 60,
    [switch]$KeepWorkCopy,
    [string]$Core = "dynamic",
    [string]$Cycles = "fixed 30000",
    [string[]]$ExtraAutoexec = @(),
    [string]$Parallel1 = "",
    [string[]]$DosConf = @(),
    [switch]$CapturePrinter,
    [int]$HangSeconds = 5,
    [switch]$NoInt75,
    [int]$Frameskip = 10,

    [string]$Root = "",
    [string]$DosboxExe = "C:\Tools\DOSBox-X-iw\bin\x64\Release\dosbox-x.exe"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
}

if ([string]::IsNullOrWhiteSpace($ScriptPath) -and ($Script.Count -eq 0)) {
    throw "Provide either -ScriptPath or -Script."
}

if (-not (Test-Path $DosboxExe)) {
    throw "Patched DOSBox-X binary not found: $DosboxExe"
}

$OrigIsi = Join-Path $Root "original\binaries\ISI"
$TemplateDir = Join-Path $Root "work\_template"
$TemplateIsi = Join-Path $TemplateDir "ISI"
$BaselineConf = Join-Path $Root "dosbox\iw-baseline.conf"
$ToolsDir = Join-Path $Root "dosbox\tools"
$Prn2TxtPy = Join-Path $ToolsDir "prn2txt.py"
$CapDir = Join-Path $Root ("captures\" + $Name)

if (-not (Test-Path $BaselineConf)) {
    throw "Baseline DOSBox config not found: $BaselineConf"
}

function Read-TextShared {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        return $null
    }
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        try {
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
            try {
                return $sr.ReadToEnd()
            } finally {
                $sr.Dispose()
            }
        } finally {
            $fs.Dispose()
        }
    } catch {
        return $null
    }
}

function Stop-VerifiedEmulator {
    param(
        [int]$TargetPid,
        [long]$ExpectedTicks,
        [string]$ExpectedExe
    )
    if ($TargetPid -le 0) {
        return
    }
    try {
        $p = Get-Process -Id $TargetPid -ErrorAction Stop
    } catch {
        return
    }
    $actualTicks = 0L
    $actualPath = ""
    try {
        $actualTicks = $p.StartTime.ToFileTimeUtc()
        $actualPath = $p.Path
    } catch {
        return
    }
    $ticksMatch = ($ExpectedTicks -le 0) -or ($actualTicks -eq $ExpectedTicks)
    $pathMatch = (-not [string]::IsNullOrWhiteSpace($actualPath)) -and ($actualPath.Equals($ExpectedExe, [System.StringComparison]::OrdinalIgnoreCase))
    if ($ticksMatch -and $pathMatch) {
        try {
            Stop-Process -Id $TargetPid -Force -ErrorAction SilentlyContinue
            $p.WaitForExit(5000) | Out-Null
        } catch {
            # Ignore race if already exited
        }
    }
}

function Cleanup-SlotOrphan {
    param(
        [string]$PidFile,
        [string]$ExpectedExe
    )
    if (-not (Test-Path $PidFile)) {
        return
    }
    $raw = Read-TextShared -Path $PidFile
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
        $parts = $raw.Trim() -split "\s+"
        if ($parts.Count -ge 2) {
            $oldPid = 0
            $oldTicks = 0L
            $okPid = [int]::TryParse($parts[0], [ref]$oldPid)
            $okTicks = [long]::TryParse($parts[1], [ref]$oldTicks)
            if ($okPid -and $okTicks) {
                Stop-VerifiedEmulator -TargetPid $oldPid -ExpectedTicks $oldTicks -ExpectedExe $ExpectedExe
            }
        }
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $PidFile
}

function Cleanup-SlotByCimFallback {
    param(
        [string]$WorkPath,
        [string]$ExpectedExe
    )
    try {
        $procs = Get-CimInstance Win32_Process -Filter "Name='dosbox-x.exe'" -ErrorAction SilentlyContinue
        foreach ($pr in $procs) {
            $exeMatch = ($null -ne $pr.ExecutablePath) -and ($pr.ExecutablePath.Equals($ExpectedExe, [System.StringComparison]::OrdinalIgnoreCase))
            $cmdMatch = ($null -ne $pr.CommandLine) -and ($pr.CommandLine.IndexOf($WorkPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
            if ($exeMatch -and $cmdMatch) {
                try {
                    Stop-Process -Id ([int]$pr.ProcessId) -Force -ErrorAction SilentlyContinue
                } catch {
                    # Ignore
                }
            }
        }
    } catch {
        # Ignore CIM failure
    }
}

function Invoke-RobocopyChecked {
    param(
        [string]$Src,
        [string]$Dst,
        [string[]]$ExtraArgs
    )
    $rcArgs = @($Src, $Dst) + $ExtraArgs + @("/NFL", "/NDL", "/NJH", "/NJS", "/NP")
    & robocopy.exe @rcArgs | Out-Null
    return $LASTEXITCODE
}

# 1. Ensure work\_template\ISI exists once from read-only original\binaries\ISI
if (-not (Test-Path $TemplateIsi)) {
    if (-not (Test-Path $OrigIsi)) {
        throw "Original read-only application tree not found: $OrigIsi"
    }
    New-Item -ItemType Directory -Force -Path $TemplateIsi | Out-Null
    $rc = Invoke-RobocopyChecked -Src $OrigIsi -Dst $TemplateIsi -ExtraArgs @("/E", "/A-:R", "/MT:8")
    if ($rc -ge 8) {
        throw "robocopy failed building template (exit code $rc)"
    }
}

# 2. Acquire pooled slot (_slot1.._slot8) or named work copy
$workBase = Join-Path $Root "work"
New-Item -ItemType Directory -Force -Path $workBase | Out-Null

$slotLockStream = $null
$workDir = ""
$pidFile = ""

try {
    if ($KeepWorkCopy) {
        $workDir = Join-Path $workBase $Name
        $pidFile = Join-Path $workDir "runner.pid"
        New-Item -ItemType Directory -Force -Path $workDir | Out-Null
        Cleanup-SlotOrphan -PidFile $pidFile -ExpectedExe $DosboxExe
    } else {
        $deadline = (Get-Date).AddMinutes(30)
        while ($null -eq $slotLockStream) {
            for ($i = 1; $i -le 8; $i++) {
                $lockPath = Join-Path $workBase ("_slot" + $i + ".lock")
                try {
                    $fs = [System.IO.File]::Open($lockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
                    $slotLockStream = $fs
                    $workDir = Join-Path $workBase ("_slot" + $i)
                    $pidFile = Join-Path $workBase ("_slot" + $i + ".pid")
                    break
                } catch {
                    # Slot busy
                }
            }
            if ($null -eq $slotLockStream) {
                if ((Get-Date) -gt $deadline) {
                    throw "Timed out after 30 minutes waiting for a free work slot (_slot1.._slot8)."
                }
                Start-Sleep -Milliseconds 500
            }
        }
        Cleanup-SlotOrphan -PidFile $pidFile -ExpectedExe $DosboxExe
    }

    $workIsi = Join-Path $workDir "ISI"
    New-Item -ItemType Directory -Force -Path $workIsi | Out-Null

    $rcReset = Invoke-RobocopyChecked -Src $TemplateIsi -Dst $workIsi -ExtraArgs @("/MIR", "/MT:8")
    if ($rcReset -ge 8) {
        Cleanup-SlotByCimFallback -WorkPath $workDir -ExpectedExe $DosboxExe
        Start-Sleep -Milliseconds 500
        $rcReset = Invoke-RobocopyChecked -Src $TemplateIsi -Dst $workIsi -ExtraArgs @("/MIR", "/MT:8")
        if ($rcReset -ge 8) {
            throw "robocopy /MIR failed resetting work copy $workIsi (exit code $rcReset)"
        }
    }

    # 3. Prepare capture folder and script.txt
    if (Test-Path $CapDir) {
        Remove-Item -Recurse -Force $CapDir
    }
    New-Item -ItemType Directory -Force -Path $CapDir | Out-Null

    $rawLines = @()
    if (-not [string]::IsNullOrWhiteSpace($ScriptPath)) {
        $rawLines = Get-Content -Path $ScriptPath
    } else {
        $rawLines = $Script
    }

    $cleanLines = New-Object System.Collections.Generic.List[string]
    foreach ($ln in $rawLines) {
        $trimmed = $ln.TrimStart()
        if ($trimmed -match '^(?i)modern-only\s+') {
            continue
        }
        if ($trimmed -match '^(?i)legacy-only\s+(.*)$') {
            $cleanLines.Add($Matches[1])
        } else {
            $cleanLines.Add($ln)
        }
    }
    $capScript = Join-Path $CapDir "script.txt"
    [System.IO.File]::WriteAllLines($capScript, $cleanLines.ToArray(), [System.Text.UTF8Encoding]::new($false))

    # 4. Build per-run run.conf from iw-baseline.conf
    $baseLines = Get-Content -Path $BaselineConf
    $outConf = New-Object System.Collections.Generic.List[string]
    $section = ""
    $p1Val = $Parallel1
    if ([string]::IsNullOrWhiteSpace($p1Val)) {
        $p1Val = "file append:" + (Join-Path $CapDir "printout.prn") + " timeout:2000"
    }
    $p2Val = "file append:" + (Join-Path $CapDir "printout-lpt2.prn") + " timeout:2000"

    $wroteTurbo = $false
    $wroteFrameskip = $false
    $wroteCaptures = $false
    $wroteP1 = $false
    $wroteP2 = $false
    $wroteDosExtra = $false
    $wrotePreAc3 = $false

    foreach ($line in $baseLines) {
        $t = $line.Trim()
        if ($t -match '^\[(.+)\]$') {
            # Flush pending additions at end of previous section
            if (($section -eq "cpu") -and (-not $wroteTurbo) -and (-not $Core.Equals("normal", [System.StringComparison]::OrdinalIgnoreCase))) {
                $outConf.Add("turbo=true")
                $outConf.Add("stop turbo on key=false")
                $outConf.Add("stop turbo after second=0")
                $wroteTurbo = $true
            }
            if (($section -eq "dosbox") -and (-not $wroteCaptures)) {
                $outConf.Add("captures=$CapDir")
                $wroteCaptures = $true
            }
            if (($section -eq "render") -and (-not $wroteFrameskip)) {
                $outConf.Add("frameskip=$Frameskip")
                $wroteFrameskip = $true
            }
            if (($section -eq "parallel") -and (-not $wroteP1)) {
                $outConf.Add("parallel1=$p1Val")
                $wroteP1 = $true
            }
            if (($section -eq "parallel") -and (-not $wroteP2)) {
                $outConf.Add("parallel2=$p2Val")
                $wroteP2 = $true
            }
            if (($section -eq "dos") -and (-not $wroteDosExtra)) {
                foreach ($dl in $DosConf) {
                    $outConf.Add($dl)
                }
                $wroteDosExtra = $true
            }
            $section = $Matches[1].ToLowerInvariant()
            $outConf.Add($line)
            continue
        }

        if ($section -eq "dosbox" -and $t -match '^(?i)captures\s*=') {
            $outConf.Add("captures=$CapDir")
            $wroteCaptures = $true
            continue
        }
        if ($section -eq "cpu" -and $t -match '^(?i)core\s*=') {
            $outConf.Add("core=$Core")
            continue
        }
        if ($section -eq "cpu" -and $t -match '^(?i)cycles\s*=') {
            $outConf.Add("cycles=$Cycles")
            continue
        }
        if ($section -eq "render" -and $t -match '^(?i)frameskip\s*=') {
            $outConf.Add("frameskip=$Frameskip")
            $wroteFrameskip = $true
            continue
        }
        if ($section -eq "parallel" -and $t -match '^(?i)parallel1\s*=') {
            $outConf.Add("parallel1=$p1Val")
            $wroteP1 = $true
            continue
        }
        if ($section -eq "parallel" -and $t -match '^(?i)parallel2\s*=') {
            $outConf.Add("parallel2=$p2Val")
            $wroteP2 = $true
            continue
        }
        if ($section -eq "autoexec" -and $t -match '^(?i)mount\s+c\s+') {
            $outConf.Add("mount c `"$workDir`"")
            continue
        }
        if ($section -eq "autoexec" -and $t -match '^(?i)AC3\.EXE(\s|$)') {
            if (-not $wrotePreAc3) {
                $needTools = (-not $NoInt75) -or $CapturePrinter
                if ($needTools) {
                    $outConf.Add("mount t `"$ToolsDir`"")
                    if (-not $NoInt75) {
                        $outConf.Add("T:\INT75.COM")
                    }
                    if ($CapturePrinter) {
                        $outConf.Add("T:\SETPRN.COM LPT1")
                    }
                    $outConf.Add("mount -u t")
                }
                foreach ($ea in $ExtraAutoexec) {
                    $outConf.Add($ea)
                }
                $wrotePreAc3 = $true
            }
            $outConf.Add($line)
            continue
        }
        $outConf.Add($line)
    }

    if (-not $wroteFrameskip) {
        $outConf.Add("")
        $outConf.Add("[render]")
        $outConf.Add("frameskip=$Frameskip")
    }
    if (-not $wroteP1) {
        $outConf.Add("")
        $outConf.Add("[parallel]")
        $outConf.Add("parallel1=$p1Val")
        $outConf.Add("parallel2=$p2Val")
    }

    $runConf = Join-Path $CapDir "run.conf"
    [System.IO.File]::WriteAllLines($runConf, $outConf.ToArray(), [System.Text.Encoding]::ASCII)

    # 5. Record pre-existing POLICIES filenames (fixed DOS clock -> detect new files by name)
    $policiesDir = Join-Path $workIsi "POLICIES"
    $beforePolicies = @{}
    if (Test-Path $policiesDir) {
        Get-ChildItem -Path $policiesDir -File -ErrorAction SilentlyContinue | ForEach-Object {
            $beforePolicies[$_.Name.ToUpperInvariant()] = $true
        }
    }

    # 6. Launch hidden with dummy SDL video/audio and DBXA_DIR
    $proc = $null
    $procPid = 0
    $procStartTicks = 0L
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $oldVid = $env:SDL_VIDEODRIVER
    $oldAud = $env:SDL_AUDIODRIVER
    $oldDir = $env:DBXA_DIR
    try {
        $env:SDL_VIDEODRIVER = "dummy"
        $env:SDL_AUDIODRIVER = "dummy"
        $env:DBXA_DIR = $CapDir
        $proc = Start-Process -FilePath $DosboxExe -ArgumentList @("-conf", "`"$runConf`"", "-fastlaunch") -WindowStyle Hidden -PassThru
        $procPid = $proc.Id
        try {
            $procStartTicks = $proc.StartTime.ToFileTimeUtc()
        } catch {
            $procStartTicks = 0L
        }
        [System.IO.File]::WriteAllText($pidFile, "$procPid $procStartTicks")
    } finally {
        $env:SDL_VIDEODRIVER = $oldVid
        $env:SDL_AUDIODRIVER = $oldAud
        $env:DBXA_DIR = $oldDir
    }

    # 7. Watch loop (250 ms poll, 2 s hang check)
    $statusFile = Join-Path $CapDir "status.txt"
    $statusTmp = Join-Path $CapDir "status.txt.tmp"
    $profileFile = Join-Path $CapDir "profile.log"
    $finalStatus = "FAIL UNKNOWN"
    $wallDeadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $lastHangCheck = Get-Date
    $hangIntervalsNeeded = [int][Math]::Max(1, [Math]::Ceiling($HangSeconds / 5.0))

    try {
        while ($true) {
            Start-Sleep -Milliseconds 250

            $st = Read-TextShared -Path $statusFile
            if ([string]::IsNullOrWhiteSpace($st)) {
                $st = Read-TextShared -Path $statusTmp
            }
            if (-not [string]::IsNullOrWhiteSpace($st)) {
                $firstLine = ($st -split "`r?`n")[0].Trim()
                if ($firstLine -match '^(DONE|FAIL)\b') {
                    $finalStatus = $firstLine
                    break
                }
            }

            if ($proc.HasExited) {
                $stAfter = Read-TextShared -Path $statusFile
                if ([string]::IsNullOrWhiteSpace($stAfter)) {
                    $stAfter = Read-TextShared -Path $statusTmp
                }
                if (-not [string]::IsNullOrWhiteSpace($stAfter)) {
                    $fl = ($stAfter -split "`r?`n")[0].Trim()
                    if ($fl -match '^(DONE|FAIL)\b') {
                        $finalStatus = $fl
                        break
                    }
                }
                $finalStatus = "FAIL PROCESS_EXITED code=$($proc.ExitCode)"
                [System.IO.File]::WriteAllText($statusFile, $finalStatus + "`n")
                break
            }

            if ((Get-Date) -gt $wallDeadline) {
                $finalStatus = "FAIL DRIVER_TIMEOUT after $TimeoutMinutes minutes"
                [System.IO.File]::WriteAllText($statusFile, $finalStatus + "`n")
                break
            }

            if (((Get-Date) - $lastHangCheck).TotalSeconds -ge 2.0) {
                $lastHangCheck = Get-Date
                $profRaw = Read-TextShared -Path $profileFile
                if (-not [string]::IsNullOrWhiteSpace($profRaw)) {
                    $profLines = @($profRaw -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                    if ($profLines.Count -ge $hangIntervalsNeeded) {
                        $tail = $profLines[($profLines.Count - $hangIntervalsNeeded)..($profLines.Count - 1)]
                        $allSilent = $true
                        foreach ($pl in $tail) {
                            if ($pl -match 'int16-empty-polls (\d+)\s+int21 (\d+)') {
                                $pCount = [long]$Matches[1]
                                $i21Count = [long]$Matches[2]
                                if (($pCount -gt 0) -or ($i21Count -gt 0)) {
                                    $allSilent = $false
                                    break
                                }
                            } else {
                                $allSilent = $false
                                break
                            }
                        }
                        if ($allSilent) {
                            $finalStatus = "FAIL HANG silent for $hangIntervalsNeeded intervals ($($hangIntervalsNeeded * 5) emulated s)"
                            [System.IO.File]::WriteAllText($statusFile, $finalStatus + "`n")
                            break
                        }
                    }
                }
            }
        }
    } finally {
        Stop-VerifiedEmulator -TargetPid $procPid -ExpectedTicks $procStartTicks -ExpectedExe $DosboxExe
        Remove-Item -Force -ErrorAction SilentlyContinue $pidFile
    }

    $sw.Stop()

    # 8. Post-run outputs: printout.prn -> printout.txt, POLICIES view files
    $prnPath = Join-Path $CapDir "printout.prn"
    $prnBytes = 0L
    if (Test-Path $prnPath) {
        $prnBytes = (Get-Item $prnPath).Length
    }

    if ($CapturePrinter -and (Test-Path $prnPath) -and ($prnBytes -gt 0)) {
        $prnTxtPath = Join-Path $CapDir "printout.txt"
        $pyCmd = Get-Command python -ErrorAction SilentlyContinue
        if (-not $pyCmd) {
            $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue
        }
        if ($pyCmd -and (Test-Path $Prn2TxtPy)) {
            & $pyCmd.Source $Prn2TxtPy $prnPath $prnTxtPath
        }
    }

    # Collect new extension-less files written to POLICIES (ignore exact 4097-byte files)
    if (Test-Path $policiesDir) {
        $cp437 = [System.Text.Encoding]::GetEncoding(437)
        $viewIdx = 0
        $newFiles = Get-ChildItem -Path $policiesDir -File -ErrorAction SilentlyContinue |
            Where-Object {
                ([string]::IsNullOrEmpty($_.Extension)) -and
                (-not $beforePolicies.ContainsKey($_.Name.ToUpperInvariant())) -and
                ($_.Length -ne 4097)
            } | Sort-Object Name
        foreach ($nf in $newFiles) {
            $viewIdx++
            $bytes = [System.IO.File]::ReadAllBytes($nf.FullName)
            $decoded = $cp437.GetString($bytes)
            $dest = Join-Path $CapDir ("legacy-view-" + $viewIdx + ".txt")
            [System.IO.File]::WriteAllText($dest, $decoded, [System.Text.UTF8Encoding]::new($false))
        }
    }

    Write-Host "status: $finalStatus"
    Write-Host ("wall_seconds: {0:F2}" -f $sw.Elapsed.TotalSeconds)
    Write-Host "printout.prn bytes: $prnBytes"

    if ($finalStatus -notmatch '^DONE\b') {
        exit 1
    }
} finally {
    if ($null -ne $slotLockStream) {
        try {
            $slotLockStream.Dispose()
        } catch {
            # Ignore
        }
    }
}
