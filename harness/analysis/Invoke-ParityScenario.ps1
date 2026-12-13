param(
    [Parameter(Mandatory = $true)]
    [string]$Name,

    [Parameter(Mandatory = $true)]
    [string]$ScriptPath,

    [switch]$SkipLegacy,
    [switch]$NoInstrument,
    [string]$ModernExe = "",
    [string]$ModernBase = "",
    [string]$ModernSubst = "",
    [string]$Root = "",
    [string]$Allowlist = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$AnalysisDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent $AnalysisDir
}
if ([string]::IsNullOrWhiteSpace($Allowlist)) {
    $Allowlist = Join-Path $Root "specs\parity\allowlist.json"
}

$LegacyDriver = Join-Path $AnalysisDir "Invoke-LegacyScript.ps1"
$ParityDiffPy = Join-Path $AnalysisDir "parity_diff.py"
$ModernRunnerPy = Join-Path $AnalysisDir "modern_runner.py"
$CapRoot = Join-Path $Root "captures"
$LegacyCapDir = Join-Path $CapRoot $Name
$ModernCapDir = Join-Path $CapRoot ($Name + "-modern")
$ReportPath = Join-Path $Root ("specs\parity\reports\" + $Name + ".md")

$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) {
    $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue
}
if (-not $pyCmd) {
    throw "Python not found on PATH."
}
$PythonExe = $pyCmd.Source

if (-not (Test-Path $ScriptPath)) {
    throw "Script not found: $ScriptPath"
}
if ([string]::IsNullOrWhiteSpace($ModernExe)) {
    throw "Specify -ModernExe <path-to-modern-app>."
}

New-Item -ItemType Directory -Force -Path $CapRoot | Out-Null
$EffectiveScript = $ScriptPath
if (-not $NoInstrument) {
    $EffectiveScript = Join-Path $CapRoot ($Name + ".instrumented.txt")
    & $PythonExe $ParityDiffPy "instrument" $ScriptPath $EffectiveScript
    if ($LASTEXITCODE -ne 0) {
        throw "parity_diff.py instrument failed (exit code $LASTEXITCODE)"
    }
}

$jobs = @()

if (-not $SkipLegacy) {
    $legacyJob = Start-Job -Name "LegacyRun" -ScriptBlock {
        param($DriverPath, $RunName, $RunScript, $RootDir)
        & $DriverPath -Name $RunName -ScriptPath $RunScript -Root $RootDir
        return $LASTEXITCODE
    } -ArgumentList $LegacyDriver, $Name, $EffectiveScript, $Root
    $jobs += $legacyJob
}

$modernJob = Start-Job -Name "ModernRun" -ScriptBlock {
    param($PyExe, $RunnerPy, $RunName, $RunScript, $ExePath, $BaseDir, $SubstDrive, $CapsRoot)
    $mArgs = @($RunnerPy, $RunName, $RunScript, "--exe", $ExePath, "--captures-dir", $CapsRoot)
    if (-not [string]::IsNullOrWhiteSpace($BaseDir)) {
        $mArgs += @("--base", $BaseDir)
    }
    if (-not [string]::IsNullOrWhiteSpace($SubstDrive)) {
        $mArgs += @("--subst", $SubstDrive)
    }
    & $PyExe @mArgs
    return $LASTEXITCODE
} -ArgumentList $PythonExe, $ModernRunnerPy, $Name, $EffectiveScript, $ModernExe, $ModernBase, $ModernSubst, $CapRoot
$jobs += $modernJob

Wait-Job -Job $jobs | Out-Null
foreach ($j in $jobs) {
    Write-Host ("--- Job $($j.Name) output ---")
    Receive-Job -Job $j | Out-Host
    Remove-Job -Job $j -Force
}

# Detect stale RUNNING status after runner exit and mark FAIL
foreach ($dir in @($LegacyCapDir, $ModernCapDir)) {
    $stPath = Join-Path $dir "status.txt"
    if (Test-Path $stPath) {
        $stContent = [System.IO.File]::ReadAllText($stPath).Trim()
        if ($stContent -match '^RUNNING\b') {
            [System.IO.File]::WriteAllText($stPath, "FAIL STALE_RUNNING_AFTER_EXIT`n")
        }
    }
}

$diffArgs = @($ParityDiffPy, "diff", $LegacyCapDir, $ModernCapDir, $ReportPath)
if (Test-Path $Allowlist) {
    $diffArgs += @("--allow", $Allowlist)
}

& $PythonExe @diffArgs
$diffExit = $LASTEXITCODE
Write-Host "Parity report written to: $ReportPath"
exit $diffExit
