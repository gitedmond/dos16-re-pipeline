param(
    [Parameter(Mandatory = $true)]
    [string]$DosboxSourceDir,

    [string]$OutRoot = "C:\Tools\DOSBox-X-iw",
    [string]$Toolset = "v145",
    [string]$Configuration = "Release",
    [string]$Platform = "x64",
    [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$PatchRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcHeader = Join-Path $PatchRoot "include\iw_automation.h"
$SrcCpp = Join-Path $PatchRoot "src\misc\iw_automation.cpp"

if (-not (Test-Path $DosboxSourceDir)) {
    throw "DOSBox-X source directory not found: $DosboxSourceDir"
}

$Vcxproj = Join-Path $DosboxSourceDir "vs\dosbox-x.vcxproj"
if (-not (Test-Path $Vcxproj)) {
    throw "Visual Studio project not found: $Vcxproj"
}

Copy-Item -Force $SrcHeader (Join-Path $DosboxSourceDir "include\iw_automation.h")
Copy-Item -Force $SrcCpp (Join-Path $DosboxSourceDir "src\misc\iw_automation.cpp")
Write-Host "Copied iw_automation.h and iw_automation.cpp into $DosboxSourceDir"

function Ensure-Include {
    param([string]$FilePath, [string]$IncludeLine)
    $raw = [System.IO.File]::ReadAllText($FilePath)
    if ($raw.IndexOf($IncludeLine, [System.StringComparison]::Ordinal) -lt 0) {
        $raw = $IncludeLine + "`r`n" + $raw
        [System.IO.File]::WriteAllText($FilePath, $raw)
        Write-Host "Added $IncludeLine to $FilePath"
    }
}

# 1. src/dos/dos.cpp -> AUTOMATION_NoteInt21()
$DosCpp = Join-Path $DosboxSourceDir "src\dos\dos.cpp"
if (Test-Path $DosCpp) {
    Ensure-Include -FilePath $DosCpp -IncludeLine '#include "iw_automation.h"'
    $raw = [System.IO.File]::ReadAllText($DosCpp)
    if ($raw.IndexOf("AUTOMATION_NoteInt21", [System.StringComparison]::Ordinal) -lt 0) {
        $pattern = '(static\s+Bitu\s+DOS_21Handler\s*\(\s*void\s*\)\s*\{)'
        if ($raw -match $pattern) {
            $raw = [regex]::Replace($raw, $pattern, ('$1' + "`r`n    AUTOMATION_NoteInt21();"), 1)
            [System.IO.File]::WriteAllText($DosCpp, $raw)
            Write-Host "Hooked AUTOMATION_NoteInt21() in $DosCpp"
        } else {
            Write-Warning "Could not auto-locate DOS_21Handler in $DosCpp. Apply manually per HOOKS_GUIDE.md."
        }
    }
}

# 2. src/ints/bios.cpp -> AUTOMATION_OnReset()
$BiosCpp = Join-Path $DosboxSourceDir "src\ints\bios.cpp"
if (Test-Path $BiosCpp) {
    Ensure-Include -FilePath $BiosCpp -IncludeLine '#include "iw_automation.h"'
    $raw = [System.IO.File]::ReadAllText($BiosCpp)
    if ($raw.IndexOf("AUTOMATION_OnReset", [System.StringComparison]::Ordinal) -lt 0) {
        $pattern = '(void\s+BIOS_OnReset\s*\([^\)]*\)\s*\{)'
        if ($raw -match $pattern) {
            $raw = [regex]::Replace($raw, $pattern, ('$1' + "`r`n    AUTOMATION_OnReset();"), 1)
            [System.IO.File]::WriteAllText($BiosCpp, $raw)
            Write-Host "Hooked AUTOMATION_OnReset() in $BiosCpp"
        } else {
            Write-Warning "Could not auto-locate BIOS_OnReset in $BiosCpp. Apply manually per HOOKS_GUIDE.md."
        }
    }
}

# 3. src/ints/bios_keyboard.cpp -> AUTOMATION_NoteKbdPollEmpty()
$KbdBiosCpp = Join-Path $DosboxSourceDir "src\ints\bios_keyboard.cpp"
if (Test-Path $KbdBiosCpp) {
    Ensure-Include -FilePath $KbdBiosCpp -IncludeLine '#include "iw_automation.h"'
    $raw = [System.IO.File]::ReadAllText($KbdBiosCpp)
    if ($raw.IndexOf("AUTOMATION_NoteKbdPollEmpty", [System.StringComparison]::Ordinal) -lt 0) {
        $pattern = '(CALLBACK_SZF\s*\(\s*true\s*\)\s*;)'
        if ($raw -match $pattern) {
            $raw = [regex]::Replace($raw, $pattern, ('AUTOMATION_NoteKbdPollEmpty(); ' + '$1'))
            [System.IO.File]::WriteAllText($KbdBiosCpp, $raw)
            Write-Host "Hooked AUTOMATION_NoteKbdPollEmpty() on empty-poll paths in $KbdBiosCpp"
        } else {
            Write-Warning "Could not auto-locate empty-poll paths in $KbdBiosCpp. Apply manually per HOOKS_GUIDE.md."
        }
    }
}

# 4. src/hardware/keyboard.cpp -> KEYBOARD_BufferUsed()
$KbdCpp = Join-Path $DosboxSourceDir "src\hardware\keyboard.cpp"
if (Test-Path $KbdCpp) {
    $raw = [System.IO.File]::ReadAllText($KbdCpp)
    if ($raw.IndexOf("KEYBOARD_BufferUsed", [System.StringComparison]::Ordinal) -lt 0) {
        $append = "`r`nsize_t KEYBOARD_BufferUsed(void) { return keyb.bufused; }`r`n"
        [System.IO.File]::WriteAllText($KbdCpp, $raw + $append)
        Write-Host "Added KEYBOARD_BufferUsed() to $KbdCpp"
    }
}

# 5. vs/dosbox-x.vcxproj -> register iw_automation.cpp and iw_automation.h
$projRaw = [System.IO.File]::ReadAllText($Vcxproj)
$modified = $false
if ($projRaw.IndexOf("iw_automation.cpp", [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
    $projRaw = $projRaw -replace '(<ClCompile\s+Include="\.\.\\src\\misc\\messages\.cpp"\s*/>)', ('$1' + "`r`n    <ClCompile Include=`"..\src\misc\iw_automation.cpp`" />")
    $modified = $true
}
if ($projRaw.IndexOf("iw_automation.h", [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
    $projRaw = $projRaw -replace '(<ClInclude\s+Include="\.\.\\include\\dosbox\.h"\s*/>)', ('$1' + "`r`n    <ClInclude Include=`"..\include\iw_automation.h`" />")
    $modified = $true
}
if ($modified) {
    [System.IO.File]::WriteAllText($Vcxproj, $projRaw)
    Write-Host "Updated $Vcxproj with iw_automation sources."
}

if ($SkipBuild) {
    Write-Host "Patch applied. Skipping MSBuild (-SkipBuild specified)."
    exit 0
}

$OutDir = Join-Path $OutRoot ("bin\" + $Platform + "\" + $Configuration + "\")
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}

$msbuildCmd = Get-Command msbuild.exe -ErrorAction SilentlyContinue
if (-not $msbuildCmd) {
    throw "msbuild.exe not found on PATH. Run from a Visual Studio Developer PowerShell prompt."
}

$argsList = @(
    $Vcxproj,
    "/m",
    "/p:Configuration=$Configuration",
    "/p:Platform=$Platform",
    "/p:PlatformToolset=$Toolset",
    "/p:OutDir=$OutDir"
)
Write-Host "Running: msbuild.exe $($argsList -join ' ')"
& $msbuildCmd.Source @argsList
if ($LASTEXITCODE -ne 0) {
    throw "MSBuild failed with exit code $LASTEXITCODE"
}

$ExePath = Join-Path $OutDir "dosbox-x.exe"
Write-Host "Patched DOSBox-X built successfully: $ExePath"
