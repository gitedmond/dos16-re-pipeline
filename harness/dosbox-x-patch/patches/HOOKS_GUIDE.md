# DOSBox-X Patch Hook Integration Guide

This folder contains the Layer 1 automation patch for DOSBox-X:
- `include/iw_automation.h`
- `src/misc/iw_automation.cpp`
- `Apply-DosboxPatch.ps1` (automated patch + MSBuild script for Windows)

## Exact Hook Sites

### 1. `src/hardware/keyboard.cpp`
Ensure `KEYBOARD_BufferUsed` is visible with external linkage:
```cpp
size_t KEYBOARD_BufferUsed(void) {
    return keyb.bufused;
}
```
(In newer DOSBox-X trees this function already exists; if it is missing or `static`, add or expose it.)

### 2. `src/ints/bios.cpp` (Machine boot / reset)
Near the top includes:
```cpp
#include "iw_automation.h"
```
Inside `BIOS_OnReset(Section *sec)` (or `BIOS_Init` reset callback):
```cpp
AUTOMATION_OnReset();
```

### 3. `src/ints/bios_keyboard.cpp` (INT 16h empty poll)
Near the top includes:
```cpp
#include "iw_automation.h"
```
Inside `INT16_Handler(void)`:
- In `case 0x00:` / `case 0x10:` (blocking read): when `BIOS_GetKeyFromBuffer(...)` returns false (empty buffer), call `AUTOMATION_NoteKbdPollEmpty();`.
- In `case 0x01:` / `case 0x11:` (non-blocking check): when `BIOS_CheckKeyBuffer(...)` returns false (ZF=1, empty buffer), call `AUTOMATION_NoteKbdPollEmpty();`.

### 4. `src/dos/dos.cpp` (INT 21h dispatcher)
Near the top includes:
```cpp
#include "iw_automation.h"
```
At the top of `DOS_21Handler(void)`:
```cpp
AUTOMATION_NoteInt21();
```

### 5. `vs/dosbox-x.vcxproj`
Add to the `<ItemGroup>` containing `<ClCompile>` entries:
```xml
<ClCompile Include="..\src\misc\iw_automation.cpp" />
```
And to the `<ItemGroup>` containing `<ClInclude>` entries:
```xml
<ClInclude Include="..\include\iw_automation.h" />
```

## Build Command (Visual Studio / MSBuild)

Build into a dedicated output directory so any stock `dosbox-x.exe` is untouched:
```powershell
msbuild vs\dosbox-x.vcxproj /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v145 /p:OutDir=C:\Tools\DOSBox-X-iw\bin\x64\Release\
```
If your machine has a different toolset (for example `v143`), pass `-Toolset v143` to `Apply-DosboxPatch.ps1`.
