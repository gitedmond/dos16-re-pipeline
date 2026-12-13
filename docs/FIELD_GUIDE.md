# `dos16re` Real-World Field Guide

This guide documents how to reverse-engineer real 16-bit MS-DOS **Pocket Soft `.RTLink` + 1988 Microsoft Pascal** business applications using live **DOSBox-X** dumps and `dos16re` (including pure-Python `--no-emu` mode on locked-down workstations).

---

## 1. Real-World Binary Shapes & How `dos16re` Handles Them

### Shape A: Packed Root + Far `.RTLink` Thunk Table Outside Program `CS`
- **Field signature:** The `.EXE` root is packed (0 relocations or odd relocation table, Shannon entropy `>= 6.0`, no known packer magic string) with raw overlays appended after the MZ image. At runtime, the unpacked `E8/EA/idx16` (10-byte) or `E8/EA/idx8` (9-byte) thunk table of 100+ entries lives far outside the program's entry `CS` (e.g., 116-entry table at linear `0x48AB7` when `CS = 0x0D15`, or 107-entry table at linear `0x3C181`).
- **Commands that handle it:**
  - `dos16re --no-emu inspect <app.exe>` — detects the packed root via entropy + relocation structure, explains why `ms_pascal_pcode` was rejected even if `"Illegal Pcode"` appears in the RTL error table, and prints `"take a dump after the first overlay loads"`.
  - `dos16re --no-emu build-manifest` / `dos16re --no-emu map-overlays` — scans the **entire 1 MB dump** (not just `CS`) for every packed `E8/EA/idx` table, reports each candidate table with its linear address, segment:offset, and entry count, and resolves far calls across segments.

### Shape B: Resident Overlays at Non-Obvious Runtime Segments (e.g., `560F`, `3E6F`, `4668`)
- **Field signature:** RTLink dynamically allocates overlay frames wherever conventional memory is free. Overlays 1, 2, and 12 may land at `3E6F` (~95% byte match), `4668` (100% match), and `560F` (~92% match due to load-time relocation fixups and runtime-patched x87 `INT 34h-3Dh` -> `9B D8..DF` opcodes).
- **Commands that handle it:**
  - `dos16re --no-emu map-overlays --exe app.exe --dump dump1.bin:cs=0E00,ds=2200,ss=7200,id=dump1 --out-md overlays.md --json` — scans the **entire 1 MB dump at paragraph alignment** for every overlay using 4-byte non-x87/non-reloc anchors, masks relocation fixups & x87 patches, selects the best match `>= 85%`, and reports both the match score and the runner-up for every overlay (including unmatched ones).
  - `--overlay-seg 560F` — seeds a segment with a relaxed `70%` match threshold (useful for heavily relocated/patched overlays). Use `--overlay-seg 560F=12` to hard-pin overlay 12 to segment `0x560F`.
  - **Universal `SEG:OFF` addressing:** Once resident, any address like `560F:038C` works directly in `reachable`, `decompile`, `xrefs --to`, `who-writes`, `strings --func`, `gate`, `watch-run`, and `report`.

### Shape C: Raw Unreferenced Overlays After the Last Thunked Overlay (e.g., `FORM I/J`)
- **Field signature:** Some code blocks (such as contiguous form handlers stored after the last thunk-referenced overlay) are never entered in the thunk table — they are reached only via direct far calls from another overlay or through stored far function pointers, and have no `RTLO` container header.
- **Commands that handle it:**
  - `dos16re --no-emu map-overlays` and `build-manifest` run **dump-diff** (`discovery_method = "dump_diff"`) and **raw prologue/`retf` boundary scanning** (`discovery_method = "raw_scan"`) across all uncovered file regions, automatically modeling those overlays and linking incoming far calls into the call graph.
  - 1-target overlays that would otherwise tie across many prologues are ranked by prologue/epilogue validity, outgoing thunk-call agreement, monotone layout order, and dump ground-truth matching, with a reported confidence score.

### Shape D: Indirect Register-Relative Field Writes (`mov [di+20h], cl` at `4F18:7BED`)
- **Field signature:** UI flags and rating record fields (e.g., `DS:3B58`) are written through pointer registers (`[di+20h]`, `[si+disp]`, `[bx+disp]`), and the overlay's runtime executing segment (`4F18`) differs from the thunk/flatten-time segment (`5729`).
- **Commands that handle it:**
  - `dos16re --no-emu who-writes manifest.json DS:3B58 --top 20` — resolves static `DI`/`SI`/`BX` writes via intra- and inter-procedural constant propagation (`static_const_prop_indirect`), ranks/groups/caps remaining unresolved candidates, and prints the **trace's executing runtime segment** (`4F18:7BED`) whenever a trace is attached.
  - `dos16re --no-emu trace-field manifest.json DS:3B58 --width 1 --dosbox-log dosbox_watch.log --dump-id dump1` — one-command workflow combining DOSBox-X log import with clearly separated trace-confirmed and static-confirmed writers & readers.

---

## 2. Exact DOSBox-X Capture Steps

### Step 1: Capture a 1 MB Linear Memory Dump After the First Overlay Loads
1. Launch the target DOS app in **DOSBox-X** built with the heavy debugger (`Alt+Pause` opens the debugger).
2. Let the packed root finish unpacking and navigate to the screen/workflow you want to inspect (so the target overlay is resident in RAM).
3. Press `Alt+Pause` to break into the debugger and record `CS`, `DS`, and `SS` from the register pane.
4. Capture the full 1 MB real-mode memory image:
   ```text
   MEMDUMPBIN 0000:0000 100000
   ```
   DOSBox-X writes `MEMDUMP.BIN` (1,048,576 bytes). Rename it (e.g. `dump1_gl_screen.bin`).
5. Repeat on a second screen/flow (`dump2_rating_screen.bin`) to capture different resident overlays.

### Step 2: Capture a DOSBox-X Memory-Write Watch Log for a Specific Field (`DS:3B58`)
1. In the DOSBox-X debugger, set a memory-change breakpoint on the field (replace `2200` with your live `DS` segment):
   ```text
   BPM 2200:3B58
   ```
2. Resume execution (`F5`) and trigger the UI action or rating calculation.
3. When DOSBox-X breaks on the write (e.g. `4F18:7BED  mov byte [di+20],cl`), log the hit or run `LOGL` / copy the debugger trace lines into `dosbox_watch.log`:
   ```text
   4F18:7BED  mov byte [di+20],cl   DS:3B58=01  W  DI=3B38 DS=2200 ES=2200 SS=7200
   ```
4. Feed the log straight into `dos16re`:
   ```powershell
   # 1. Inspect the overlay map across your dumps (JSON + auditable Markdown)
   dos16re --no-emu map-overlays `
     --exe CXXISAI4.EXE `
     --dump dump1_gl_screen.bin:cs=0E00,ds=2200,ss=7200,id=dump1 `
     --dump dump2_rating_screen.bin:cs=0E00,ds=2200,ss=7200,id=dump2 `
     --out-md out/overlay_map.md --json

   # 2. Build the reusable manifest.json
   dos16re --no-emu build-manifest `
     --exe CXXISAI4.EXE `
     --dump dump1_gl_screen.bin:cs=0E00,ds=2200,ss=7200,id=dump1 `
     --dump dump2_rating_screen.bin:cs=0E00,ds=2200,ss=7200,id=dump2 `
     --out work_manifest

   # 3. Trace writers & readers of DS:3B58 directly from the DOSBox-X watch log
   dos16re --no-emu trace-field work_manifest/manifest.json DS:3B58 `
     --width 1 --dosbox-log dosbox_watch.log --dump-id dump1 --json

   # 4. Query any resident overlay function directly by SEG:OFF
   dos16re --no-emu reachable work_manifest/manifest.json 560F:038C --json
   dos16re --no-emu decompile work_manifest/manifest.json --func 560F:038C
   ```

---

## 3. Command Quick-Reference by Task

| Question / Task | Command | Works in `--no-emu`? |
| :--- | :--- | :---: |
| Detect packed root / target family & why others were rejected | `dos16re inspect <app.exe> --json` | Yes |
| Map every overlay (thunk, dump-diff, raw) across 0+ dumps | `dos16re map-overlays --exe <app.exe> --dump ... --out-md map.md` | Yes |
| Build `manifest.json` from 1+ raw 1 MB DOSBox-X dumps | `dos16re build-manifest --exe <app.exe> --dump ... --out dir` | Yes |
| Find writers & readers of `DS:off` (+ width) with DOSBox-X log | `dos16re trace-field <manifest> DS:3B58 --width 2 --dosbox-log watch.log` | Yes |
| Check reachability (incl. thunk callers, indirects, dead code) | `dos16re reachable <manifest> 560F:038C` | Yes |
| Explain branch guards on a popup / call site in data terms | `dos16re gate <manifest> <func_or_seg:off>` | Yes |
| List UI strings and display sites (filterable by `SEG:OFF`) | `dos16re strings <manifest> --show-sites --func 560F:038C` | Yes |
| Decompile a resident overlay function into C or Pascal | `dos16re decompile <manifest> --func 560F:038C` | Yes |
| Run a rating function live & log field-named reads/writes + `INT 75h` traps | `dos16re watch-run <manifest> <func> --mem 0x01C0=f64:12.5` | No (Unicorn) |
| Verify business parity against real-app I/O captures | `dos16re verify <manifest> --mode external-oracle --oracle-cases ... --harness ...` | Yes |

---

## 4. Known Limits (Honest Assessment)

- **Overlays never resident in any captured dump:** Unreferenced raw overlays discovered by `raw_scan` (no thunk entry and not resident in any supplied dump) receive a synthetic fallback runtime segment until a dump containing them is supplied or `--overlay-seg` is passed.
- **Dynamic indirect calls (`call [bx]`, jump tables):** `reachable` flags stored far-pointer targets as `"reachable only indirectly (unresolved)"` and lists unresolved indirect-call sites on `"dead"` verdicts, rather than guessing targets statically. Capture a trace or watch-run to confirm concrete targets.
- **Complex pointer arithmetic in `who-writes`:** Static constant propagation tracks linear intra- and inter-procedural `DI`/`SI`/`BX` flows (`mov`, `add`, `sub`, `inc`, `dec`, `lea`, `push imm16` params). Heap-allocated or loop-computed struct pointers still require a DOSBox-X watch log (`trace-field --dosbox-log`).
- **Compiler jump-table `switch` structuring:** Compare-chain cascades structure cleanly; indirect jump-table `switch` blocks remain planned.
- **Unpacking unknown custom packers:** `dos16re` intentionally refuses to guess-unpack unknown packers — always capture a live DOSBox-X dump after the first overlay loads.
