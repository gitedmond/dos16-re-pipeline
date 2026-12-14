# Real-World 16-Bit DOS Validation Results

To verify `dos16re` against real compiler output (not only synthetic test fixtures), we run the full static pipeline, 100% function decompilation, `gcc -std=c99` compilation check, Ghidra export, coverage metrics, and clean-room spec pack export against four pinned open-source **FreeDOS** 16-bit DOS releases downloaded directly from GitHub.

No third-party binaries are committed to this repository; anyone can reproduce these exact numbers locally with:

```bash
python3 scripts/run_real_world_eval.py
```

## Pinned Real-World Targets

| Target | Upstream Release | Binary | Size | Packer |
| :--- | :--- | :--- | ---: | :--- |
| `freedos_fdisk` | `FDOS/fdisk` `v1.4.4` (GPL-2.0) | `BIN/FDISK.EXE` | 39,862 B | UPX (detected) |
| `freedos_format` | `FDOS/format` `v0.92a` (GPL-2.0) | `FORMAT/BIN/format.exe` | 98,577 B | UPX (detected) |
| `freedos_xcopy` | `FDOS/xcopy` `v1.9a` (GPL-2.0) | `xcopy/BIN/xcopy.exe` | 22,867 B | UPX (detected) |
| `freedos_freecom` | `FDOS/freecom` `com086` (GPL-2.0) | `BIN/COMMAND.COM` | 87,772 B | None (unpacked MZ) |

## Scorecard (Full Mode vs. Pure-Python `--no-emu` Mode)

All 8 runs (4 binaries x 2 modes) achieved **0 decompiler crashes** across **1,799 decompiled functions** and **8/8 clean `gcc -std=c99 -c` compiles**:

| Binary | Mode | Decoded Insns | Decode % | XREFs | Functions | Decompiled OK | Errors | `gcc -std=c99` | Time |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: |
| `FDISK.EXE` | `full` (Capstone) | 18,765 | 98.67% | 4,994 | 80 | 80 | 0 | PASS | 8.29s |
| `FDISK.EXE` | `no-emu` (`disasm16.py`) | 19,275 | 95.25% | 3,955 | 86 | 86 | 0 | PASS | 6.83s |
| `format.exe` | `full` (Capstone) | 20,067 | 98.85% | 5,263 | 66 | 66 | 0 | PASS | 7.71s |
| `format.exe` | `no-emu` (`disasm16.py`) | 20,720 | 94.82% | 4,084 | 73 | 73 | 0 | PASS | 5.60s |
| `xcopy.exe` | `full` (Capstone) | 10,711 | 98.82% | 2,841 | 33 | 33 | 0 | PASS | 3.35s |
| `xcopy.exe` | `no-emu` (`disasm16.py`) | 11,032 | 94.91% | 2,277 | 37 | 37 | 0 | PASS | 2.89s |
| `COMMAND.COM` | `full` (Capstone) | 26,494 | 99.90% | 9,443 | 710 | 710 | 0 | PASS | 42.61s |
| `COMMAND.COM` | `no-emu` (`disasm16.py`) | 26,581 | 99.50% | 9,124 | 710 | 710 | 0 | PASS | 25.30s |

## Real-World Edge Cases Uncovered and Fixed

Running `dos16re` against real FreeDOS binaries uncovered five concrete issues that synthetic fixtures did not trigger. Every fix is now covered by offline regression tests in [`tests/test_real_world_hardening.py`](../tests/test_real_world_hardening.py):

1. **Irreducible CFG `goto` labels (`src/dos16re/decompile/structuring.py`, `emitter.py`)**: Real compiler CFGs in `format.exe` and `COMMAND.COM` emitted `goto L_XXXXXXXX;` statements whose target blocks had no emitted `LabelNode`, or labels at the end of a compound statement. Added provisional block labels with `_ensure_goto_labels` (pruning unreferenced labels, deduplicating, and guaranteeing every `GotoNode` has a valid `L_XXXXXXXX: ;` C99 label).
2. **Extended memory operands and negative hex immediates (`src/dos16re/decompile/lifter.py`)**: Capstone operands such as `tbyte ptr [si + 3]`, `byte ptr gs:[0xfd7b]`, `st(0)`, and negative hex immediates (`-0xa`) previously fell through to `Var(op_l)`, emitting invalid C declarations. Expanded `_MEM_RE`, fixed `_try_int` for signed hex literals, and added strict C identifier validation on all lifted `Var` and `Assign` targets.
3. **Colliding runtime-helper function names (`src/dos16re/abi/pascal.py`)**: Multiple functions matching a heuristic runtime signature (such as `PAS_LSTR_EQ`) received the same C symbol name, causing `gcc` conflicting-type errors. `discover_and_analyze_functions` now guarantees globally unique C function names.
4. **Call-site arity matching (`src/dos16re/decompile/lifter.py`)**: When arguments were pushed in an earlier basic block or across a branch, `_pop_pascal_call_args` emitted fewer arguments than the callee's C prototype. Call argument lists are now normalized to the callee's C signature arity.
5. **Implausible `ret N` immediates on packed binaries (`src/dos16re/abi/pascal.py`)**: UPX-compressed bytes in `FDISK.EXE` decoded as `ret 0xFE00`, causing `_analyze_function_abi` to synthesize 32,000+ fake parameters and a 10 MB C file. Bounded `ret`/`retf` stack cleanup immediates to even values `<= 64` bytes.
6. **Pure-Python `disasm16.py` opcode coverage (`src/dos16re/disasm16.py`)**: Added missing standard 8086/186 opcodes (`scasb`/`scasw`, `lodsb`/`lodsw`, `pusha`/`popa`, `pushf`/`popf`, `ins`/`outs`, `clc`/`stc`/`cli`/`sti`/`cmc`, `int3`, `in`/`out`, `loopne`/`loope`/`jcxz`, `xchg r/m`, `pop r/m16`, and `fs:`/`gs:` prefixes). Pure-Python `--no-emu` decode coverage on unpacked `COMMAND.COM` rose from **97.73% to 99.50%** (matching Capstone's 710 discovered functions) and from **~82% to ~95%** on the UPX-packed binaries.

## Sample Decompiled Output from `FDOS/freecom` (`COMMAND.COM`)

```c
/* Function: sub_25BA | Provenance: (resident, 1000:25BA) | Flat: 0x000125BA
 * ABI: pascal (near, stack_cleanup=2B, nested=False)
 */
int16_t sub_25BA(int16_t arg_1) {
    int16_t ax = 0;
    int16_t bx = 0;
    int16_t cx = 0;
    int16_t dx = 0;
    int16_t si = 0;
    si = dx;
    dx = bx;
    bx = cx;
    if ((si == 0x53)) {
        si = 1;
        cx = 0x102E;
        sub_8CFE();
    } else {
        if ((si == 0x4C)) {
            cx = 0x206;
            ax = sub_8D53();
        } else {
            ax = sub_8D47();
            ax = 1;
        }
    }
    return ax;
}
```

---

## Head-to-Head: Stock Ghidra 11.2.1 vs. `dos16re` (Ghidra Blind Spots)

While Ghidra handles plain unpacked 16-bit MZ binaries well, it struggles on two classic 16-bit DOS patterns: **Borland VROOMM `FBOV` overlays** ([NationalSecurityAgency/ghidra#5543](https://github.com/NationalSecurityAgency/ghidra/issues/5543)) and **Microsoft `INT 34h-3Dh` x87 floating-point emulator binaries**.

Reproduce locally (requires `GHIDRA_HOME` pointing to Ghidra 11.2.1+):

```bash
GHIDRA_HOME=/path/to/ghidra_11.2.1_PUBLIC python3 scripts/run_ghidra_vs_dos16re.py
```

### 1. Borland VROOMM `FBOV` Overlaid Executable: `nomad.exe` (425 KB, from Ghidra Issue #5543)

| Metric | Stock Ghidra 11.2.1 | `dos16re` | `dos16re export-ghidra` -> Ghidra 11.2.1 |
| :--- | ---: | ---: | ---: |
| Loader behavior | Drops `0x29390` extra bytes at `0x3e9c0` | Parses `FBOV` + `_SEGTABLE_` | Imports all solved overlays into Ghidra |
| Borland overlays loaded | **0** | **79** (`ovr075`..`ovr153`) | **79** `OVERLAY` blocks (+ resident) |
| Overlay code recovered | **0 B** | **158,533 B** | **158,533 B** |
| VROOMM `INT 3Fh` thunks resolved | **0** (66 raw `INT 0x3F` traps) | **784** | **2,199** Ghidra memory references |
| Overlay functions recovered | **0** | **870** | **1,618** total labels |
| Total functions recovered | 550 | **1,477** (0 decompile errors) | 1,618 symbols |
| Wall time | 154.15s | 81.67s | 22.19s (import) |

### 2. Microsoft `INT 34h-3Dh` x87 Emulator Executable: `QB.EXE` (278 KB, QuickBASIC 4.5)

| Metric | Stock Ghidra 11.2.1 | `dos16re` |
| :--- | ---: | ---: |
| `INT 34h-3Dh` ops lifted to native x87 FPU | **0** (73 raw `INT 0x34`..`0x3D` traps) | **456** lifted directly to x87 (`fld`/`fadd`/`fmul`/`fstp`/`fwait`) |
| Functions recovered | 2,099 | 1,913 (0 decompile errors) |
| Wall time | 279.65s | 98.34s |

