# `dos16re` — 16-Bit DOS + RTLink Overlay + 1988 MS Pascal RE & Decompilation Pipeline

A lightweight, Python-first reverse-engineering, de-segmentation, and differential-verified decompilation pipeline built specifically for **16-bit real-mode DOS executables** linked with **RTLink / `INT 3Fh` dynamic overlays** and compiled with **1988 Microsoft Pascal 4.0** (plus shared MSC startup code).

General-purpose tools like Ghidra and Reko struggle on these binaries because multiple overlays share the exact same 16-bit runtime segment (`0x3000:0000`), cross-overlay calls route through a thunk table, indirect data writes (`[di+20h]`) hide behind dynamic register state, and MS Pascal uses callee-cleanup calling conventions, nested procedure static links, length-prefixed `LSTRING`s, and software `REAL` math helpers.

`dos16re` solves this by **flattening overlapping RTLink overlays into a non-overlapping 32-bit virtual address space**, resolving thunks into direct call edges, recognizing 1988 MS Pascal ABI & runtime routines, enriching static analysis with dynamic execution traces (from either the built-in Unicorn 16-bit emulator or DOSBox-X), lifting to structured C/Pascal-like code, and **differentially verifying emitted C against executed 16-bit x86 machine code**.

---

## Architecture

```mermaid
flowchart LR
    A["16-bit DOS .EXE / .OVL\n(or DOSBox-X Live Dump JSON)"] --> B["1. Ingest & Unpack\nMZ Header + Relocs + Unpacker Hook"]
    B --> C["2. RTLink Flattener\nNon-overlapping 32-bit Map\nThunk Resolver + XREFs"]
    C --> D["3. MS Pascal ABI & Sigs\nRETF N Params/Locals\nNested Static Links\nREAL4/8 & LSTRING Helpers"]
    T["Dynamic Execution Traces\n(Built-in Unicorn 16-bit Oracle\nor DOSBox-X fptrace JSON)"] --> E["4. Hybrid Trace Enrichment\nResolves DS/ES & Indirect\n[di+20h]/[si+xx] Struct Fields"]
    D --> E
    E --> F["5. Lifter, Optimizer &\nCFG Structurer\nif/else, while, switch"]
    F --> G["Readable C / Pascal Code\n+ Provenance & XREFs"]
    F --> H["Optional Ghidra Bundle\nghidra_bundle.json +\nimport_dos16re_to_ghidra.py"]
    G --> I["6. Differential Verifier\nEmitted C vs. Unicorn 16-bit\nReal-Mode Execution"]
```

### Flattened Address Layout
Because every 16-bit x86 segment is at most 64 KiB (`0x10000`), each region receives a deterministic 64 KiB-aligned base so the low 16 bits always match the original 16-bit offset:

| Region | Flat Base | Runtime 16-bit Segment | Purpose |
| :--- | :--- | :--- | :--- |
| `resident` | `0x00010000` | `0x1000` (load seg) | Resident code, RTLink thunk table, MS Pascal runtime helpers |
| `data` | `0x00020000` | `0x2000` (DS) | Globals, `LSTRING`s, runtime structs (e.g. `PolicyRec`) |
| `ovl1` | `0x00110000` | `0x3000` (pool 0) | Overlay 1 (collides with `ovl2`/`ovl3` at runtime) |
| `ovl2` | `0x00120000` | `0x3000` (pool 0) | Overlay 2 (collides with `ovl1`/`ovl3` at runtime) |
| `ovl3` | `0x00130000` | `0x3000` (pool 0) | Overlay 3 (collides with `ovl1`/`ovl2` at runtime) |

---

## Quickstart (Windows PowerShell)

```powershell
# 1. Create and activate local virtual environment
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\pip.exe install --no-deps -e .

# 2. Run the full test suite (includes 12-function differential verification)
.\.venv\Scripts\pytest.exe -v

# 3. (Optional) Rebuild the 16-bit DOS + RTLink + MS Pascal test corpus
.\.venv\Scripts\python.exe -m fixtures.build_corpus
```

---

## CLI Usage Examples

All stages are exposed through the `dos16re` CLI:

### 1. Inspect a Packed DOS `.EXE` or Live Dump Manifest
```powershell
.\.venv\Scripts\dos16re.exe inspect fixtures\generated\legacy_rating_packed.exe
.\.venv\Scripts\dos16re.exe inspect fixtures\generated\live_dump\manifest.json --json
```

### 2. Flatten Overlapping RTLink Overlays & Resolve Thunks
```powershell
.\.venv\Scripts\dos16re.exe flatten fixtures\generated\legacy_rating.exe --out out\flat
```
Writes `flattened_map.json` plus `resident.bin`, `data.bin`, `ovl1.bin`, `ovl2.bin`, `ovl3.bin`.

### 3. Query Cross-References, Pascal `LSTRING`s, and Trace-Resolved Indirects
```powershell
# Find Pascal length-prefixed string XREFs
.\.venv\Scripts\dos16re.exe xrefs fixtures\generated\live_dump\manifest.json --string "TX"

# Find all callers (including RTLink thunk calls) to a function
.\.venv\Scripts\dos16re.exe xrefs fixtures\generated\live_dump\manifest.json --to ovl1_calc_base_rate

# Inspect remaining unresolved indirect memory accesses
.\.venv\Scripts\dos16re.exe xrefs fixtures\generated\live_dump\manifest.json --unresolved
```

### 4. Decompile into Readable C-Like (or Pascal-Like) Code
```powershell
# Single function with trace-enriched indirect struct annotations
.\.venv\Scripts\dos16re.exe decompile fixtures\generated\live_dump\manifest.json --func ovl2_check_exp_rating_flag

# Single overlay in Pascal-like syntax
.\.venv\Scripts\dos16re.exe decompile fixtures\generated\legacy_rating.exe --overlay 1 --style pascal

# Batch-decompile every region to out\decompiled\*.c
.\.venv\Scripts\dos16re.exe decompile fixtures\generated\live_dump\manifest.json --out out\decompiled
```

Example emitted C output for `ovl2_check_exp_rating_flag`:
```c
/* Function: ovl2_check_exp_rating_flag | Provenance: (ovl2, 3000:002C) | Flat: 0x0012002C
 * ABI: pascal (far, stack_cleanup=4B, nested=False)
 * Observed DS: 0x2000
 * XREFs in: 0x000100CD(thunk_call)
 * Trace-resolved indirect: ds:[di+4] -> PolicyRec.territory_code (@ data+0x0104)
 * Trace-resolved indirect: ds:[di+32] -> PolicyRec.exp_rating_flag (@ data+0x0120)
 */
int16_t ovl2_check_exp_rating_flag(int16_t arg_1, int16_t arg_2) {
    int16_t ax = 0;
    int16_t cx = 0;
    int16_t di = 0;
    int16_t dx = 0;
    ax = arg_1;
    if ((ax == 1)) {
        cx = arg_2;
        if (((int16_t)(cx) < (int16_t)(0x1388))) {
            dx = mem_i16((di + 4));
            if (((int16_t)(dx) <= (int16_t)(0))) {
            } else {
                mem_write_u8((di + 0x20), 1);  /* trace: PolicyRec.exp_rating_flag @ data+0x0120 */
                ax = 1;
                return ax;
            }
        }
    }
    mem_write_u8((di + 0x20), 0);
    ax = 0;
    return ax;
}
```

### 5. Run Differential Verification (Emitted C vs. Real 16-Bit x86 Execution)
```powershell
.\.venv\Scripts\dos16re.exe verify fixtures\generated\live_dump\manifest.json --cases 8
```

### 6. Export a Lightweight Ghidra Import Bundle (No Local Ghidra Required)
```powershell
.\.venv\Scripts\dos16re.exe export-ghidra fixtures\generated\live_dump\manifest.json --out out\ghidra
```
Produces `ghidra_bundle.json`, flattened `.bin` blocks, and `import_dos16re_to_ghidra.py` ready to run inside Ghidra's Script Manager on another machine.

---

## Bringing Your Real DOS Binary / DOSBox-X Dump

When transferring this repository to another machine with a real packed 16-bit DOS + RTLink + 1988 MS Pascal application, you have **two integration paths**:

### Option A: Live DOSBox-X Memory Dump + Trace Import (Recommended for Packed / Custom RTLink Apps)
If your target uses an uncommon DOS packer or custom RTLink revision and you already have a patched DOSBox-X memory dumper / trace logger (e.g. `fptrace.py` / `guard.py`):

1. Dump the unpacked resident segment (`resident.bin`), data segment (`data.bin`), and each RTLink overlay block (`ovl1.bin`, `ovl2.bin`, ...) into a folder.
2. Create a `manifest.json` describing the segments, overlay table, and optional known struct offsets (see `fixtures/generated/live_dump/manifest.json` for a complete working example):
   ```json
   {
     "schema_version": 1,
     "source_name": "LEGACY.EXE",
     "load_segment": "0x1000",
     "data_segment": "0x2000",
     "entry_point": {"segment": "0x1000", "offset": "0x0000"},
     "resident_bin": "resident.bin",
     "data_bin": "data.bin",
     "overlays": [
       {"overlay_id": 1, "name": "ovl_rating", "pool_id": 0, "runtime_segment": "0x3000", "bin": "ovl1.bin"}
     ],
     "thunks": [
       {"resident_offset": "0x0000", "target_overlay_id": 1, "target_offset": "0x0040", "target_name": "calc_rate"}
     ],
     "symbols": {
       "PolicyRec_exp_rating_flag": {"kind": "data", "offset": "0x0120", "struct": "PolicyRec", "field": "exp_rating_flag"}
     },
     "trace_file": "trace.json"
   }
   ```
3. Export your watched memory reads/writes (`[di+20h]`, etc.) into `trace.json` matching the schema in `src/dos16re/ingest/dump_loader.py` (or `fixtures/generated/live_dump/trace.json`).
4. Run `dos16re inspect`, `dos16re xrefs`, `dos16re decompile`, and `dos16re verify` directly against `manifest.json`.

### Option B: Direct `.EXE` + Companion `.OVL` + Custom Patterns/Signatures
If your target is an unpacked (or supported packed) DOS `MZ` binary with standard `INT 3Fh` or custom thunk stubs:

1. **Custom RTLink thunk stubs (`--thunk-patterns my_thunks.yaml`):**
   ```yaml
   thunk_patterns:
     - name: custom_rtlink_stub
       prefix_hex: "CD 3F"
       stub_size: 5
       overlay_id_offset: 2
       overlay_id_size: 1
       target_offset_offset: 3
       target_offset_size: 2
   ```
2. **Custom 1988 MS Pascal runtime helpers (`--sigs my_pascal_sigs.yaml`):**
   ```yaml
   signatures:
     - name: PAS_R8_ROUND
       category: real8_math
       semantic_op: r8_round
       return_type: int32_t
       arity: 1
       param_types: [double]
       pattern_hex: "55 89 E5 ?? ??"
   ```
3. **Custom DOS unpacker hook:** Register a detector + unpacker function via `DEFAULT_UNPACKER_REGISTRY.register(...)` in `src/dos16re/ingest/mz.py`.

---

## Built-In 16-Bit Test Corpus (12 Verified Functions)

`fixtures/build_corpus.py` assembles a genuine 16-bit x86 DOS MZ executable (both unpacked and ZPK1-packed, plus a `live_dump/` manifest + `trace.json`) with **3 overlapping RTLink overlays all mapped to `0x3000`** and **11 RTLink `INT 3Fh` thunk stubs**:

| Region | Function | Key Features Verified |
| :--- | :--- | :--- |
| `resident` | `resident_quote_pipeline` | Entry orchestrator calling across `ovl3` & `ovl2` via thunks + `[di+0x20]` flag check |
| `ovl1` | `ovl1_calc_base_rate` | Multi-branch `if`/`else`, MS Pascal `RETF 4` callee cleanup |
| `ovl1` | `ovl1_calc_experience_mod` | Fixed-point scaled rounding (`imul`, `cwd`, `idiv`) + zero-divisor guard |
| `ovl1` | `ovl1_sum_schedule_loop` | `while` loop with header re-evaluation and early-exit `break` cap |
| `ovl1` | `ovl1_dispatch_state_factor` | Multi-way `switch` dispatch (4 state codes + `default`) |
| `ovl2` | `ovl2_apply_real4_surcharge` | Folded MS Pascal 4-byte `REAL` math (`PAS_R4_MUL`, `PAS_R4_ADD`, `PAS_R4_ROUND`) |
| `ovl2` | `ovl2_check_exp_rating_flag` | Indirect `[di+0x04]` read & `[di+0x20]` write resolved via trace enrichment |
| `ovl2` | `ovl2_check_state_lstring` | Folded length-prefixed Pascal `LSTRING` helpers (`PAS_LSTR_EQ`, `PAS_LSTR_LEN`) |
| `ovl2` | `ovl2_nested_adjust_outer` / `_inner` | 1988 MS Pascal nested procedure with static link (`ss:[bx-2]`) |
| `ovl3` | `ovl3_cross_overlay_quote` | Nested cross-overlay calls (`ovl3 -> ovl1 -> ovl3 -> ovl1`) swapping live at `0x3000` |
| `ovl3` | `ovl3_clamp_and_deductible` | Bitwise flag testing (`test`), signed comparisons, and min/max clamping |
| `ovl3` | `ovl3_multi_tier_loop` | `do-while` / loop counter accumulation with unsigned right shift (`shr`) |

---

## Repository Layout

```text
dos16-re-pipeline/
├── pyproject.toml
├── requirements.txt
├── README.md
├── src/dos16re/
│   ├── cli.py                   # `dos16re` CLI entry point
│   ├── models.py                # Shared dataclasses (SegAddr, OverlayDescriptor, FunctionInfo, etc.)
│   ├── ingest/                  # DOS MZ, unpacker hooks, RTLink containers/thunks, live dump JSON
│   ├── flatten/                 # Non-overlapping 32-bit flattener + Capstone 16-bit XREF database
│   ├── abi/                     # 1988 MS Pascal ABI analyzer + YAML runtime signature recognizer
│   ├── emu/                     # Unicorn 16-bit real-mode oracle (RTLink swapping) + trace enrichment
│   ├── decompile/               # 16-bit IR, lifter, optimizer, CFG structurer, C/Pascal emitter
│   ├── export/                  # Ghidra JSON bundle + Python import script generator
│   └── verify/                  # Recursive-descent C-subset evaluator + differential verifier
├── fixtures/
│   ├── asm16.py                 # Verified pure 16-bit x86 assembler helper (Keystone + Capstone check)
│   ├── build_corpus.py          # Generates 16-bit DOS + RTLink + MS Pascal corpus + live dump
│   └── generated/               # Checked-in generated test EXEs and live_dump/
└── tests/                       # Comprehensive pytest suite (20 tests covering every stage)
```
