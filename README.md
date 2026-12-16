# `dos16re` — 16-Bit DOS Segmented-Memory, RTLink Overlay & Microsoft Pascal RE Pipeline

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Pure Python --no-emu](https://img.shields.io/badge/static%20mode-pure%20Python%20--no--emu-brightgreen.svg)](#pure-python---no-emu-mode)

A super-duper niche reverse-engineering, overlay-flattening, behavioural-query, and decompiler-fidelity toolkit for **16-bit real-mode MS-DOS applications**, focused on **Pocket Soft `.RTLink` (`E8/EA/idx` thunks, raw overlays, shared `.RTL` libraries)**, **1988 Microsoft Pascal 4.0 (`INT 34h-3Dh` x87 emulator, `INT 75h` traps, `LSTRING`, `SET`, nested static links)**, and live **DOSBox-X** multi-dump analysis.

See [`docs/FIELD_GUIDE.md`](docs/FIELD_GUIDE.md) for DOSBox-X workflows, [`docs/REAL_WORLD_RESULTS.md`](docs/REAL_WORLD_RESULTS.md) for real-world FreeDOS validation benchmarks, [`harness/README.md`](harness/README.md) for the headless DOSBox-X test harness, and [`CHANGELOG.md`](CHANGELOG.md) for release notes.

---

## Capabilities

| Capability | Status |
| :--- | :--- |
| Real `.RTLink` `E8 rel16; EA off16 seg16; idx(1\|2B)` thunk table auto-detection across the full 1 MB dump & raw files | Supported |
| Whole-1MB-dump paragraph-aligned overlay residency scan (reloc + x87 masking, `>= 85%` threshold, runner-up scores, `--overlay-seg`, multi-dump resident sets) | Supported |
| Universal `SEG:OFF` addressing for any resident overlay (e.g. `560F:038C`) across `reachable`, `decompile`, `xrefs`, `who-writes`, `strings --func`, `gate`, `watch-run`, `report` | Supported |
| Raw overlays inside `.EXE` (after packed root), shared `.RTL` libraries, unreferenced contiguous raw overlays (`dump_diff` + `raw_scan` + `RTLO` + `MZ`), and ranked 1-target solver disambiguation | Supported |
| Unified `map-overlays` command (0+ dumps, per-overlay offset/size/resident segments/score/runner-up/discovery method/confidence, JSON + Markdown) | Supported |
| Per-overlay relocation tables applied during flattening | Supported |
| Automatic `manifest.json` generation from raw 1 MB DOSBox-X dumps + `.EXE`/`.RTL` (`build-manifest`) | Supported |
| Packed root detection + explainable target detection (`selected_reason` + `rejected_kinds`) | Supported |
| Canonical JSONL watch traces (`{seq, cs, ip, op, seg, off, size, value}`), DOSBox-X log importer (`import-dosbox-log`), and `trace-field` workflow | Supported |
| Microsoft x87 emulator `INT 34h-3Dh` decoding & lifting in both unpatched (file) and patched (`9B D8..DF` dump) forms | Supported |
| FPU denormal & NaN exceptions trapped cleanly via `INT 75h` / IRQ13 | Supported |
| Rounding idiom recognition: `trunc(x * 10^n + 0.5001)`, `trunc(x + 0.501)`, `floor(x + 0.5)` | Supported |
| MS Pascal `REAL4`/`REAL8`, `LSTRING`, 255-element `SET`, `TRUNC`/`ROUND` signatures + YAML signature learner (`learn-sigs`) | Supported |
| Nested MS Pascal procedures with `[bp+n]` / `ss:[bx-2]` static links displaying parent variable names | Supported |
| `who-writes` with intra- & inter-procedural `DI`/`SI`/`BX` constant propagation, ranked/grouped static candidates, and trace executing-CS provenance | Supported |
| `reachable` (thunk callers, indirect call verdicts, multi-node trampoline traversal), `gate`, `strings --show-sites`, `watch-run` | Supported |
| Decompiler fidelity check, external-oracle harness verification, and property-based fuzzer with counterexample shrinking | Supported |
| Other targets: MS LINK (`INT 3Fh`), Borland `.OVR`/VROOMM, Clipper p-code VM clean stop, MS C 5/6 small & medium, MS Pascal p-code | Supported |
| Ghidra export creating true `OVERLAY` address spaces per overlay (`overlay=True`) + resolved thunk references | Supported |
| Auditable Markdown `report` pages (addresses, `dump_id`, `trace_seq`) + JSON outputs & structured JSON errors | Supported |
| Pure-Python `--no-emu` mode running all static stages with zero native wheels (`unicorn`/`capstone`/`keystone`) | Supported |
| Automatic recovery of arbitrary compiler jump-table `switch` blocks (beyond compare cascades) | Supported |
| Automatic segment inference for unreferenced overlays never captured in any dump or called via constant far call | Supported |
| Native C compiler backend (`gcc`/`clang`) for external-oracle harness execution | Supported |
| Live headless Ghidra integration test (executing `import_dos16re_to_ghidra.py` inside a real Ghidra JVM) | Supported |
| Built-in pure-Python static unpackers for Microsoft `EXEPACK` and Fabrice Bellard `LZEXE 0.90/0.91` (`unpack`, auto-unpack in `load_target`, preserving trailing overlays) | Supported |
| Whole-program `DGROUP` global, scaled array & pointer struct recovery (`recover-types` -> `#pragma pack(1)` `recovered_types.h`) + safe intra-block IR dead-store cleanup | Supported |
| Pure-Python 16-bit symbolic path solver (`solve-path`) and actuarial/business decision-table extractor (`extract-rules` -> Markdown/CSV + verified witness inputs) | Supported |
| Relocation- and overlay-invariant binary version diffing (`diff-bins` -> `identical`/`relocated`/`modified`/`added`/`removed` + canonical C99 diff) | Supported |
| Standalone offline single-file HTML5 RE workbench (`workbench` -> synchronized ASM/C99/Pascal, SVG CFG viewer, visual overlay memory map, strings & types) | Supported |
| Buildable modern C99 + Python `ctypes` package transpiler (`transpile` -> `dos16_runtime.h` with DGROUP, B800 VGA, `INT 21h`/`INT 10h` shims & `TranspiledDosApp`) | Supported |
| In-memory cached stdio JSON-RPC 2.0 MCP server (`mcp` supporting newline and `Content-Length` framing across 12 RE tools) | Supported |

### Tool Comparison

| Capability | `dos16re` | Ghidra | Reko | IDA Pro |
| :--- | :--- | :--- | :--- | :--- |
| General 32/64-bit flat binaries | Not a goal | Mature | Mature | Mature |
| `.RTLink` `E8/EA/idx` + raw/`.RTL` overlay solver + multi-dump matching | Yes | Needs custom loader | Limited | Manual / scripts |
| `INT 34h-3Dh` unpatched & patched x87 lifting + rounding idioms | Yes | Partial | Partial | Disassembly only |
| `INT 75h` denormal trap modeling + `watch-run` field tracing | Yes | No | No | Debugger scripting |
| Direct behavioural queries (`who-writes`, `reachable`, `gate`, `report`) | Yes | Scriptable | No | Scriptable |
| Pure-Python static mode (`--no-emu`, zero native wheels) | Yes | Requires JDK (~1.5 GB) | Requires .NET | Commercial binary |

---

## Pure-Python `--no-emu` Mode

Corporate or locked-down environments sometimes block native wheels (`unicorn`, `capstone`, `keystone-engine`). `dos16re` installs with **only `pyyaml` as a required dependency**, and ships a pure-Python 16-bit 8086/286 + x87 (`INT 34h-3Dh` & `D8..DF`) disassembler so every static stage works with `--no-emu` (or `DOS16RE_NO_EMU=1`):

```powershell
# Pure-Python static install (no native wheels)
pip install --no-deps -e .
pip install pyyaml==6.0.4

# Full install with pinned native wheels (Unicorn + Capstone + Keystone + pytest)
pip install -e ".[dev]"
```

Emulation-only commands (`watch-run`, `verify --mode fidelity`, `fuzz`) cleanly return exit code `2` and a structured JSON error (`"code": "emulation_unavailable"`) when `--no-emu` is active.

---

## Quickstart

```powershell
git clone https://github.com/gitedmond/dos16-re-pipeline.git
cd dos16-re-pipeline
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"

# Rebuild all synthetic corpora (MS LINK INT 3Fh, real RTLink + .RTL + 2 dumps, Borland/Clipper/MS C/Pcode)
.\.venv\Scripts\python.exe -m fixtures.build_corpus

# Run full test suite
.\.venv\Scripts\pytest.exe -v
```

---

## Workflows & CLI Examples

### 1. From Raw DOSBox-X Dumps + Packed `.EXE` / `.RTL` -> Auto `manifest.json`
```powershell
# Import a DOSBox-X debugger memory-watch log into canonical JSONL format
dos16re --no-emu import-dosbox-log dosbox_watch.log --dump-id dump2 --out watch_trace.jsonl

# Auto-generate manifest.json: detects E8/EA/idx thunks, solves raw overlay file offsets
# in .EXE and .RTL via prologue alignment, and identifies which overlay sits in each dump
dos16re --no-emu build-manifest `
  --exe app_rtlink.exe `
  --rtl shared_rt.rtl `
  --dump dump1.bin:cs=1000,ds=2000,ss=5000,id=dump1 `
  --dump dump2.bin:cs=1000,ds=2000,ss=5000,id=dump2 `
  --trace watch_trace.jsonl `
  --out work_manifest
```

### 2. Canonical JSONL Watch Trace Format
Any patched emulator (DOSBox-X, Bochs, Python micro-emulator) can emit one JSON object per line:
```json
{"seq": 41, "cs": "0x3000", "ip": "0x0006", "op": "w", "seg": "0x2000", "off": "0x3B58", "size": 1, "value": 1, "dump_id": "dump2", "regs": {"di": "0x3B38", "ds": "0x2000"}}
```
Required fields: `seq`, `cs`, `ip`, `op` (`"r"` or `"w"`), `seg`, `off`, `size`, `value`. Optional fields: `dump_id`, `overlay_id`, `base_reg`, `base_value`, `displacement`, `regs`.

### 3. Answer Behavioural Questions Directly
```powershell
# Who writes UI flag DS:3B58 (including indirect `mov [di+20h], al` with di=3B38)?
dos16re --no-emu who-writes work_manifest/manifest.json DS:3B58 --json

# Is a function reachable across near/far/thunk/function-pointer edges, or dead?
dos16re --no-emu reachable work_manifest/manifest.json ovl2_dead_legacy_handler --from resident_main_entry

# What data conditions gate a call site (e.g. state option & company code)?
dos16re --no-emu gate work_manifest/manifest.json show_popup_box

# Which function displays every UI string, and under what condition?
dos16re --no-emu strings work_manifest/manifest.json --show-sites

# Run a rating math function in Unicorn and log every field-named read/write (and INT 75h traps!)
dos16re watch-run work_manifest/manifest.json ovl1_round_half_up_501 --mem 0x01C0=f64:10.4995

# Generate one auditable Markdown page per question with addresses, dump IDs & trace seqs
dos16re --no-emu report work_manifest/manifest.json `
  --who-writes DS:3B58 `
  --reachable ovl1_round_half_up_501 `
  --reachable ovl2_dead_legacy_handler `
  --from resident_main_entry `
  --gate show_popup_box `
  --out out/audit_pages
```

### 4. Learn Runtime Signatures, Verify & Fuzz
```powershell
# Learn masked YAML runtime signatures from 1-2 user-named examples
dos16re --no-emu learn-sigs work_manifest/manifest.json --example PAS_SET_IN=MY_SET_IN:pascal_set --out learned.yaml

# Decompiler fidelity check (lifted C vs. Unicorn 16-bit execution)
dos16re verify fixtures/generated/live_dump/manifest.json --mode fidelity --cases 8

# External oracle check (lifted C + user harness vs. captured real-application I/O pairs; works with --no-emu!)
dos16re --no-emu verify work_manifest/manifest.json --mode external-oracle --oracle-cases captures.json --harness fixtures/example_oracle_harness.py

# Property-based fuzzing with IEEE-754 denormals, NaNs, boundaries & minimal counterexample shrinking
dos16re fuzz work_manifest/manifest.json --func ovl1_round_half_up_501 --trials 30
```

### 5. Export to Ghidra (True `OVERLAY` Address Spaces)
```powershell
dos16re --no-emu export-ghidra work_manifest/manifest.json --out out/ghidra
```
Creates `ghidra_bundle.json`, per-region `.bin` files, and `import_dos16re_to_ghidra.py`, which creates one Ghidra **`OVERLAY` memory block (`overlay=True`) per overlay** at its actual 16-bit runtime segment (`3000:0000`) and turns thunk call sites into native Ghidra `RefType.UNCONDITIONAL_CALL` references pointing into the target overlay's `OVERLAY` address space.

### 6. Unpack, Type Recovery, Symbolic Rules, Version Diff, HTML5 Workbench, Transpiler & MCP
```powershell
# Statically unpack Microsoft EXEPACK or LZEXE 0.90/0.91 executables (preserving overlays)
dos16re --no-emu unpack packed_app.exe --out unpacked_app.exe --json

# Recover packed C99 structs, scaled arrays, and DGROUP globals into a header
dos16re --no-emu recover-types work_manifest/manifest.json --out out/recovered_types.h --json

# Solve concrete witness inputs reaching a target function, address, or string
dos16re --no-emu solve-path work_manifest/manifest.json show_popup_box --json

# Extract Markdown/CSV business decision tables with verified inputs and formulas
dos16re --no-emu extract-rules work_manifest/manifest.json --func ovl2_guarded_exp_popup --out rules.md --csv rules.csv

# Diff two binary versions across moved offsets, overlays, constants, and strings
dos16re --no-emu diff-bins app_v1.exe app_v2.exe --out version_diff.md --json

# Generate an offline single-file HTML5 RE IDE (ASM/C/Pascal, SVG CFG, overlay memory map)
dos16re --no-emu workbench work_manifest/manifest.json --out out/workbench.html

# Transpile DOS subsystem to a buildable C99 library + Python ctypes runner
dos16re --no-emu transpile work_manifest/manifest.json --out out/modern_pkg --build --json

# Run stdio JSON-RPC 2.0 MCP server for AI agents
dos16re --no-emu mcp --target work_manifest/manifest.json
```

---

## Agent Integration & JSON Schemas

See [`llms.txt`](llms.txt) for the complete JSON output and error schemas across all CLI commands. Every command accepts `--json` and returns structured JSON errors on failure.

## License

MIT — see [LICENSE](LICENSE).
