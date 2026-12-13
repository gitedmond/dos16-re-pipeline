# `dos16re` — 16-Bit DOS Segmented-Memory, RTLink Overlay & Microsoft Pascal RE Pipeline

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Pure Python --no-emu](https://img.shields.io/badge/static%20mode-pure%20Python%20--no--emu-brightgreen.svg)](#pure-python---no-emu-mode)

A reverse-engineering, overlay-flattening, behavioural-query, and decompiler-fidelity toolkit for **16-bit real-mode MS-DOS applications** — focused on **Pocket Soft `.RTLink` (`E8/EA/idx` thunks, raw overlays, shared `.RTL` libraries)**, **1988 Microsoft Pascal 4.0 (`INT 34h-3Dh` x87 emulator, `INT 75h` traps, `LSTRING`, `SET`, nested static links)**, and live **DOSBox-X** multi-dump analysis.

> **Honesty note:** Every feature below is proven on **synthetic 16-bit x86 corpora** built by [`fixtures/build_corpus.py`](fixtures/build_corpus.py) and [`fixtures/build_real_shapes_corpus.py`](fixtures/build_real_shapes_corpus.py) (zero third-party binaries or dumps are committed). Built-in Unicorn differential checks prove **decompiler fidelity** (emitted C matches executed 16-bit machine code), **not** business correctness — use `dos16re verify --mode external-oracle` with captured real-application I/O pairs to verify business parity. See [`docs/FIELD_GUIDE.md`](docs/FIELD_GUIDE.md) for real-world DOSBox-X workflows & known limits, and [`CHANGELOG.md`](CHANGELOG.md) for before/after field-trial changes.

---

## Status Matrix: Tested vs. Planned

| Capability | Status | Backing Test(s) |
| :--- | :--- | :--- |
| Real `.RTLink` `E8 rel16; EA off16 seg16; idx(1\|2B)` thunk table auto-detection across the **entire 1 MB dump & raw files** (finds non-paragraph-aligned 107/116/120-entry tables outside entry `CS`, reports every table & entry count) | **Tested (synthetic)** | `test_phase1_real_rtlink_corpus_flattens_with_100pct_thunk_resolution_and_cross_overlay_call_graph`, `test_phase1_large_120_entry_e8_ea_idx16_thunk_table_detection`, `test_field1_whole_1mb_dump_thunk_scan_finds_107_and_116_entry_tables_outside_cs`, `test_item6_cxxisak0_cxxisai4_thunk_regression_and_pcode_packed_root` |
| Whole-1MB-dump paragraph-aligned overlay residency scan (reloc + x87 masking, `>= 85%` threshold, runner-up & score for every overlay incl. unmatched, `--overlay-seg` seeding/forcing, multi-dump resident sets) | **Tested (synthetic)** | `test_item1_whole_dump_residency_scan_cxxisai4_runner_up_and_overlay_seg`, `test_field2_overlay_residency_matches_with_reloc_and_x87_masks_and_reports_scores` |
| Universal `SEG:OFF` addressing for any resident overlay (e.g. `560F:038C`) across `reachable`, `decompile`, `xrefs`, `who-writes`, `strings --func`, `gate`, `watch-run`, `report` | **Tested (synthetic)** | `test_item2_resident_overlay_seg_off_addressable_across_all_commands` |
| Raw overlays inside `.EXE` (after packed root), shared `.RTL` libraries, **unreferenced contiguous raw overlays** (no `RTLO` header required; `dump_diff` + `raw_scan` + `RTLO` + `MZ`), and ranked **1-target solver disambiguation** | **Tested (synthetic)** | `test_item4_cxxisad2_raw_unreferenced_form_overlay_dump_diff_and_1target_disambiguation`, `test_field4_unreferenced_form_handler_overlay_modelled_and_reachable_via_far_call`, `test_phase1_prologue_solver_reports_confidence_and_conflicts` |
| Unified `map-overlays` command (0+ dumps, per-overlay file offset/size/resident segments/score/runner-up/discovery method/confidence, JSON + Markdown) | **Tested (synthetic)** | `test_item7_map_overlays_command_json_and_markdown_zero_and_multi_dumps` |
| Per-overlay relocation tables applied during flattening | **Tested (synthetic)** | `test_phase1_real_rtlink_corpus_flattens_with_100pct_thunk_resolution_and_cross_overlay_call_graph` |
| Automatic `manifest.json` generation from raw 1 MB DOSBox-X dumps + `.EXE`/`.RTL` (`build-manifest`) | **Tested (synthetic)** | `test_phase2_cli_build_manifest_and_import_dosbox_log_no_emu` |
| Packed root detection (`"packed, use a dump"`, `"take a dump after the first overlay loads"`) + explainable target detection (`selected_reason` + `rejected_kinds`) | **Tested (synthetic)** | `test_item9_inspect_explains_target_kind_rejected_kinds_and_rtlink_capture_advice`, `test_field6_native_pascal_not_mislabeled_pcode_and_signatureless_packed_root_detected` |
| Canonical JSONL watch traces (`{seq, cs, ip, op, seg, off, size, value}`), DOSBox-X log importer (`import-dosbox-log`), and `trace-field` workflow (`--width`, `--dosbox-log`, separated trace vs. static writers & readers) | **Tested (synthetic)** | `test_item8_trace_field_workflow_with_dosbox_log_and_width`, `test_phase2_cli_build_manifest_and_import_dosbox_log_no_emu` |
| Microsoft x87 emulator `INT 34h-3Dh` decoding & lifting in BOTH unpatched (file) and patched (`9B D8..DF` dump) forms | **Tested (synthetic)** | `test_phase3_int34_3d_decodes_identically_in_unpatched_and_patched_forms`, `test_phase3_int3c_segment_override_fpu_decode` |
| FPU denormal & NaN exceptions trapped cleanly via `INT 75h` / IRQ13 ("this input traps", no emulator crash) | **Tested (synthetic)** | `test_phase3_fpu_denormal_and_nan_trap_via_int75_without_crashing` |
| Rounding idiom recognition: `trunc(x * 10^n + 0.5001)`, `trunc(x + 0.501)`, `floor(x + 0.5)` | **Tested (synthetic)** | `test_phase3_int34_3d_decodes_identically_in_unpatched_and_patched_forms`, `test_phase3_rounding_idiom_floor_half_up`, `test_phase3_rounding_and_set_and_nested_parent_vars_verified_differentially` |
| MS Pascal `REAL4`/`REAL8`, `LSTRING`, 255-element `SET`, `TRUNC`/`ROUND` signatures + YAML signature learner (`learn-sigs`) | **Tested (synthetic)** | `test_runtime_helpers_auto_recognized_without_symbols`, `test_phase3_rounding_and_set_and_nested_parent_vars_verified_differentially`, `test_phase3_signature_learner_learns_and_matches_yaml` |
| Nested MS Pascal procedures with `[bp+n]` / `ss:[bx-2]` static links displaying parent variable names | **Tested (synthetic)** | `test_ms_pascal_abi_params_locals_and_nested_static_link`, `test_phase3_rounding_and_set_and_nested_parent_vars_verified_differentially` |
| `who-writes` with intra- & inter-procedural `DI`/`SI`/`BX` constant propagation, ranked/grouped/capped static candidates, and trace executing-CS provenance (`4F18:7BED`) | **Tested (synthetic)** | `test_item5_who_writes_const_prop_grouped_candidates_and_trace_runtime_seg`, `test_field5_who_writes_uses_trace_runtime_segment_and_ranks_static_candidates`, `test_phase4_who_writes_finds_register_relative_di_plus_20h_via_trace` |
| `reachable` (thunk entries as `thunk_callers > 0` with `"reached via thunk idx N"`, `"reachable only indirectly (unresolved)"` for stored far ptrs, multi-node trampoline traversal, `nodes_explored`, unresolved indirect-call sites on dead verdicts), `gate`, `strings --show-sites`, `watch-run` | **Tested (synthetic)** | `test_item3_reachable_thunk_callers_indirect_verdict_and_multi_node_exploration`, `test_field3_reachable_treats_thunk_entries_as_callers_and_shows_thunk_idx`, `test_phase4_reachable_proves_path_and_detects_dead_function`, `test_phase4_gate_expresses_branch_conditions_in_data_terms`, `test_phase4_strings_show_sites_reports_popup_function_and_condition`, `test_phase4_watch_run_logs_field_named_reads_writes_and_denormal_trap` |
| Scale performance (`< 30s` on 1 MB dump + 105 overlays in `--no-emu` mode) & malformed/truncated JSON error robustness | **Tested (synthetic)** | `test_item10_performance_105_overlays_under_30s_and_malformed_inputs_json_errors` |
| Decompiler fidelity check, external-oracle harness verification, and property-based fuzzer with counterexample shrinking | **Tested (synthetic)** | `test_differential_verification_all_12_functions_zero_mismatches`, `test_phase5_external_oracle_verification_runs_in_no_emu_mode`, `test_phase5_fuzz_including_denormals_and_boundary_reals`, `test_phase5_fuzzer_shrinks_counterexample_to_minimal_input` |
| Other targets: MS LINK (`INT 3Fh`), Borland `.OVR`/VROOMM, Clipper p-code VM clean stop, MS C 5/6 small & medium, MS Pascal p-code (requires dispatch loop + `PCOD` segment, avoiding false positives on native RTL `"Illegal Pcode"` string) | **Tested (synthetic)** | `test_all_three_overlays_overlap_at_runtime_and_flatten_cleanly`, `test_phase6_borland_ovr_vroomm_flattens_decompiles_and_verifies`, `test_phase6_clipper_pcode_vm_detected_and_stops_cleanly`, `test_phase6_msc_5_6_small_and_medium_models_cdecl_decompile_and_verify`, `test_phase6_ms_pascal_illegal_pcode_detected_and_reported`, `test_field6_native_pascal_not_mislabeled_pcode_and_signatureless_packed_root_detected` |
| Ghidra export creating true `OVERLAY` address spaces per overlay (`overlay=True`) + resolved thunk references | **Tested (JSON + AST)** | `test_phase7_ghidra_export_uses_true_overlay_address_spaces` |
| Auditable Markdown `report` pages (addresses, `dump_id`, `trace_seq`) + JSON outputs & JSON errors + Field Guide & Changelog | **Tested (synthetic)** | `test_phase7_report_command_writes_auditable_markdown_pages_with_evidence`, `test_phase7_json_output_and_json_errors_across_commands`, `test_item11_field_guide_and_changelog_present` |
| Pure-Python `--no-emu` mode running all static stages with zero native wheels (`unicorn`/`capstone`/`keystone`) | **Tested (CI matrix)** | `test_no_emu_static_pipeline_end_to_end_real_rtlink`, `test_no_emu_other_targets_static_detection`, `test_no_emu_field_trial_pcode_and_packed_root_detection`, `test_no_emu_map_overlays_and_trace_field_and_inspect_reasons` |
| Automatic recovery of arbitrary compiler jump-table `switch` blocks (beyond compare cascades) | **Planned** | — |
| Automatic segment inference for unreferenced overlays never captured in any dump or called via constant far call | **Planned** | — |
| Native C compiler backend (`gcc`/`clang`) for external-oracle harness execution | **Planned** | — |
| Live headless Ghidra integration test (executing `import_dos16re_to_ghidra.py` inside a real Ghidra JVM) | **Planned** | — |

### Honest Tool Comparison

| Capability | `dos16re` | Ghidra | Reko | IDA Pro |
| :--- | :--- | :--- | :--- | :--- |
| General 32/64-bit flat binaries | Not a goal | Mature | Mature | Mature |
| `.RTLink` `E8/EA/idx` + raw/`.RTL` overlay solver + multi-dump matching | **Tested (synthetic)** | Needs custom loader | Limited | Manual / scripts |
| `INT 34h-3Dh` unpatched & patched x87 lifting + rounding idioms | **Tested (synthetic)** | Partial | Partial | Disassembly only |
| `INT 75h` denormal trap modeling + `watch-run` field tracing | **Tested (synthetic)** | No | No | Debugger scripting |
| Direct behavioural queries (`who-writes`, `reachable`, `gate`, `report`) | **Tested (synthetic)** | Scriptable | No | Scriptable |
| Pure-Python static mode (`--no-emu`, zero native wheels) | **Tested (CI)** | Requires JDK (~1.5 GB) | Requires .NET | Commercial binary |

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

# Run full test suite (66 tests)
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

### 4. Learn Runtime Signatures, Verify Honestly & Fuzz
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

---

## Agent Integration & JSON Schemas

See [`llms.txt`](llms.txt) for the complete JSON output and error schemas across all CLI commands. Every command accepts `--json` and returns structured JSON errors on failure.

## License

MIT — see [LICENSE](LICENSE).
