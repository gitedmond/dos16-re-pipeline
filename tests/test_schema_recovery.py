"""Tests for Component 3: Automatic binary data-file & record-schema recovery."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import yaml

from dos16re.abi import discover_and_analyze_functions
from dos16re.cli import main
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.models import BinaryImage, SegAddr
from dos16re.query.schema_recovery import (
    export_recovered_schemas,
    infer_file_record_schemas,
    parse_fileio_log,
)


def test_recover_binary_file_schema_and_export_all_formats(tmp_path: Path) -> None:
    # Synthetic 16-bit reader function accessing [bx+0] (word), [bx+2] (byte -> LSTRING len), [bx+12] (dword)
    code = bytearray()
    code += b"\x55\x89\xE5"                  # push bp; mov bp, sp
    code += b"\x8B\x47\x00"                  # mov ax, [bx+0] (policy_id: int16)
    code += b"\x8A\x47\x02"                  # mov al, [bx+2] (name LSTRING len byte)
    code += b"\x8B\x57\x0C"                  # mov dx, [bx+12] (rate_lo: int16)
    code += b"\x5D\xC3"                      # pop bp; ret

    img = BinaryImage(
        source_path="reader.exe",
        source_kind="mz_binary",
        load_segment=0x1000,
        resident_code=bytes(code),
        data_segment=0x2000,
        data_bytes=b"\x00" * 64,
        entry_point=SegAddr(0x1000, 0),
        symbols={"read_policy_rec": {"kind": "code", "segment": "0x1000", "offset": "0x0000"}},
    )
    prog = flatten_program(img)
    xrefs = build_xref_database(prog)
    funcs = discover_and_analyze_functions(prog, xrefs)

    # Synthetic fileio.log: 16-byte header + repeated 16-byte record reads at 0x10, 0x20, 0x30
    fileio_log = tmp_path / "fileio.log"
    fileio_log.write_text(
        'emu=100.0 op=open ah=3D handle=5 name="C:\\ISI\\POLICIES\\RATE.DAT" caller=1000:0003 stack=0000\n'
        'emu=105.0 op=seek ah=42 handle=5 name="C:\\ISI\\POLICIES\\RATE.DAT" origin=0 offset=0x00000010 caller=1000:0003 stack=0000\n'
        'emu=106.0 op=read ah=3F handle=5 name="C:\\ISI\\POLICIES\\RATE.DAT" count=16 caller=1000:0003 stack=0000\n'
        'emu=110.0 op=seek ah=42 handle=5 name="C:\\ISI\\POLICIES\\RATE.DAT" origin=0 offset=0x00000020 caller=1000:0003 stack=0000\n'
        'emu=111.0 op=read ah=3F handle=5 name="C:\\ISI\\POLICIES\\RATE.DAT" count=16 caller=1000:0003 stack=0000\n'
        'emu=115.0 op=seek ah=42 handle=5 name="C:\\ISI\\POLICIES\\RATE.DAT" origin=0 offset=0x00000030 caller=1000:0003 stack=0000\n'
        'emu=116.0 op=read ah=3F handle=5 name="C:\\ISI\\POLICIES\\RATE.DAT" count=16 caller=1000:0003 stack=0000\n',
        encoding="utf-8",
    )

    # Sample RATE.DAT with 16-byte header + 2 records (int16 id, 10-byte LSTRING, int16 val, 2-byte pad)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    rec1 = struct.pack("<h", 101) + b"\x05ALPHA    " + struct.pack("<hh", 500, 0)
    rec2 = struct.pack("<h", 102) + b"\x04BETA     " + struct.pack("<hh", 750, 0)
    assert len(rec1) == 16 and len(rec2) == 16
    (data_dir / "RATE.DAT").write_bytes(b"HDR0" * 4 + rec1 + rec2)

    events = parse_fileio_log(fileio_log)
    assert len(events) == 7

    schemas = infer_file_record_schemas(prog, xrefs, funcs, events, data_dir=data_dir)
    assert len(schemas) == 1
    sc = schemas[0]
    assert sc.filename == "RATE.DAT"
    assert sc.header_size == 16
    assert sc.record_size == 16
    assert "read_policy_rec" in sc.caller_functions
    kinds_by_off = {f.offset: f.kind for f in sc.fields}
    assert kinds_by_off[0] == "int16"
    assert kinds_by_off[2] == "lstring"
    assert kinds_by_off[12] == "int16"

    out_dir = tmp_path / "schemas_out"
    exp = export_recovered_schemas(schemas, out_dir, fmt="all")
    assert exp["schema_count"] == 1
    assert (out_dir / "schemas.json").exists()
    assert (out_dir / "rate_schema.py").exists()
    assert (out_dir / "rate.ksy").exists()
    assert (out_dir / "rate.h").exists()

    # Verify generated .ksy is valid YAML
    ksy = yaml.safe_load((out_dir / "rate.ksy").read_text(encoding="utf-8"))
    assert ksy["meta"]["id"] == "rate"
    assert ksy["seq"][0]["size"] == 16  # file_header

    # Execute generated Python dataclass and decode rec1!
    ns: dict = {}
    exec((out_dir / "rate_schema.py").read_text(encoding="utf-8"), ns)
    rec_cls = ns["RateRecord"]
    decoded = rec_cls.from_bytes(rec1)
    assert decoded.field_0000 == 101
    assert decoded.str_0002 == "ALPHA"
    assert decoded.field_000c == 500


def test_recover_schema_cli_command(tmp_path: Path, capsys) -> None:
    manifest_p = Path("fixtures/generated/real_rtlink/auto_manifest/manifest.json")
    if not manifest_p.exists():
        return
    flog = tmp_path / "fileio.log"
    flog.write_text(
        'emu=10.0 op=open ah=3D handle=5 name="POLICIES.DAT" caller=1000:0000 stack=0000\n'
        'emu=12.0 op=read ah=3F handle=5 name="POLICIES.DAT" count=64 caller=1000:0000 stack=0000\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "cli_schemas"
    rc = main(["--no-emu", "recover-schema", str(manifest_p), "--fileio", str(flog), "--out", str(out_dir), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["data"]["schema_count"] == 1
