"""Static unpackers and packers for Microsoft EXEPACK and Fabrice Bellard LZEXE 0.90/0.91."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from dos16re.ingest.mz import (
    UnpackerRegistry,
    build_mz_executable,
    detect_known_packer_signature,
    parse_mz_header,
    parse_relocations,
)
from dos16re.models import MZHeader, RelocationEntry

_EXEPACK_ERR_STR = b"Packed file is corrupt"
_EXEPACK_MAX_CHUNK = 0xFFFF
_LZ91_RELOC_OFFSET = 0x158
_LZ09_RELOC_OFFSET = 0x19D


# ---------------------------------------------------------------------------
# Microsoft EXEPACK
# ---------------------------------------------------------------------------


def detect_exepack(raw: bytes, header: MZHeader) -> bool:
    """Detect a Microsoft EXEPACK-packed DOS MZ executable."""
    if header.initial_ip not in (0x10, 0x12):
        return False
    stub_base = header.header_size + ((header.initial_cs & 0xFFFF) << 4)
    if not (0 <= stub_base < stub_base + header.initial_ip <= len(raw)):
        return False
    return raw[stub_base + header.initial_ip - 2 : stub_base + header.initial_ip] == b"RB"


def unpack_exepack(raw: bytes, header: MZHeader) -> bytes:
    """Statically unpack a Microsoft EXEPACK executable, returning an unpacked MZ image."""
    if not detect_exepack(raw, header):
        raise ValueError("Not a valid Microsoft EXEPACK executable")

    stub_base = header.header_size + ((header.initial_cs & 0xFFFF) << 4)
    real_ip, real_cs, _mem_start, exepack_size, real_sp, real_ss, dest_len = struct.unpack_from(
        "<7H", raw, stub_base
    )
    skip_len = struct.unpack_from("<H", raw, stub_base + 14)[0] if header.initial_ip == 0x12 else 1

    packed = raw[header.header_size : stub_base]
    out_size = dest_len * 16
    out = bytearray(out_size)

    if out_size > 0:
        src = len(packed) - max(0, skip_len - 1) * 16 - 1
        pad = 0
        while pad < 15 and src >= 0 and packed[src] == 0xFF:
            src -= 1
            pad += 1

        dst = out_size - 1
        while src >= 2:
            cmd = packed[src]
            src -= 1
            len_hi = packed[src]
            src -= 1
            len_lo = packed[src]
            src -= 1
            count = (len_hi << 8) | len_lo

            op = cmd & 0xFE
            if op == 0xB0:
                if src < 0:
                    raise ValueError("Truncated EXEPACK fill command")
                fill_b = packed[src]
                src -= 1
                if count > dst + 1:
                    raise ValueError(
                        f"EXEPACK fill overflows destination buffer (count={count}, remaining={dst + 1})"
                    )
                if count > 0:
                    out[dst - count + 1 : dst + 1] = bytes([fill_b]) * count
                    dst -= count
            elif op == 0xB2:
                if count > src + 1:
                    raise ValueError(
                        f"Truncated EXEPACK copy command (count={count}, remaining={src + 1})"
                    )
                if count > dst + 1:
                    raise ValueError(
                        f"EXEPACK copy overflows destination buffer (count={count}, remaining={dst + 1})"
                    )
                if count > 0:
                    out[dst - count + 1 : dst + 1] = packed[src - count + 1 : src + 1]
                    src -= count
                    dst -= count
            else:
                raise ValueError(f"Corrupt EXEPACK command byte: 0x{cmd:02X}")

            if (cmd & 1) == 1:
                break

        if dst >= 0 and src >= dst:
            out[0 : dst + 1] = packed[0 : dst + 1]

    stub_region = raw[stub_base : min(len(raw), stub_base + exepack_size)]
    err_idx = stub_region.find(_EXEPACK_ERR_STR)
    rpos = (err_idx + len(_EXEPACK_ERR_STR)) if err_idx >= 0 else header.initial_ip

    relocs: list[RelocationEntry] = []
    sec = 0
    while rpos + 2 <= len(stub_region) and sec < 16:
        cnt = struct.unpack_from("<H", stub_region, rpos)[0]
        rpos += 2
        if rpos + cnt * 2 > len(stub_region):
            break
        for _ in range(cnt):
            off = struct.unpack_from("<H", stub_region, rpos)[0]
            rpos += 2
            relocs.append(RelocationEntry(offset=off, segment=sec * 0x1000))
        sec += 1

    trailing = raw[header.image_end_offset :]
    return build_mz_executable(
        bytes(out),
        initial_cs=real_cs,
        initial_ip=real_ip,
        initial_ss=real_ss,
        initial_sp=real_sp,
        relocations=relocs,
        overlay_number=header.overlay_number,
        trailing_data=trailing,
    )


def _exepack_encode_rle(data: bytes) -> bytes:
    """Encode a paragraph-aligned image into backward MS EXEPACK RLE stream."""
    chunks: list[tuple[bool, int | bytes, int]] = []
    lit_buf = bytearray()
    n = len(data)
    i = 0

    def _flush_lit() -> None:
        nonlocal lit_buf
        if not lit_buf:
            return
        pos = 0
        while pos < len(lit_buf):
            take = min(_EXEPACK_MAX_CHUNK, len(lit_buf) - pos)
            chunks.append((False, bytes(lit_buf[pos : pos + take]), take))
            pos += take
        lit_buf = bytearray()

    while i < n:
        b = data[i]
        run_len = 1
        while i + run_len < n and data[i + run_len] == b and run_len < _EXEPACK_MAX_CHUNK:
            run_len += 1
        if run_len >= 4:
            _flush_lit()
            chunks.append((True, b, run_len))
            i += run_len
        else:
            lit_buf.append(b)
            if len(lit_buf) >= _EXEPACK_MAX_CHUNK:
                _flush_lit()
            i += 1
    _flush_lit()

    encoded = bytearray()
    for idx, (is_fill, payload, count) in enumerate(chunks):
        stop_bit = 1 if idx == 0 else 0
        if is_fill:
            assert isinstance(payload, int)
            encoded.append(payload)
            encoded.extend(struct.pack("<HB", count, 0xB0 | stop_bit))
        else:
            assert isinstance(payload, bytes)
            encoded.extend(payload)
            encoded.extend(struct.pack("<HB", count, 0xB2 | stop_bit))

    pad_len = (-len(encoded)) % 16
    if pad_len:
        encoded.extend(b"\xFF" * pad_len)
    return bytes(encoded)


def pack_mz_with_exepack(unpacked_mz: bytes) -> bytes:
    """Pack an unpacked DOS MZ executable using Microsoft EXEPACK format (preserving overlays)."""
    hdr = parse_mz_header(unpacked_mz)
    orig_relocs = parse_relocations(unpacked_mz, hdr)
    image = unpacked_mz[hdr.header_size : hdr.image_end_offset]
    trailing = unpacked_mz[hdr.image_end_offset :]

    if len(image) == 0:
        padded_image = b"\x00" * 16
    else:
        pad_rem = (-len(image)) % 16
        padded_image = image + (b"\x00" * pad_rem)

    dest_len = len(padded_image) // 16
    packed_stream = _exepack_encode_rle(padded_image)
    stub_cs = len(packed_stream) // 16

    sections: list[list[int]] = [[] for _ in range(16)]
    for rel in orig_relocs:
        lin = rel.linear_offset()
        if lin < 0 or lin >= 0x100000:
            raise ValueError(f"Relocation linear offset 0x{lin:X} out of 20-bit DOS range")
        sec = (lin >> 16) & 0x0F
        off = lin & 0xFFFF
        sections[sec].append(off)

    reloc_table = b"".join(
        struct.pack("<H", len(offs)) + b"".join(struct.pack("<H", o) for o in offs)
        for offs in sections
    )

    stub_body = b"\xB4\x4C\xCD\x21" + _EXEPACK_ERR_STR + reloc_table
    exepack_size = 16 + len(stub_body)
    if exepack_size > 0xFFFF:
        raise ValueError(f"EXEPACK stub+relocs exceeds 64KB ({exepack_size} bytes)")

    exepack_hdr = struct.pack(
        "<7H2s",
        hdr.initial_ip & 0xFFFF,
        hdr.initial_cs & 0xFFFF,
        0,
        exepack_size,
        hdr.initial_sp & 0xFFFF,
        hdr.initial_ss & 0xFFFF,
        dest_len & 0xFFFF,
        b"RB",
    )
    stub_region = exepack_hdr + stub_body
    code_image = packed_stream + stub_region

    return build_mz_executable(
        code_image=code_image,
        initial_cs=stub_cs & 0xFFFF,
        initial_ip=0x10,
        initial_ss=stub_cs & 0xFFFF,
        initial_sp=(exepack_size + 0x80) & 0xFFFF,
        relocations=[],
        overlay_number=hdr.overlay_number,
        trailing_data=trailing,
    )


# ---------------------------------------------------------------------------
# Fabrice Bellard LZEXE 0.90 / 0.91
# ---------------------------------------------------------------------------


def detect_lzexe(raw: bytes, header: MZHeader) -> bool:
    """Detect a Fabrice Bellard LZEXE 0.90 (`LZ09`) or 0.91 (`LZ91`) executable."""
    return header.header_size >= 0x20 and len(raw) >= 0x20 and raw[0x1C:0x20] in (b"LZ91", b"LZ09")


def unpack_lzexe(raw: bytes, header: MZHeader) -> bytes:
    """Statically unpack an LZEXE 0.90 or 0.91 executable, returning an unpacked MZ image."""
    if not detect_lzexe(raw, header):
        raise ValueError("Not an LZEXE 0.90/0.91 executable")

    version = raw[0x1C:0x20]
    stub_base = header.header_size + ((header.initial_cs & 0xFFFF) << 4)
    if stub_base + 16 > len(raw):
        raise ValueError("Truncated LZEXE info table")

    real_ip, real_cs, real_sp, real_ss, comp_paras, _add_paras, _dec_size, _csum = struct.unpack_from(
        "<8H", raw, stub_base
    )
    comp_off = header.header_size + (((header.initial_cs - comp_paras) & 0xFFFF) << 4)
    if comp_off < 0 or comp_off + 2 > len(raw):
        raise ValueError(f"Invalid LZEXE compressed stream offset: {comp_off}")

    bitbuf = struct.unpack_from("<H", raw, comp_off)[0]
    bp = comp_off + 2
    bits_left = 16

    def read_u8() -> int:
        nonlocal bp
        if bp >= len(raw):
            raise ValueError("Unexpected EOF in LZEXE compressed stream")
        val = raw[bp]
        bp += 1
        return val

    def read_u16() -> int:
        nonlocal bp
        if bp + 2 > len(raw):
            raise ValueError("Unexpected EOF in LZEXE compressed stream")
        val = struct.unpack_from("<H", raw, bp)[0]
        bp += 2
        return val

    def getbit() -> int:
        nonlocal bitbuf, bits_left
        b = bitbuf & 1
        bits_left -= 1
        if bits_left == 0:
            bitbuf = read_u16()
            bits_left = 16
        else:
            bitbuf >>= 1
        return b

    out = bytearray()
    while True:
        if getbit():
            out.append(read_u8())
            continue

        if not getbit():
            len_hi = getbit()
            len_lo = getbit()
            length = ((len_hi << 1) | len_lo) + 2
            span = read_u8() - 256
        else:
            b0 = read_u8()
            b1 = read_u8()
            span = (b0 | ((b1 & 0xF8) << 5)) - 0x2000
            low3 = b1 & 0x07
            if low3 == 0:
                len_ext = read_u8()
                if len_ext == 0:
                    break
                if len_ext == 1:
                    continue
                length = len_ext + 1
            else:
                length = low3 + 2

        src_pos = len(out) + span
        if src_pos < 0:
            raise ValueError(f"LZEXE backreference before start of output (span={span}, len={len(out)})")
        for _ in range(length):
            out.append(out[src_pos])
            src_pos += 1

    relocs: list[RelocationEntry] = []
    end_limit = min(len(raw), header.image_end_offset)

    if version == b"LZ91":
        rpos = stub_base + _LZ91_RELOC_OFFSET
        if rpos > end_limit:
            raise ValueError("Truncated LZ91 relocation table")
        seg = 0
        off = 0
        while rpos < end_limit:
            b = raw[rpos]
            rpos += 1
            if b != 0:
                off = (off + b) & 0xFFFF
                relocs.append(RelocationEntry(offset=off, segment=seg))
            else:
                if rpos + 2 > end_limit:
                    break
                w = struct.unpack_from("<H", raw, rpos)[0]
                rpos += 2
                if w == 0:
                    seg = (seg + 0x0FFF) & 0xFFFF
                elif w == 1:
                    break
                else:
                    off = (off + w) & 0xFFFF
                    relocs.append(RelocationEntry(offset=off, segment=seg))
    else:
        rpos = stub_base + _LZ09_RELOC_OFFSET
        if rpos > end_limit:
            raise ValueError("Truncated LZ09 relocation table")
        sec = 0
        while rpos + 2 <= end_limit and sec < 16:
            cnt = struct.unpack_from("<H", raw, rpos)[0]
            rpos += 2
            if rpos + cnt * 2 > end_limit:
                break
            for _ in range(cnt):
                off = struct.unpack_from("<H", raw, rpos)[0]
                rpos += 2
                relocs.append(RelocationEntry(offset=off, segment=sec * 0x1000))
            sec += 1

    trailing = raw[header.image_end_offset :]
    return build_mz_executable(
        bytes(out),
        initial_cs=real_cs,
        initial_ip=real_ip,
        initial_ss=real_ss,
        initial_sp=real_sp,
        relocations=relocs,
        overlay_number=header.overlay_number,
        trailing_data=trailing,
    )


class _LZBitWriter:
    """Bit-stream writer matching Fabrice Bellard LZEXE 0.90/0.91 reload semantics."""

    def __init__(self) -> None:
        self.buf = bytearray(2)
        self.flag_pos = 0
        self.flags = 0
        self.bit_count = 0

    def put_bit(self, bit: int) -> None:
        if bit:
            self.flags |= 1 << self.bit_count
        self.bit_count += 1
        if self.bit_count == 16:
            struct.pack_into("<H", self.buf, self.flag_pos, self.flags)
            self.flag_pos = len(self.buf)
            self.buf.extend(b"\x00\x00")
            self.flags = 0
            self.bit_count = 0

    def put_byte(self, val: int) -> None:
        self.buf.append(val & 0xFF)

    def finish(self) -> bytes:
        self.put_bit(0)
        self.put_bit(1)
        self.put_byte(0)
        self.put_byte(0)
        self.put_byte(0)
        struct.pack_into("<H", self.buf, self.flag_pos, self.flags)
        return bytes(self.buf)


def _lzexe_compress(data: bytes) -> bytes:
    """Compress payload bytes using Fabrice Bellard LZEXE 0.91 LZSS format."""
    bw = _LZBitWriter()
    n = len(data)
    head3: dict[int, list[int]] = {}
    last2: dict[int, int] = {}
    max_chain = 16

    def _index_pos(p: int) -> None:
        if p + 2 <= n:
            last2[(data[p] << 8) | data[p + 1]] = p
        if p + 3 <= n:
            k3 = (data[p] << 16) | (data[p + 1] << 8) | data[p + 2]
            bucket = head3.get(k3)
            if bucket is None:
                head3[k3] = [p]
            else:
                bucket.append(p)
                if len(bucket) > max_chain:
                    del bucket[:-max_chain]

    pos = 0
    while pos < n:
        best_len = 0
        best_dist = 0
        max_avail = min(256, n - pos)

        # Fast RLE check (distance 1)
        if pos >= 1 and max_avail >= 2 and data[pos] == data[pos - 1]:
            m = 1
            b0 = data[pos]
            while m < max_avail and data[pos + m] == b0:
                m += 1
            if m >= 2:
                best_len = m
                best_dist = 1

        # Long matches (length >= 3, distance 1..8192)
        if best_len < max_avail and pos + 3 <= n:
            k3 = (data[pos] << 16) | (data[pos + 1] << 8) | data[pos + 2]
            bucket = head3.get(k3)
            if bucket:
                for cand in reversed(bucket):
                    dist = pos - cand
                    if dist > 8192:
                        break
                    if dist <= 0:
                        continue
                    # Quick prefix filter before scanning forward
                    if best_len >= 3 and data[cand + best_len] != data[pos + best_len]:
                        continue
                    m = 3
                    while m < max_avail and data[cand + m] == data[pos + m]:
                        m += 1
                    if m > best_len:
                        best_len = m
                        best_dist = dist
                        if best_len == max_avail:
                            break

        # Short 2-byte match fallback (distance 1..256)
        if best_len < 2 and pos + 2 <= n:
            k2 = (data[pos] << 8) | data[pos + 1]
            cand2 = last2.get(k2)
            if cand2 is not None:
                dist = pos - cand2
                if 1 <= dist <= 256:
                    best_len = 2
                    best_dist = dist

        if best_len >= 2 and (best_len <= 5 and best_dist <= 256):
            lcode = best_len - 2
            bw.put_bit(0)
            bw.put_bit(0)
            bw.put_bit((lcode >> 1) & 1)
            bw.put_bit(lcode & 1)
            bw.put_byte(256 - best_dist)
            step = best_len
        elif best_len >= 3:
            raw_span = 0x2000 - best_dist
            b0 = raw_span & 0xFF
            hi5 = (raw_span >> 8) & 0x1F
            bw.put_bit(0)
            bw.put_bit(1)
            if best_len <= 9:
                bw.put_byte(b0)
                bw.put_byte((hi5 << 3) | (best_len - 2))
            else:
                bw.put_byte(b0)
                bw.put_byte(hi5 << 3)
                bw.put_byte(best_len - 1)
            step = best_len
        else:
            bw.put_bit(1)
            bw.put_byte(data[pos])
            step = 1

        for p in range(pos, pos + step):
            _index_pos(p)
        pos += step

    return bw.finish()


def _encode_lz91_relocs(relocs: list[RelocationEntry]) -> bytes:
    """Encode MZ relocations into LZEXE 0.91 delta relocation stream."""
    lin_offsets = sorted({r.linear_offset() for r in relocs})
    out = bytearray()
    seg = 0
    off = 0

    for lin in lin_offsets:
        if lin < 0 or lin >= 0x100000:
            raise ValueError(f"Relocation linear offset 0x{lin:X} out of 20-bit DOS range")
        while lin >= (seg << 4) + 0x10000:
            out.extend(b"\x00\x00\x00")
            seg = (seg + 0x0FFF) & 0xFFFF
        target_off = lin - (seg << 4)
        delta = (target_off - off) & 0xFFFF
        if delta == 0:
            raise ValueError(
                f"Cannot encode LZ91 relocation at linear offset 0x{lin:X} with zero offset delta"
            )
        if delta <= 0xFF:
            out.append(delta)
        else:
            out.append(0)
            out.extend(struct.pack("<H", delta))
        off = target_off

    out.extend(b"\x00\x01\x00")
    return bytes(out)


def pack_mz_with_lzexe91(unpacked_mz: bytes) -> bytes:
    """Pack an unpacked DOS MZ executable using Fabrice Bellard LZEXE 0.91 format."""
    hdr = parse_mz_header(unpacked_mz)
    orig_relocs = parse_relocations(unpacked_mz, hdr)
    image = unpacked_mz[hdr.header_size : hdr.image_end_offset]
    trailing = unpacked_mz[hdr.image_end_offset :]

    comp_stream = _lzexe_compress(image)
    pad_len = (-len(comp_stream)) % 16
    padded_comp = comp_stream + (b"\x00" * pad_len)
    comp_paras = len(padded_comp) // 16

    reloc_bytes = _encode_lz91_relocs(orig_relocs)
    dec_size = _LZ91_RELOC_OFFSET + len(reloc_bytes)

    info_table = struct.pack(
        "<8H",
        hdr.initial_ip & 0xFFFF,
        hdr.initial_cs & 0xFFFF,
        hdr.initial_sp & 0xFFFF,
        hdr.initial_ss & 0xFFFF,
        comp_paras & 0xFFFF,
        0x10,
        dec_size & 0xFFFF,
        0,
    )
    stub_code = (b"\xB4\x4C\xCD\x21").ljust(_LZ91_RELOC_OFFSET - 16, b"\x90")
    stub = info_table + stub_code + reloc_bytes

    packed_raw = bytearray(
        build_mz_executable(
            code_image=padded_comp + stub,
            initial_cs=comp_paras & 0xFFFF,
            initial_ip=0x10,
            initial_ss=comp_paras & 0xFFFF,
            initial_sp=(dec_size + 0x80) & 0xFFFF,
            relocations=[],
            overlay_number=hdr.overlay_number,
            trailing_data=trailing,
        )
    )
    packed_raw[0x1C:0x20] = b"LZ91"
    return bytes(packed_raw)


# ---------------------------------------------------------------------------
# Registry integration and file helper
# ---------------------------------------------------------------------------


def register_builtin_unpackers(registry: UnpackerRegistry) -> None:
    """Register built-in Microsoft EXEPACK and LZEXE 0.90/0.91 unpackers on `registry`."""
    existing = {p.name for p in getattr(registry, "_plugins", [])}
    if "EXEPACK" not in existing:
        registry.register("EXEPACK", detect_exepack, unpack_exepack)
    if "LZEXE" not in existing:
        registry.register("LZEXE", detect_lzexe, unpack_lzexe)


def unpack_mz_file(
    in_path: str | Path,
    out_path: str | Path | None = None,
    *,
    registry: UnpackerRegistry | None = None,
) -> dict[str, Any]:
    """Detect and statically unpack a packed DOS MZ file, optionally writing the unpacked binary."""
    in_p = Path(in_path)
    orig_raw = in_p.read_bytes()
    orig_hdr = parse_mz_header(orig_raw)

    reg = registry if registry is not None else UnpackerRegistry()
    register_builtin_unpackers(reg)

    current_raw = orig_raw
    current_hdr = orig_hdr
    layers: list[str] = []
    detected_sig: str | None = None

    for _ in range(8):
        next_raw, pname, did_unpack = reg.try_unpack(current_raw, current_hdr)
        if did_unpack:
            if pname:
                layers.append(pname)
            current_raw = next_raw
            current_hdr = parse_mz_header(current_raw)
        else:
            if not layers:
                detected_sig = pname
            break

    if not layers and detected_sig is None:
        detected_sig = detect_known_packer_signature(current_raw, current_hdr)

    was_unpacked = len(layers) > 0
    packer_detected = layers[0] if was_unpacked else detected_sig

    written_path: str | None = None
    if out_path is not None:
        out_p = Path(out_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(current_raw)
        written_path = str(out_p)

    return {
        "in_path": str(in_p),
        "out_path": written_path,
        "packer_detected": packer_detected,
        "unpacked": was_unpacked,
        "layers": layers,
        "input_size": len(orig_raw),
        "output_size": len(current_raw),
        "input_image_size": orig_hdr.image_size,
        "output_image_size": current_hdr.image_size,
        "relocation_count": current_hdr.reloc_count,
        "entry_point": f"{current_hdr.initial_cs:04X}:{current_hdr.initial_ip:04X}",
        "trailing_bytes": max(0, len(current_raw) - current_hdr.image_end_offset),
        "mz_header": current_hdr.to_dict(),
    }


__all__ = [
    "detect_exepack",
    "unpack_exepack",
    "pack_mz_with_exepack",
    "detect_lzexe",
    "unpack_lzexe",
    "pack_mz_with_lzexe91",
    "register_builtin_unpackers",
    "unpack_mz_file",
]
