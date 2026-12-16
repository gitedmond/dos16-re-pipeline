"""16-bit DOS MZ executable parser, relocation engine, and pluggable unpacker hooks."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from typing import Callable

from dos16re.models import MZHeader, RelocationEntry


@dataclass
class UnpackerPlugin:
    """A pluggable DOS executable packer detector and unpacker."""

    name: str
    detect: Callable[[bytes, MZHeader], bool]
    unpack: Callable[[bytes, MZHeader], bytes]


class UnpackerRegistry:
    """Registry for DOS packer detectors and unpackers."""

    def __init__(self) -> None:
        self._plugins: list[UnpackerPlugin] = []
        self._register_defaults()

    def register(
        self,
        name: str,
        detect: Callable[[bytes, MZHeader], bool],
        unpack: Callable[[bytes, MZHeader], bytes],
    ) -> None:
        self._plugins.append(UnpackerPlugin(name=name, detect=detect, unpack=unpack))

    def detect(self, raw: bytes, header: MZHeader) -> str | None:
        for plugin in self._plugins:
            if plugin.detect(raw, header):
                return plugin.name
        return detect_known_packer_signature(raw, header)

    def try_unpack(self, raw: bytes, header: MZHeader) -> tuple[bytes, str | None, bool]:
        """Attempt to detect and unpack a packed DOS MZ image.

        Returns `(image_bytes, detected_packer_name, was_unpacked)`.
        """
        for plugin in self._plugins:
            if plugin.detect(raw, header):
                unpacked = plugin.unpack(raw, header)
                return unpacked, plugin.name, True
        sig = detect_known_packer_signature(raw, header)
        return raw, sig, False

    def _register_defaults(self) -> None:
        # Built-in reference unpacker for ZPK1 packed DOS test images (simulates PKLITE/LZEXE wrapping)
        def _detect_zpk1(raw: bytes, header: MZHeader) -> bool:
            img = raw[header.header_size : header.image_end_offset]
            return b"ZPK1" in img[:64]

        def _unpack_zpk1(raw: bytes, header: MZHeader) -> bytes:
            img = raw[header.header_size : header.image_end_offset]
            idx = img.find(b"ZPK1")
            if idx < 0 or idx + 8 > len(img):
                raise ValueError("Corrupt ZPK1 packed DOS payload")
            comp_len = struct.unpack_from("<I", img, idx + 4)[0]
            comp_payload = img[idx + 8 : idx + 8 + comp_len]
            unpacked_mz = zlib.decompress(comp_payload)
            trailing = raw[header.image_end_offset :]
            if trailing and not unpacked_mz.endswith(trailing):
                return unpacked_mz + trailing
            return unpacked_mz

        self.register("ZPK1", _detect_zpk1, _unpack_zpk1)
        from dos16re.ingest.unpackers import register_builtin_unpackers

        register_builtin_unpackers(self)


def detect_known_packer_signature(raw: bytes, header: MZHeader) -> str | None:
    """Detect historical or custom 16-bit DOS packers (reports packer name; does not unpack unknown packers)."""
    header_area = raw[: min(len(raw), max(header.header_size, 0x40))]
    entry_linear = header.header_size + ((header.initial_cs & 0xFFFF) << 4) + (header.initial_ip & 0xFFFF)
    stub = raw[entry_linear : entry_linear + 96] if 0 <= entry_linear < len(raw) else b""

    if b"PKLITE" in header_area or b"PKlite" in header_area:
        return "PKLITE"
    if b"LZ91" in header_area or b"LZ09" in header_area:
        return "LZEXE"
    if b"UPX!" in raw[: min(len(raw), 1024)]:
        return "UPX"
    if b"RB" == raw[0x1C:0x1E] and b"EXEPACK" in stub:
        return "EXEPACK"
    if b"dlz" in header_area or b"DIET" in stub:
        return "DIET"
    if b"PACKED" in header_area or b"CUSTOMPK" in header_area or b"CUSTPK" in stub:
        return "UNKNOWN_CUSTOM_PACKER"

    # Structural packed-root heuristics: entropy + missing/odd relocation table (catches signatureless packers)
    mz_img = raw[header.header_size : header.image_end_offset]
    if len(mz_img) >= 512 and b"ZPK1" not in mz_img[:64]:
        ent = _shannon_entropy(mz_img)
        odd_reloc_table = header.reloc_count > 0 and (
            header.reloc_table_offset < 0x1C
            or header.reloc_table_offset + header.reloc_count * 4 > header.header_size
        )
        if odd_reloc_table and ent >= 5.5:
            return "PACKED_ODD_RELOC_TABLE"
        if header.reloc_count == 0 and ent >= 6.0:
            return "PACKED_NO_RELOCS_HIGH_ENTROPY"
        if header.reloc_count <= 1 and len(mz_img) >= 4096 and ent >= 6.2:
            return "PACKED_SPARSE_RELOCS_HIGH_ENTROPY"
        if ent >= 7.2:
            return "HIGH_ENTROPY_PACKED"

    return None


def _shannon_entropy(data: bytes) -> float:
    import math

    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def packer_advice(
    packer_name: str | None,
    was_unpacked: bool,
    *,
    has_trailing_overlays: bool = False,
) -> tuple[str, str]:
    """Return `(packer_status, human_message)` cleanly stating 'packed, use a dump' and capture instructions."""
    if packer_name is None:
        return "unpacked", "Unpacked MZ image."
    if was_unpacked:
        return "unpacked_hook", f"Unpacked via registered hook ({packer_name})."
    if has_trailing_overlays:
        return (
            "packed_use_dump",
            f"Pocket Soft RTLink packed root detected ({packer_name}), use a dump — "
            "take a dump after the first overlay loads (DOSBox-X: MEMDUMPBIN 0000:0000 100000) and run `dos16re build-manifest`.",
        )
    return (
        "packed_use_dump",
        f"packed ({packer_name}), use a dump — take a dump after the first overlay loads "
        "(DOSBox-X: MEMDUMPBIN 0000:0000 100000) and run `dos16re build-manifest`.",
    )


def parse_mz_header(raw: bytes) -> MZHeader:
    """Parse the 28-byte DOS MZ header from raw executable bytes."""
    if len(raw) < 28:
        raise ValueError(f"File too small ({len(raw)} bytes) to contain a DOS MZ header")
    fields = struct.unpack_from("<2s13H", raw, 0)
    sig = fields[0]
    if sig not in (b"MZ", b"ZM"):
        raise ValueError(f"Invalid DOS MZ signature: {sig!r}")
    hdr = MZHeader(
        signature=sig,
        bytes_in_last_page=fields[1],
        pages_in_file=fields[2],
        reloc_count=fields[3],
        header_paragraphs=fields[4],
        min_alloc=fields[5],
        max_alloc=fields[6],
        initial_ss=fields[7],
        initial_sp=fields[8],
        checksum=fields[9],
        initial_ip=fields[10],
        initial_cs=fields[11],
        reloc_table_offset=fields[12],
        overlay_number=fields[13],
    )
    if hdr.header_size < 28 or hdr.header_size > len(raw):
        raise ValueError(
            f"Malformed or truncated DOS MZ header: header_size={hdr.header_size} exceeds file size {len(raw)}"
        )
    if hdr.pages_in_file == 0:
        raise ValueError("Malformed DOS MZ header: pages_in_file is 0")
    return hdr


def parse_relocations(raw: bytes, header: MZHeader) -> list[RelocationEntry]:
    """Parse DOS MZ relocation entries."""
    entries: list[RelocationEntry] = []
    pos = header.reloc_table_offset
    for _ in range(header.reloc_count):
        if pos + 4 > len(raw):
            break
        off, seg = struct.unpack_from("<HH", raw, pos)
        entries.append(RelocationEntry(offset=off, segment=seg))
        pos += 4
    return entries


def apply_relocations(
    image: bytes,
    relocations: list[RelocationEntry],
    load_segment: int,
) -> bytes:
    """Apply DOS MZ segment relocations for a given base load segment."""
    buf = bytearray(image)
    for rel in relocations:
        lin = rel.linear_offset()
        if 0 <= lin <= len(buf) - 2:
            val = struct.unpack_from("<H", buf, lin)[0]
            struct.pack_into("<H", buf, lin, (val + load_segment) & 0xFFFF)
    return bytes(buf)


def build_mz_executable(
    code_image: bytes,
    initial_cs: int = 0,
    initial_ip: int = 0,
    initial_ss: int = 0,
    initial_sp: int = 0xFFFE,
    relocations: list[RelocationEntry] | None = None,
    overlay_number: int = 0,
    trailing_data: bytes = b"",
) -> bytes:
    """Build a valid 16-bit DOS MZ executable (useful for test fixtures and repacking)."""
    relocs = relocations or []
    reloc_offset = 0x1C
    raw_header_len = reloc_offset + len(relocs) * 4
    header_paragraphs = (raw_header_len + 15) // 16
    if header_paragraphs < 2:
        header_paragraphs = 2
    header_size = header_paragraphs * 16

    mz_total = header_size + len(code_image)
    pages = (mz_total + 511) // 512
    last_page = mz_total % 512

    hdr = struct.pack(
        "<2s13H",
        b"MZ",
        last_page,
        pages,
        len(relocs),
        header_paragraphs,
        0x10,
        0xFFFF,
        initial_ss & 0xFFFF,
        initial_sp & 0xFFFF,
        0,
        initial_ip & 0xFFFF,
        initial_cs & 0xFFFF,
        reloc_offset,
        overlay_number & 0xFFFF,
    )
    reloc_bytes = b"".join(struct.pack("<HH", r.offset, r.segment) for r in relocs)
    padded_header = (hdr + reloc_bytes).ljust(header_size, b"\x00")
    return padded_header + code_image + trailing_data


def pack_mz_with_zpk1(unpacked_mz: bytes) -> bytes:
    """Wrap an MZ executable with the ZPK1 test packer (preserving any trailing overlays)."""
    hdr = parse_mz_header(unpacked_mz)
    mz_part = unpacked_mz[: hdr.image_end_offset]
    trailing = unpacked_mz[hdr.image_end_offset :]
    compressed = zlib.compress(mz_part, level=9)
    # Tiny real-mode stub header + ZPK1 marker + compressed payload
    stub = b"\xEB\x08" + b"ZPK1" + struct.pack("<I", len(compressed)) + compressed
    return build_mz_executable(
        code_image=stub,
        initial_cs=0,
        initial_ip=0,
        initial_ss=hdr.initial_ss,
        initial_sp=hdr.initial_sp,
        trailing_data=trailing,
    )


DEFAULT_UNPACKER_REGISTRY = UnpackerRegistry()
