"""Compound File Binary (legacy .doc/.xls/.ppt) as a validated container.

Registered 2026-12-11 after Govdocs1: the rule flagged 92 of 971 real
government documents, every one an OLE compound file or a Flash file - 67 of
the 88 PowerPoint decks, which are mostly compressed pictures. These tests pin
both sides of the change: what it clears, and what it does not stop.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import containers  # noqa: E402
import detection  # noqa: E402
from _arms import ARM_A, score, write  # noqa: E402

GOVDOCS = Path(__file__).resolve().parents[3] / "data" / "govdocs1" / "000"
MAGIC = containers._OLE_MAGIC
FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
SECTOR = 512


def noise(tag: str, size: int) -> bytes:
    return hashlib.shake_256(tag.encode()).digest(size)


def dir_entry(name: str, kind: int, start: int, size: int) -> bytes:
    raw = name.encode("utf-16-le") + b"\x00\x00" if name else b""
    entry = raw.ljust(64, b"\x00")
    entry += struct.pack("<HBB", len(raw), kind, 1)               # name length, type, black
    entry += struct.pack("<III", FREE, FREE, FREE)                # left, right, child
    entry += b"\x00" * 16 + b"\x00" * 4 + b"\x00" * 16            # clsid, state, times
    entry += struct.pack("<IQ", start, size)
    return entry


def compound_file(payload: bytes, root_name: str = "Root Entry") -> bytes:
    """A minimal v3 compound file: header, one FAT sector, one directory sector,
    then `payload` as one stream in sectors 2.. - what a .ppt of pictures is."""
    n = (len(payload) + SECTOR - 1) // SECTOR
    assert 2 + n <= SECTOR // 4, "one FAT sector only"
    fat = [FATSECT, END] + [3 + i for i in range(n - 1)] + [END]
    fat += [FREE] * (SECTOR // 4 - len(fat))
    header = MAGIC + b"\x00" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6)
    header += b"\x00" * 6 + struct.pack("<IIII", 0, 1, 1, 0)       # dir sectors, FAT sectors, dir, txn
    header += struct.pack("<IIIII", 4096, END, 0, END, 0)          # cutoff, minifat, n, difat, n
    header += struct.pack("<I", 0) + struct.pack("<I", FREE) * 108
    assert len(header) == SECTOR
    root = dir_entry(root_name, 5, END, 0)
    stream = dir_entry("Pictures", 2, 2, len(payload))
    directory = (root + stream).ljust(SECTOR, b"\x00")
    body = payload.ljust(n * SECTOR, b"\x00")
    return header + struct.pack(f"<{SECTOR // 4}I", *fat) + directory + body


def test_the_header_is_recognised():
    assert detection.identify_container(compound_file(b"x" * 600)[:8]) == "ole"


def test_a_deck_of_compressed_pictures_is_not_flagged(tmp_path):
    """The case Govdocs1 found: a compound file whose content is ~8 bits/byte."""
    path = write(tmp_path, "deck.ppt", compound_file(noise("jpeg", 60_000)))
    result = score(path, ARM_A)
    assert result["container_format"] == "ole"
    assert result["container_status"] == containers.VALID
    assert result["suspicious"] is False, result["reason"]


def test_a_root_entry_not_named_root_entry_is_still_valid():
    """Real Govdocs1 files name the root "R"; the name is not what is checked."""
    data = compound_file(noise("p", 20_000), root_name="R")
    assert containers.container_status(data, data, "ole", len(data)) == containers.VALID


def test_keeping_the_512_byte_header_and_encrypting_the_rest_is_forged(tmp_path):
    data = compound_file(noise("jpeg", 60_000))
    attacked = data[:512] + noise("ciphertext", len(data) - 512)
    result = score(write(tmp_path, "deck.ppt", attacked), ARM_A)
    assert result["container_status"] == containers.FORGED
    assert result["suspicious"] is True


def test_ciphertext_behind_an_ole_magic_is_forged():
    data = MAGIC + noise("c", 40_000)
    assert containers.container_status(data, data, "ole", len(data)) == containers.FORGED


def test_a_wrong_byte_order_mark_is_forged():
    data = bytearray(compound_file(noise("p", 5_000)))
    data[28:30] = b"\xff\xfe"  # stored little-endian as FE FF; reversed here
    assert containers.container_status(bytes(data), bytes(data), "ole", len(data)) == containers.FORGED


def test_unreachable_structure_is_forged_not_trusted():
    """Pinned choice: when neither a FAT sector nor the directory is in the head
    or tail sample, the answer is FORGED. `legacy` exempts anything that is not
    FORGED, so "could not look" would exempt a header-preserving encryptor."""
    data = compound_file(noise("p", 5_000))
    huge = 50 * 1024 * 1024
    header = bytearray(data[:512])
    struct.pack_into("<I", header, 48, 40_000)    # directory deep in the middle
    struct.pack_into("<I", header, 76, 40_001)    # and the FAT next to it
    tail = noise("t", 65536)
    assert containers.container_status(bytes(header) + noise("h", 1 << 20), tail, "ole", huge) \
        == containers.FORGED


def test_format_aware_encryption_of_stream_contents_is_exempt_under_legacy(tmp_path):
    """What this does not stop, pinned: header, FAT and directory kept, stream
    contents encrypted. A VALID container, exempt under `legacy` - the same class
    as an encrypted member inside a valid ZIP (LIMITATIONS §25)."""
    plain = compound_file(b"Quarterly figures. " * 3000)
    attacked = plain[:3 * SECTOR] + noise("ciphertext", len(plain) - 3 * SECTOR)
    result = score(write(tmp_path, "report.doc", attacked), ARM_A)
    assert result["container_status"] == containers.VALID
    assert result["suspicious"] is False


def test_the_model_features_see_ole_as_a_container():
    import escalation
    vec = escalation.vector({"magic_bytes": "D0CF11E0A1B11AE1", "shannon_entropy": 7.9,
                             "file_size": 4096})
    assert vec[escalation.FEATURE_ORDER.index("has_container_header")] == 1.0


def test_the_validator_is_cheap(tmp_path):
    import time
    data = compound_file(noise("p", 60_000))
    started = time.perf_counter()
    for _ in range(50):
        containers.container_status(data, data, "ole", len(data))
    assert (time.perf_counter() - started) / 50 < 0.01


@pytest.mark.skipif(not GOVDOCS.is_dir(), reason="Govdocs1 thread 000 not downloaded")
def test_real_govdocs_compound_files_validate():
    files = [p for p in sorted(GOVDOCS.iterdir())
             if p.stat().st_size >= 512 and p.read_bytes()[:8] == MAGIC]
    assert len(files) > 200
    forged = [p.name for p in files if score(p, ARM_A)["container_status"] != containers.VALID]
    # 1 of 259 on 2026-12-11: 000994.ppt, whose FAT and directory both lie
    # outside the head and tail samples.
    assert len(forged) <= len(files) // 100, forged
