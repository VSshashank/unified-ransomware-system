"""git's packfile and pack index as validated containers.

Registered 2026-12-11 after the benign soak, once the shared-read fix let git
actually run in the protected path: about 1,830 pack and index writes an hour
were flagged as encryption, and git itself was suspended once an hour
(docs/LIMITATIONS.md §27). These tests pin both sides: what it clears, and what
it does not stop.
"""

from __future__ import annotations

import hashlib
import struct
import sys
import time
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import containers  # noqa: E402
import detection  # noqa: E402
from _arms import ARM_A, score, write  # noqa: E402

REPO_PACKS = Path(__file__).resolve().parents[3] / ".git" / "objects" / "pack"
HEAD = detection.ENTROPY_SAMPLE_BYTES


def noise(tag: str, size: int) -> bytes:
    return hashlib.shake_256(tag.encode()).digest(size)


def object_header(kind: int, size: int) -> bytes:
    byte = (kind << 4) | (size & 0x0F)
    size >>= 4
    out = bytearray()
    while size:
        out.append(byte | 0x80)
        byte = size & 0x7F
        size >>= 7
    out.append(byte)
    return bytes(out)


def pack_of(blobs: list[bytes], level: int = 6) -> bytes:
    """A version-2 pack of blobs, each one zlib stream, SHA-1 trailer."""
    body = b"PACK" + struct.pack(">II", 2, len(blobs))
    for blob in blobs:
        body += object_header(3, len(blob)) + zlib.compress(blob, level)
    return body + hashlib.sha1(body).digest()


def index_of(blobs: list[bytes], pack: bytes) -> bytes:
    """The version-2 index git would write for `pack_of(blobs)`."""
    entries, offset = [], 12
    for blob in blobs:
        packed = object_header(3, len(blob)) + zlib.compress(blob, 6)
        name = hashlib.sha1(b"blob %d\x00" % len(blob) + blob).digest()
        entries.append((name, zlib.crc32(packed), offset))
        offset += len(packed)
    entries.sort()
    fanout = [sum(1 for name, _, _ in entries if name[0] <= i) for i in range(256)]
    body = b"\xfftOc" + struct.pack(">I", 2) + struct.pack(">256I", *fanout)
    body += b"".join(name for name, _, _ in entries)
    body += b"".join(struct.pack(">I", crc) for _, crc, _ in entries)
    body += b"".join(struct.pack(">I", off) for _, _, off in entries)
    body += pack[-20:]
    return body + hashlib.sha1(body).digest()


def status(data: bytes) -> str:
    container = detection.identify_container(data[:16])
    return containers.container_status(data[:HEAD], data[-containers.CONTAINER_TAIL_BYTES:],
                                       container, len(data))


BLOBS = [noise(f"blob{i}", 3_000 + 97 * i) for i in range(40)]
PACK = pack_of(BLOBS)
# An index is 28 bytes an object; 200 objects make one longer than 4 KiB.
INDEX_BLOBS = [noise(f"small{i}", 200) for i in range(200)]
INDEX = index_of(INDEX_BLOBS, pack_of(INDEX_BLOBS))


def test_both_headers_are_recognised():
    assert detection.identify_container(PACK[:16]) == "git-pack"
    assert detection.identify_container(INDEX[:16]) == "git-idx"


def test_a_pack_of_incompressible_blobs_is_not_flagged(tmp_path):
    """The soak's case: a pack whose objects are already compressed content."""
    result = score(write(tmp_path, "pack-x.pack", PACK), ARM_A)
    assert result["container_format"] == "git-pack"
    assert result["container_status"] == containers.VALID
    assert result["suspicious"] is False, result["reason"]


def test_an_index_validates(tmp_path):
    assert status(INDEX) == containers.VALID
    result = score(write(tmp_path, "pack-x.idx", INDEX), ARM_A)
    assert result["suspicious"] is False, result["reason"]


@pytest.mark.parametrize("data", [PACK, INDEX], ids=["pack", "idx"])
def test_every_truncation_is_incomplete_never_forged(data):
    """`index-pack` receiving a clone, `pack-objects` during gc: the Monitor sees
    the file part-written. That must not read as a forgery."""
    for cut in range(4, len(data), 97):
        assert status(data[:cut]) == containers.INCOMPLETE, cut


@pytest.mark.parametrize("data", [PACK, INDEX], ids=["pack", "idx"])
@pytest.mark.parametrize("keep", [4, 512, 4096])
def test_keeping_the_header_and_encrypting_the_rest_is_forged(data, keep):
    attacked = data[:keep] + noise("ciphertext", len(data) - keep)
    assert status(attacked) == containers.FORGED


def test_a_forged_pack_is_flagged_end_to_end(tmp_path):
    attacked = PACK[:512] + noise("ciphertext", len(PACK) - 512)
    result = score(write(tmp_path, "pack-x.pack", attacked), ARM_A)
    assert result["container_status"] == containers.FORGED
    assert result["suspicious"] is True


@pytest.mark.parametrize("data", [PACK, INDEX], ids=["pack", "idx"])
def test_one_flipped_bit_is_forged(data):
    flipped = bytearray(data)
    flipped[len(data) // 2] ^= 0x01
    assert status(bytes(flipped)) == containers.FORGED


def test_bytes_after_a_complete_pack_are_forged():
    assert status(PACK + noise("tail", 4096)) == containers.FORGED


def test_a_delta_whose_base_is_before_the_pack_is_forged():
    body = b"PACK" + struct.pack(">II", 2, 1) + object_header(6, 5) + b"\x7f" + zlib.compress(b"hello")
    data = body + hashlib.sha1(body).digest() + b"x"  # break the trailer so the walk decides
    assert status(data) == containers.FORGED


def test_stored_deflate_around_ciphertext_is_valid(tmp_path):
    """What this does not stop, pinned: ciphertext wrapped in stored deflate
    blocks inside a well-formed pack is a well-formed pack. The same class as
    `zlib.compress(ciphertext)` behind the zlib validator (LIMITATIONS §24)."""
    data = pack_of([noise("ciphertext", 60_000)], level=0)
    assert status(data) == containers.VALID


def test_only_the_head_sample_is_walked_past_one_mebibyte():
    """What this does not stop, pinned: a pack larger than the 1 MiB head sample
    with only its remainder encrypted reads VALID - the trailer's SHA-1 cannot be
    checked without reading the whole file on the detection path."""
    big = pack_of([noise(f"b{i}", 50_000) for i in range(40)])
    assert len(big) > HEAD
    attacked = big[:HEAD] + noise("ciphertext", len(big) - HEAD)
    assert status(attacked) == containers.VALID


def test_the_model_features_do_not_see_git_as_a_container():
    """Deliberate: the escalation model was trained with git packs counted as
    headerless. Registering them in its features without retraining would feed
    it inputs it never saw; the rule changes, the model's view does not."""
    import escalation
    vec = escalation.vector({"magic_bytes": "5041434B00000002", "shannon_entropy": 7.9,
                             "file_size": 4096})
    assert vec[escalation.FEATURE_ORDER.index("has_container_header")] == 0.0


def test_the_validator_is_cheap():
    data = pack_of([noise(f"c{i}", 30_000) for i in range(30)])
    started = time.perf_counter()
    for _ in range(20):
        status(data)
    assert (time.perf_counter() - started) / 20 < 0.02


@pytest.mark.skipif(not REPO_PACKS.is_dir(), reason="no packs in this checkout")
def test_this_repositorys_own_packs_validate():
    files = sorted(p for p in REPO_PACKS.iterdir() if p.suffix in (".pack", ".idx"))
    if not files:
        pytest.skip("no packs in this checkout")
    for path in files:
        assert status(path.read_bytes()) == containers.VALID, path.name


# ------------------------------------------------ the read race (LIMITATIONS §27)

def test_magic_and_size_come_from_the_bytes_that_were_measured(tmp_path):
    """The magic read found the file empty and the stat said 0 bytes; by the
    sample read git had written its pack. All three must describe one read."""
    path = tmp_path / "tmp_pack_ab"
    path.write_bytes(PACK)
    magic, size, head, tail = detection.consistent_sample(str(path), b"", 0)
    assert magic == PACK[:detection.MAGIC_BYTES_READ]
    assert size == len(PACK)
    assert tail == head == PACK


def test_a_file_that_grew_past_the_sample_is_restated_and_tailed(tmp_path):
    big = pack_of([noise(f"g{i}", 50_000) for i in range(40)])
    path = tmp_path / "tmp_pack_cd"
    path.write_bytes(big)
    magic, size, head, tail = detection.consistent_sample(str(path), b"", 0)
    assert size == len(big)
    assert len(head) == HEAD
    assert tail == big[-containers.CONTAINER_TAIL_BYTES:]
    assert detection.identify_container(magic) == "git-pack"


def test_the_monitor_does_not_flag_a_pack_written_between_its_reads(tmp_path, monkeypatch):
    """End to end, the race the soak hit 31 times in two hours: an empty file
    at the magic read and the stat, a written pack by the sample read."""
    import queue

    import app as monitor_app

    monkeypatch.setattr(monitor_app, "_work", queue.Queue())
    monitor_app.EVENTS.clear()
    monitor_app._SEEN_FILES.clear()
    monitor_app.ENTROPY_HISTORY.clear()

    path = tmp_path / "tmp_pack_ef"
    path.write_bytes(b"")
    original = detection.read_sample

    def git_writes_first(file_path, retry=True):
        path.write_bytes(PACK)
        return original(file_path, retry=retry)

    monkeypatch.setattr(detection, "read_sample", git_writes_first)
    event = monitor_app.handle_event(str(path), "created")
    monitor_app.EVENTS.clear()
    monitor_app._SEEN_FILES.clear()
    monitor_app.ENTROPY_HISTORY.clear()

    assert event["container_format"] == "git-pack"
    assert event["suspicious"] is False, event["reason"]
