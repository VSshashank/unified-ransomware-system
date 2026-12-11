"""Bare zlib streams (RFC 1950) as a validated container.

Registered 2026-12-11 after the benign soak: every loose git object is a zlib
stream, and the rule flagged 393 of 400 of this repository's own objects as
encryption. These tests pin both sides of the change - what it clears, and what
it does not stop - so neither is discovered later by reading a report.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import containers  # noqa: E402
import detection  # noqa: E402
from _arms import ARM_A, ARM_C, score, write  # noqa: E402

REPO = Path(__file__).resolve().parents[3]


def ciphertext(tag: str, size: int = 50_000) -> bytes:
    return hashlib.shake_256(tag.encode()).digest(size)


def prose(size: int = 50_000) -> bytes:
    line = b"The quarterly report covers revenue, staffing and the move to the new office. "
    return (line * (size // len(line) + 1))[:size]


def git_object(content: bytes) -> bytes:
    """What `git hash-object -w` writes: zlib over "blob <n>\\0" + content."""
    return zlib.compress(b"blob %d\x00" % len(content) + content)


@pytest.mark.parametrize("level", [1, 6, 9])
def test_every_zlib_header_level_is_recognised(level):
    stream = zlib.compress(prose(), level)
    assert detection.identify_container(stream[:4]) == "zlib"


def test_a_git_object_of_already_compressed_content_is_not_flagged(tmp_path):
    """The case the soak found: a git object of a PNG or a .gz is ~8 bits/byte."""
    inner = zlib.compress(prose(200_000), 9) + ciphertext("noise", 30_000)
    path = write(tmp_path, "3420054c49f8cbb3da1b75c9794fa955f0e51c", git_object(inner))
    result = score(path, ARM_A)
    assert result["container_format"] == "zlib"
    assert result["container_status"] == containers.VALID
    assert result["suspicious"] is False, result["reason"]


def test_real_git_objects_from_this_repository_are_cleared():
    objects = [p for p in (REPO / ".git" / "objects").glob("??/*") if p.is_file()]
    objects = [p for p in objects if p.stat().st_size >= 512][:200]
    if len(objects) < 20:
        pytest.skip("not enough loose objects in this checkout")
    flagged = [p.name for p in objects if score(p, ARM_A)["suspicious"]]
    # Was 393 of 400 before zlib was registered.
    assert len(flagged) <= len(objects) * 0.02, flagged[:5]


def test_ciphertext_that_happens_to_start_with_a_zlib_header_is_a_forgery(tmp_path):
    """4 in 65,536 ciphertexts begin with one of the four headers. They must
    not inherit the exemption: the inflate fails and the structure is forged."""
    path = write(tmp_path, "report.docx", b"\x78\x9c" + ciphertext("lucky"))
    result = score(path, ARM_A)
    assert result["container_format"] == "zlib"
    assert result["container_status"] == containers.FORGED
    assert result["suspicious"] is True
    assert result["signal"] == "structural_mismatch"


def test_a_header_with_a_bad_checksum_is_not_zlib_at_all(tmp_path):
    """0x78 0x00 fails the FCHECK arithmetic, so it is not even identified."""
    assert detection.identify_container(b"\x78\x00" + ciphertext("x", 8)) is None


def test_zlib_of_ciphertext_is_exempt_under_legacy_and_caught_under_ratio(tmp_path):
    """The trade-off, pinned. One stdlib call wraps ciphertext in a real stream.

    That was already true of gzip.compress(ciphertext), so this adds no new
    evasion class - but it is a second door of the same kind, and under the
    deployed `legacy` policy it is open. The `ratio` clause, which does not ship
    (D5), closes it: the stream compressed nothing.
    """
    path = write(tmp_path, "budget.xlsx", zlib.compress(ciphertext("wrapped")))
    legacy = score(path, ARM_A)
    assert legacy["container_status"] == containers.VALID
    assert legacy["suspicious"] is False  # the open door, under what ships

    ratio = score(path, ARM_C)
    assert ratio["suspicious"] is True, ratio["reason"]


def test_gzip_of_ciphertext_has_always_had_the_same_door(tmp_path):
    """Why the zlib door is not new: the gzip one is the same price."""
    import gzip
    path = write(tmp_path, "budget.xlsx", gzip.compress(ciphertext("wrapped")))
    assert score(path, ARM_A)["suspicious"] is False


def test_a_partially_encrypted_zlib_file_is_not_cleared_under_ratio(tmp_path):
    inner = prose(30_000) + ciphertext("tail", 30_000)
    path = write(tmp_path, "notes.txt", zlib.compress(inner, 0))  # stored blocks
    assert score(path, ARM_C)["suspicious"] is True


def test_compression_evidence_measures_a_zlib_stream():
    good = zlib.compress(prose())
    bad = zlib.compress(ciphertext("c"))
    assert containers.compression_evidence(good, good, "zlib", len(good))["compressed"] is True
    assert containers.compression_evidence(bad, bad, "zlib", len(bad))["compressed"] is False


def test_the_model_features_see_zlib_as_a_container():
    import escalation
    payload = {"magic_bytes": "789C0000", "shannon_entropy": 7.9, "file_size": 4096}
    vec = escalation.vector(payload)
    assert vec[escalation.FEATURE_ORDER.index("has_container_header")] == 1.0


def test_the_validator_is_cheap_on_a_large_object(tmp_path):
    """Bounded like gzip: never inflates more than _GZIP_PROBE_OUTPUT bytes."""
    import time
    data = zlib.compress(prose(20_000_000))
    started = time.perf_counter()
    for _ in range(20):
        containers.container_status(data[:65536], data[-65536:], "zlib", len(data))
    assert (time.perf_counter() - started) / 20 < 0.01


def test_git_hash_object_output_is_what_these_tests_assume(tmp_path):
    """Check the git_object() helper against git itself, if git is installed."""
    try:
        subprocess.run(["git", "init", "-q", str(tmp_path / "r")], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git not available")
    src = tmp_path / "f.txt"
    src.write_bytes(prose(5000))
    sha = subprocess.run(["git", "-C", str(tmp_path / "r"), "hash-object", "-w", str(src)],
                         check=True, capture_output=True, text=True).stdout.strip()
    real = (tmp_path / "r" / ".git" / "objects" / sha[:2] / sha[2:]).read_bytes()
    assert zlib.decompress(real) == zlib.decompress(git_object(prose(5000)))
