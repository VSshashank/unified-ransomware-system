"""Entropy, magic bytes and classification - the detection core.

Covers TC-02 (ransomware-style encryption is flagged) and TC-03 (legitimate
compression is not), which is the false-positive mitigation the design doc
requires alongside raw entropy.
"""

import gzip
import io
import os
import time
import zipfile
import zlib

import pytest

import detection
from detection import (
    DEFAULT_ENTROPY_THRESHOLD,
    calculate_entropy,
    classify,
    entropy_of,
    get_magic_bytes,
    identify_container,
    looks_unreadable,
    read_magic,
    sha256_file,
)


# --------------------------------------------------------------------- entropy


def test_differential_entropy_reports_no_rise_for_a_file_seen_once():
    """First sighting has no baseline. None means "no evidence", not "no rise"."""
    history = detection.EntropyHistory()
    assert history.observe("/watch/report.docx", 4.5, 8192) is None


def test_differential_entropy_measures_the_rise_on_the_second_reading():
    history = detection.EntropyHistory()
    history.observe("/watch/report.docx", 4.5, 8192)
    assert history.observe("/watch/report.docx", 7.98, 8192) == pytest.approx(3.48)


def test_differential_entropy_compares_against_the_lowest_reading_not_the_last():
    """An encryptor writing in passes would otherwise walk entropy up in steps
    small enough that no single delta looks like a rise."""
    history = detection.EntropyHistory()
    for entropy in (4.5, 5.6, 6.7):
        history.observe("/watch/report.docx", entropy, 8192)

    assert history.observe("/watch/report.docx", 7.9, 8192) == pytest.approx(3.4)


def test_an_empty_file_never_becomes_a_baseline():
    """Watchdog reports a creation the moment the file exists, usually at zero
    bytes. Without this, every file ever written "rose" from 0.0 and creating an
    archive looked exactly like encrypting one."""
    history = detection.EntropyHistory()
    history.observe("/watch/new.zip", 0.0, 0)
    assert history.observe("/watch/new.zip", 7.95, 262144) is None


def test_a_tiny_first_write_never_becomes_a_baseline():
    history = detection.EntropyHistory()
    history.observe("/watch/new.zip", 3.2, 64)
    assert history.observe("/watch/new.zip", 7.95, 262144) is None


def test_history_forgets_a_deleted_path():
    history = detection.EntropyHistory()
    history.observe("/watch/report.docx", 4.5, 8192)
    history.forget("/watch/report.docx")
    assert history.observe("/watch/report.docx", 7.98, 8192) is None


def test_history_is_bounded_by_path_count():
    history = detection.EntropyHistory(max_paths=3)
    for index in range(10):
        history.observe(f"/watch/file_{index}.bin", 5.0, 8192)
    assert len(history) == 3


def test_the_baseline_floor_survives_writes_that_would_flush_the_window():
    """The window is bounded; the floor it establishes must not be.

    This test used to assert the opposite - that a 2-deep window forgets a 2.0
    reading after two more writes, leaving a 6.0 floor and a rise of only 1.9.
    That behaviour is the `grinder` evasion: with the real window of five, five
    writes at any entropy below the rise floor push the document's true reading
    out of the deque, and the sixth write can be ciphertext measured against the
    warm-up writes instead of against the document. Six writes, both of Table
    5.7's built mitigations defeated.

    The lowest substantive reading ever taken on a path is now kept outside the
    window, so the rise below is measured from 2.0 and comes out at 5.9.
    """
    history = detection.EntropyHistory(window=2)
    for entropy in (2.0, 6.0, 6.5):
        history.observe("/watch/f.bin", entropy, 8192)

    assert history.baseline("/watch/f.bin") == pytest.approx(2.0)
    assert history.observe("/watch/f.bin", 7.9, 8192) == pytest.approx(5.9)


def test_readings_below_the_rise_floor_still_lower_the_baseline():
    """The floor has to move down as well as refuse to move up.

    Warm-up writes are chosen to sit under ENTROPY_RISE_FLOOR precisely so they
    do not alert. A floor that ignored them could be walked past by writing one
    genuinely low file and then rising from it.
    """
    history = detection.EntropyHistory()
    history.observe("/watch/f.bin", 6.5, 8192)
    history.observe("/watch/f.bin", 3.1, 8192)

    assert history.baseline("/watch/f.bin") == pytest.approx(3.1)
    assert history.observe("/watch/f.bin", 7.9, 8192) == pytest.approx(4.8)


def test_forgetting_a_path_drops_its_floor_too():
    """Otherwise a deleted file leaves a floor a new file at that path inherits."""
    history = detection.EntropyHistory()
    history.observe("/watch/f.bin", 2.0, 8192)
    history.forget("/watch/f.bin")

    assert history.baseline("/watch/f.bin") is None
    assert history.observe("/watch/f.bin", 7.9, 8192) is None


# --------------------------------------- differential entropy drives a verdict


def test_a_large_rise_is_flagged_even_below_the_static_threshold():
    """The case a single reading cannot see: encryption landing under 7.5."""
    verdict = classify("/watch/report.docx", 7.2, b"", entropy_delta=2.7)

    assert verdict["suspicious"] is True
    assert verdict["verdict"] == "suspected_encryption"
    assert "rose" in verdict["reason"]


def test_a_large_rise_overrides_a_spoofed_container_header():
    """Magic-byte verification alone clears this file - an encryptor that writes
    a ZIP header over its ciphertext gets a free pass. The rise does not."""
    spoofed = classify("/watch/report.docx", 7.95, b"PK\x03\x04", entropy_delta=3.4)

    assert spoofed["suspicious"] is True
    assert spoofed["verdict"] == "suspected_encryption"
    assert "does not explain" in spoofed["reason"]

    # Same file, same header, no history: still cleared, as before.
    without_history = classify("/watch/report.docx", 7.95, b"PK\x03\x04")
    assert without_history["verdict"] == "benign_compressed"


def test_a_small_rise_does_not_flag_an_archive():
    """An archive built up over two writes rises, but not by much."""
    verdict = classify("/watch/photos.zip", 7.95, b"PK\x03\x04", entropy_delta=0.6)

    assert verdict["suspicious"] is False
    assert verdict["verdict"] == "benign_compressed"


def test_a_rise_that_lands_at_low_entropy_is_not_encryption():
    """Plain text replaced with other plain text is editing, not encryption."""
    verdict = classify("/watch/notes.txt", 4.8, b"", entropy_delta=2.5)

    assert verdict["suspicious"] is False
    assert verdict["verdict"] == "benign"


def test_verdicts_carry_the_delta_that_produced_them():
    assert classify("/watch/a.bin", 7.9, b"", entropy_delta=3.1)["entropy_delta"] == 3.1
    assert classify("/watch/a.bin", 4.0, b"")["entropy_delta"] is None


def test_entropy_of_empty_data_is_zero():
    assert entropy_of(b"") == 0.0


def test_entropy_of_single_repeated_byte_is_zero():
    assert entropy_of(b"\x00" * 4096) == 0.0


def test_entropy_of_uniform_byte_distribution_is_eight():
    """Every byte value equally likely -> exactly 8 bits/byte."""
    assert entropy_of(bytes(range(256)) * 16) == 8.0


def test_entropy_of_two_equally_likely_symbols_is_one():
    assert entropy_of(b"AB" * 512) == 1.0


def test_english_text_entropy_sits_well_below_the_threshold():
    text = (b"the quick brown fox jumps over the lazy dog. " * 200)
    assert entropy_of(text) < 5.0


def test_random_bytes_entropy_sits_above_the_threshold():
    assert entropy_of(os.urandom(65536)) >= DEFAULT_ENTROPY_THRESHOLD


def test_calculate_entropy_on_missing_file_returns_zero_not_raises():
    assert calculate_entropy("/nonexistent/path/to/file.bin") == 0.0


# ----------------------------------------------------------------- magic bytes


@pytest.mark.parametrize(
    "magic,expected",
    [
        (b"PK\x03\x04hello", "zip"),
        (b"\x1f\x8b\x08\x00", "gzip"),
        (b"Rar!\x1a\x07\x00", "rar"),
        (b"7z\xbc\xaf\x27\x1c", "7z"),
        (b"\xfd7zXZ\x00", "xz"),
        (b"BZh91AY", "bzip2"),
        (b"\x28\xb5\x2f\xfd\x00", "zstd"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"\xff\xd8\xff\xe0", "jpeg"),
        (b"%PDF-1.7", "pdf"),
        (b"OggS\x00\x02", "ogg"),
        (b"\x00\x00\x00\x18ftypmp42", "iso-bmff"),
    ],
)
def test_known_containers_are_identified(magic, expected):
    assert identify_container(magic) == expected


@pytest.mark.parametrize("magic", [b"", b"\x00\x00\x00\x00", b"random-noise-here", b"MZ\x90\x00"])
def test_non_container_headers_are_not_identified(magic):
    assert identify_container(magic) is None


def test_get_magic_bytes_returns_four_byte_hex(tmp_path):
    target = tmp_path / "f.bin"
    target.write_bytes(b"\x89PNG\r\n\x1a\n")
    assert get_magic_bytes(str(target)) == "89504E47"


def test_get_magic_bytes_on_missing_file_is_unknown():
    assert get_magic_bytes("/nonexistent/file") == "UNKNOWN"


# -------------------------------------------------------------- classification


def test_tc02_encrypted_looking_file_is_flagged(tmp_path):
    """TC-02: high-entropy write with no recognisable format -> suspicious."""
    target = tmp_path / "report.docx"
    target.write_bytes(os.urandom(65536))

    entropy = calculate_entropy(str(target))
    verdict = classify(str(target), entropy, read_magic(str(target)))

    assert verdict["suspicious"] is True
    assert verdict["verdict"] == "suspected_encryption"
    assert "no recognised container header" in verdict["reason"]


def test_unreadable_file_is_not_reported_as_benign(tmp_path):
    """A file we could not read is a third outcome, not a clean bill of health.

    Windows hands out deny-share handles routinely - the encrypting process,
    Defender, and the indexer all hold one at the moment the event fires. An
    unreadable file scores entropy 0.0, and calling that "benign" is how real
    encryption gets missed silently.
    """
    target = tmp_path / "report.docx"
    target.write_bytes(os.urandom(65536))

    verdict = classify(str(target), 0.0, b"", readable=False)

    assert verdict["verdict"] == "unreadable"
    assert verdict["suspicious"] is False
    assert verdict["entropy"] is None
    assert "could not be read" in verdict["reason"]


def test_unreadable_file_with_a_ransom_extension_is_still_flagged(tmp_path):
    """No bytes to score, but the name alone is evidence enough."""
    target = tmp_path / "report.docx.locked"
    target.write_bytes(os.urandom(65536))

    verdict = classify(str(target), 0.0, b"", readable=False)

    assert verdict["suspicious"] is True
    assert verdict["verdict"] == "suspicious_extension"
    assert verdict["ransom_extension"] is True


def test_looks_unreadable_separates_a_locked_file_from_an_empty_one():
    assert looks_unreadable(b"", 65536) is True    # bytes exist, we got none
    assert looks_unreadable(b"", 0) is False       # genuinely empty
    assert looks_unreadable(b"PK\x03\x04", 65536) is False


# ------------------------------------------------------- lock retry budget


@pytest.fixture
def always_locked(monkeypatch):
    """Every open raises a sharing violation, as a deny-share handle would."""

    def deny(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    # `_open_shared` is the one place a watched file is opened. Patching the
    # builtin `open` stopped locking anything once Windows reads went through
    # CreateFileW, and these tests would have passed against an unlocked file.
    monkeypatch.setattr(detection, "_open_shared", deny)


def test_lock_retry_stays_inside_the_detection_budget(always_locked, tmp_path):
    """Waiting for a lock must not cost more than the verdict is allowed to.

    Bounded by elapsed time, not attempt count: three attempts at 50ms of
    backoff was 150ms for a single open, and handle_event opens the same file
    twice, so a locked file measured 303ms against a 100ms target.
    """
    target = tmp_path / "locked.docx"
    target.write_bytes(b"x" * 4096)

    started = time.perf_counter()
    with pytest.raises(PermissionError):
        detection.open_for_read(str(target))
    elapsed = time.perf_counter() - started

    assert elapsed >= detection.READ_RETRY_BUDGET_SECONDS / 2, "it gave up without retrying at all"
    assert elapsed < 0.100, f"retry overran the detection target: {elapsed * 1000:.0f}ms"


def test_a_file_already_known_to_be_locked_is_not_waited_for_again(always_locked, tmp_path):
    """One event pays the budget once, not once per read helper."""
    target = tmp_path / "locked.docx"
    target.write_bytes(b"x" * 4096)

    started = time.perf_counter()
    with pytest.raises(PermissionError):
        detection.open_for_read(str(target), retry=False)
    elapsed = time.perf_counter() - started

    assert elapsed < detection.READ_RETRY_BUDGET_SECONDS / 2, f"it still waited {elapsed * 1000:.0f}ms"


def test_the_read_helpers_honour_the_no_retry_flag(always_locked, tmp_path):
    """All four degrade to their empty value without spending the budget."""
    target = tmp_path / "locked.docx"
    target.write_bytes(b"x" * 4096)
    path = str(target)

    started = time.perf_counter()
    assert calculate_entropy(path, retry=False) == 0.0
    assert read_magic(path, retry=False) == b""
    assert sha256_file(path, retry=False) is None
    assert detection.byte_statistics(path, retry=False)["printable_ratio"] == 0.0
    elapsed = time.perf_counter() - started

    assert elapsed < detection.READ_RETRY_BUDGET_SECONDS, f"four reads cost {elapsed * 1000:.0f}ms"


def test_a_directory_is_not_retried(tmp_path):
    """A directory will never become readable; waiting on it is pure latency."""
    started = time.perf_counter()
    with pytest.raises(OSError):
        detection.open_for_read(str(tmp_path))
    elapsed = time.perf_counter() - started

    assert elapsed < detection.READ_RETRY_BUDGET_SECONDS / 2


@pytest.mark.skipif(os.name != "nt", reason="Windows share modes")
def test_a_file_the_monitor_is_reading_can_still_be_renamed(tmp_path):
    """Git saves `x` by writing `x.lock` and renaming it over `x`. The Monitor
    reads `x.lock` the moment it appears; if that read refuses FILE_SHARE_DELETE
    the rename fails and git reports "Permission denied" (measured 2026-12-11:
    1 of 3 clones into the protected path, 1,905 `git gc` failures in six soaks).
    """
    target, lock = tmp_path / "config", tmp_path / "config.lock"
    target.write_bytes(b"old")
    lock.write_bytes(b"new contents")
    with detection.open_for_read(str(lock)) as handle:
        os.replace(lock, target)                 # what git does
        assert handle.read() == b"new contents"  # and the Monitor still reads it
    assert target.read_bytes() == b"new contents"


@pytest.mark.skipif(os.name != "nt", reason="Windows share modes")
def test_a_file_the_monitor_is_reading_can_be_deleted(tmp_path):
    """The other half of a failed git operation: removing its own lock file."""
    lock = tmp_path / "index.lock"
    lock.write_bytes(b"x" * 100)
    with detection.open_for_read(str(lock)) as handle:
        os.remove(lock)
        assert handle.read() == b"x" * 100


def test_a_missing_file_is_file_not_found(tmp_path):
    with pytest.raises(FileNotFoundError):
        detection.open_for_read(str(tmp_path / "gone"), retry=False)


def test_tc03_legitimate_zip_is_not_flagged(tmp_path):
    """TC-03: a real ZIP is high entropy and must not be called ransomware."""
    target = tmp_path / "archive.zip"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("payload.bin", os.urandom(200000))
    target.write_bytes(buffer.getvalue())

    entropy = calculate_entropy(str(target))
    verdict = classify(str(target), entropy, read_magic(str(target)))

    assert entropy >= DEFAULT_ENTROPY_THRESHOLD, "test is meaningless if the zip is not high entropy"
    assert verdict["suspicious"] is False
    assert verdict["verdict"] == "benign_compressed"
    assert verdict["container_format"] == "zip"


def test_tc03_legitimate_gzip_is_not_flagged(tmp_path):
    target = tmp_path / "backup.gz"
    target.write_bytes(gzip.compress(os.urandom(200000)))

    entropy = calculate_entropy(str(target))
    verdict = classify(str(target), entropy, read_magic(str(target)))

    assert entropy >= DEFAULT_ENTROPY_THRESHOLD
    assert verdict["suspicious"] is False
    assert verdict["container_format"] == "gzip"


def test_plain_text_is_benign(tmp_path):
    target = tmp_path / "notes.txt"
    target.write_text("meeting notes for the capstone review\n" * 500)

    entropy = calculate_entropy(str(target))
    verdict = classify(str(target), entropy, read_magic(str(target)))

    assert verdict["suspicious"] is False
    assert verdict["verdict"] == "benign"


def test_ransom_extension_on_high_entropy_file_overrides_container_header(tmp_path):
    """A .zip header on a `.locked` file is the interesting case - a ransomware
    family prepending a valid header must not buy its way past the check."""
    target = tmp_path / "report.docx.locked"
    target.write_bytes(b"PK\x03\x04" + os.urandom(65536))

    entropy = calculate_entropy(str(target))
    verdict = classify(str(target), entropy, read_magic(str(target)))

    assert verdict["suspicious"] is True
    assert verdict["ransom_extension"] is True


def test_ransom_extension_on_low_entropy_file_is_still_suspicious(tmp_path):
    target = tmp_path / "notes.txt.wncry"
    target.write_text("a" * 5000)

    entropy = calculate_entropy(str(target))
    verdict = classify(str(target), entropy, read_magic(str(target)))

    assert verdict["suspicious"] is True
    assert verdict["verdict"] == "suspicious_extension"


def test_threshold_is_configurable(tmp_path):
    target = tmp_path / "mid.bin"
    target.write_bytes(zlib.compress(os.urandom(4096))[:2000])

    entropy = calculate_entropy(str(target))
    lenient = classify(str(target), entropy, b"\x00\x00\x00\x00", threshold=8.5)
    strict = classify(str(target), entropy, b"\x00\x00\x00\x00", threshold=1.0)

    assert lenient["suspicious"] is False
    assert strict["suspicious"] is True


# ----------------------------------------------------------------------- hash


def test_sha256_file_matches_hashlib(tmp_path):
    import hashlib

    target = tmp_path / "f.bin"
    payload = b"hello ransomware"
    target.write_bytes(payload)

    assert sha256_file(str(target)) == hashlib.sha256(payload).hexdigest()


def test_sha256_file_is_full_64_characters(tmp_path):
    target = tmp_path / "f.bin"
    target.write_bytes(b"x")
    assert len(sha256_file(str(target))) == 64


def test_sha256_file_on_missing_file_returns_none():
    assert sha256_file("/nonexistent/file") is None
