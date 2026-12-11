"""Detection primitives for the Monitor service - AS.

Shannon entropy on its own flags every compressed archive as an attack: a ZIP
and an AES-encrypted document both sit near 8.0 bits/byte. Two checks separate
the two, and the design doc names them as separate deliverables:

* Magic-byte verification, below: high entropy that a declared compressed or
  media container explains is compression, not encryption.
* Differential entropy analysis (spec 1.4, "entropy patterns over time"):
  entropy tracked per path across a file's create -> modify sequence. A single
  reading cannot tell an archive from ciphertext, but a *rise* can - a document
  that was 4.5 bits/byte and is now 7.9 was encrypted in place, which is the
  ransomware pattern. Magic bytes alone miss that when the encryptor writes a
  container header over the ciphertext; the rise still shows.

Two more, added after a sweep of the simulator families measured what the first
two miss (reports/simulator_families.json: `spoofer` 0/8, `partial` 0/8):

* Structural container validation (services/monitor/containers.py): the magic
  byte says what a file claims to be; the structure says whether it is. This is
  what closes the exemption `spoofer` was walking through with four bytes.
* Block-entropy profiling, below: whole-file entropy is an average, and an
  average hides a file that is 25% ciphertext and 75% untouched. Intermittent
  encryptors - LockBit 3.0, BlackCat - are built around exactly that arithmetic.
"""

import hashlib
import math
import os
import threading
import time
from collections import Counter, OrderedDict, deque

# Only the read size is needed here; the structural verdict itself is taken by
# the caller and handed to `classify`, so this module stays free of the parsing.
from containers import CONTAINER_TAIL_BYTES, INCOMPLETE as CONTAINER_INCOMPLETE

# Entropy at or above this is "encrypted-looking". 7.5 bits/byte is the usual
# operating point: plain text sits ~4.5, office documents ~6, and both ciphertext
# and compressed data land above 7.9.
DEFAULT_ENTROPY_THRESHOLD = 7.5

# Read caps. Entropy over the first megabyte tracks the whole-file value closely
# enough to classify with, and keeps per-event work bounded on large files.
ENTROPY_SAMPLE_BYTES = 1024 * 1024
HASH_CHUNK_BYTES = 1024 * 1024
MAGIC_BYTES_READ = 16

# ------------------------------------------------------- block-entropy profile
#
# Whole-file entropy is a mean, and a mean is exactly the wrong statistic for
# intermittent encryption. `partial` in the simulator scrambles the leading
# quarter of each file and leaves the rest: the ciphertext is at 7.99 and the
# untouched tail at 4.65, so the file averages 5.22 and walks past a 7.5
# threshold untouched. Measured, 0 of 8 flagged.
#
# Scoring 4KB blocks separately puts the two regions back on either side of the
# line. 4096 is the smallest block that still measures entropy meaningfully -
# below roughly 2KB the estimate is dominated by the fact that a short sample
# cannot fill 256 bins, and every block starts to look non-uniform.
ENTROPY_BLOCK_BYTES = int(os.getenv("ENTROPY_BLOCK_BYTES", str(4096)))
MIN_ENTROPY_BLOCK_BYTES = 2048

# A block at or above this is ciphertext-or-compressed. Higher than the
# whole-file threshold on purpose: a 4KB window of genuinely random bytes lands
# at ~7.95, and demanding 7.9 keeps ordinary high-entropy *content* - a JPEG's
# scan data inside a larger file - from counting toward a partial-encryption
# verdict on its own.
HIGH_ENTROPY_BLOCK = float(os.getenv("HIGH_ENTROPY_BLOCK", "7.9"))

# What it takes to call a file partially encrypted. All three must hold:
#
#   * enough blocks to have a profile at all - two blocks is a coincidence
#   * a substantial *run* of them at ciphertext entropy, not one stray block
#   * a wide spread, meaning the file contains both encrypted-looking and
#     ordinary regions. A uniformly high-entropy file has no spread and is
#     already caught by the plain threshold; requiring spread here is what keeps
#     this rule from double-counting the case above it.
MIN_PROFILE_BLOCKS = int(os.getenv("MIN_PROFILE_BLOCKS", "4"))
PARTIAL_BLOCK_FRACTION = float(os.getenv("PARTIAL_BLOCK_FRACTION", "0.15"))
PARTIAL_BLOCK_SPREAD = float(os.getenv("PARTIAL_BLOCK_SPREAD", "2.0"))

# ---------------------------------------------- differential entropy analysis
#
# A rise this large means the content was replaced rather than edited. Ordinary
# editing moves entropy by tenths: appending a paragraph to a document, or
# adding a file to an archive, does not move the distribution of an entire
# megabyte. 2.0 bits/byte is comfortably above that and comfortably below the
# ~3.5 a text file gains when it is encrypted.
ENTROPY_RISE_THRESHOLD = float(os.getenv("ENTROPY_RISE_THRESHOLD", "2.0"))

# A rise only means something if it ends somewhere encrypted-looking. Slightly
# below DEFAULT_ENTROPY_THRESHOLD on purpose: this is what lets the rise catch
# encryption that lands just under the static cut-off, which is the case a
# single reading cannot see at all.
ENTROPY_RISE_FLOOR = float(os.getenv("ENTROPY_RISE_FLOOR", "7.0"))

# A reading only becomes a baseline once the file has real content in it.
# Watchdog reports a creation the moment the file exists, usually at zero bytes,
# and every file that has ever been written therefore "rose" from 0.0. Without
# this floor, creating any archive would look like encrypting one.
MIN_BASELINE_BYTES = int(os.getenv("MIN_BASELINE_BYTES", "1024"))

# Readings kept per path, and paths kept overall. Both bounded: a long-running
# watch over a busy tree must not grow an entry per file forever.
ENTROPY_HISTORY_WINDOW = int(os.getenv("ENTROPY_HISTORY_WINDOW", "5"))
ENTROPY_HISTORY_PATHS = int(os.getenv("ENTROPY_HISTORY_PATHS", "4096"))

# Windows holds files open with deny-share far more often than POSIX does: the
# encrypting process itself, Defender scanning the newly written bytes, and the
# search indexer all take a handle at exactly the moment the watchdog event
# fires. The lock clears in milliseconds, so a short retry recovers the read
# rather than losing the event - measured on Windows 11, an unretried read of a
# file under active write fails with PermissionError roughly once per few
# hundred events.
#
# The wait is bounded by a time budget rather than an attempt count, because the
# attempt count is the thing a caller cannot reason about: three attempts at
# 50ms of backoff is 150ms per open, and handle_event opens the same file twice,
# which put a locked file at 303ms against the 100ms detection target (measured,
# Windows 11 build 26200). A budget caps the worst case at a number that visibly
# fits inside that target.
READ_RETRY_BUDGET_SECONDS = float(os.getenv("READ_RETRY_BUDGET_SECONDS", "0.04"))
READ_RETRY_BACKOFF_SECONDS = float(os.getenv("READ_RETRY_BACKOFF_SECONDS", "0.005"))

# Formats that are high entropy *by design*. A hit here is the difference
# between "someone zipped their photos" and "someone encrypted them".
_CONTAINER_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"PK\x07\x08", "zip"),
    (b"\x1f\x8b", "gzip"),
    # A bare zlib stream (RFC 1950): CMF 0x78 is deflate with a 32 KiB window,
    # and these four FLG bytes are the ones whose header checksum holds with no
    # preset dictionary - one per compression level. Every loose git object is
    # one of these. Before it was registered the rule flagged 393 of 400 of
    # this repository's own objects as encryption (2026-12-11), and the benign
    # soak's rule-only hour logged 4,324 such alerts. Validated in
    # containers.py, so ciphertext that happens to begin with these two bytes
    # (4 in 65,536) fails the inflate and is flagged as a forged structure.
    (b"\x78\x01", "zlib"),
    (b"\x78\x5e", "zlib"),
    (b"\x78\x9c", "zlib"),
    (b"\x78\xda", "zlib"),
    # Compound File Binary: legacy .doc/.xls/.ppt, .msi, .msg. Unregistered,
    # 92 of 971 Govdocs1 documents were flagged, all of them this format or
    # Flash (2026-12-11). Validated in containers.py beyond the header: the
    # first FAT sector and the root directory entry.
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    # git's packfile and its version-2 index. Unregistered, the benign soak
    # flagged ~1,830 of them an hour and suspended git once an hour (2026-12-11,
    # docs/LIMITATIONS.md §27). Validated in containers.py: every object's
    # zlib stream and declared length, the index's sorted names, and the SHA-1
    # trailer of each when the whole file is in the sample.
    (b"PACK", "git-pack"),
    (b"\xfftOc", "git-idx"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\xfd7zXZ", "xz"),
    (b"BZh", "bzip2"),
    (b"\x04\x22\x4d\x18", "lz4"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"%PDF", "pdf"),
    (b"ID3", "mp3"),
    (b"\xff\xfb", "mp3"),
    (b"OggS", "ogg"),
    (b"fLaC", "flac"),
    (b"RIFF", "riff"),  # wav/avi/webp
)

# ISO base media (mp4/mov/m4a) puts its brand at offset 4, not 0.
_FTYP_OFFSET = 4
_FTYP_MAGIC = b"ftyp"

# Extensions ransomware families append to what they encrypt. A secondary
# signal only - families rename constantly, so this never decides on its own.
RANSOM_EXTENSIONS = frozenset(
    {
        ".encrypted", ".enc", ".locked", ".crypt", ".crypto", ".cryp1", ".crypz",
        ".wannacry", ".wncry", ".wcry", ".locky", ".zepto", ".odin", ".thor",
        ".cerber", ".cerber3", ".zzz", ".xxx", ".ttt", ".micro", ".ecc",
        ".ezz", ".exx", ".r5a", ".vvv", ".ccc", ".petya", ".ryk", ".ryuk",
        ".conti", ".lockbit", ".revil", ".sodinokibi", ".darkside", ".maze",
        ".pay", ".payment", ".ransom", ".readme", ".hostage",
    }
)


if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                      wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                      wintypes.HANDLE]
    _INVALID_HANDLE = wintypes.HANDLE(-1).value
    _GENERIC_READ = 0x80000000
    _SHARE_ALL = 0x1 | 0x2 | 0x4  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    _OPEN_EXISTING = 3
    _NOT_FOUND = {2, 3}           # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND

    def _open_shared(file_path: str):
        """Read-only open that does not stand in a writer's way.

        Python's `open` asks Windows for FILE_SHARE_READ | FILE_SHARE_WRITE but
        not FILE_SHARE_DELETE, so while the Monitor holds a file nobody can
        rename or delete it. Git saves every file by writing `x.lock` and
        renaming it over `x`; the Monitor reads `x.lock` the moment it appears.
        Measured 2026-12-11: `git clone` into the protected path failed with
        "could not write config file ... Permission denied" while the agent ran
        (1 of 3 clones), and `git gc` in the benign soak failed 1,905 times
        across six one-hour runs, while the same commands outside the path
        never did. With
        FILE_SHARE_DELETE the rename of a file the Monitor is reading succeeds,
        and the Monitor keeps reading the bytes it opened.

        Not fixed by this: renaming *over* a file the Monitor holds still fails,
        because Windows refuses to replace an open file unless the renamer asks
        for POSIX semantics, and git does not.
        """
        handle = _kernel32.CreateFileW(file_path, _GENERIC_READ, _SHARE_ALL, None,
                                       _OPEN_EXISTING, 0, None)
        if handle == _INVALID_HANDLE:
            error = ctypes.get_last_error()
            if error in _NOT_FOUND:
                raise FileNotFoundError(2, "No such file or directory", file_path)
            raise PermissionError(13, ctypes.FormatError(error).strip(), file_path)
        try:
            return os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY), "rb")
        except BaseException:
            _kernel32.CloseHandle(wintypes.HANDLE(handle))
            raise
else:
    def _open_shared(file_path: str):
        return open(file_path, "rb")


def open_for_read(file_path: str, retry: bool = True):
    """Open a file, retrying briefly while another process holds a lock on it.

    Only PermissionError is retried: a file that does not exist will not start
    existing, but a locked one almost always frees within milliseconds.

    Python's `open` goes through the CRT on Windows, which sets errno but not
    winerror, so a sharing violation and a directory are both PermissionError
    with errno 13 and cannot be told apart from the exception. A directory will
    never become readable, so it is excluded explicitly rather than waiting out
    the full budget for it.

    `retry=False` skips the wait entirely. A caller that has already established
    the file is locked passes it, so one event pays the budget once rather than
    once per read.
    """
    deadline = time.monotonic() + (READ_RETRY_BUDGET_SECONDS if retry else 0.0)
    delay = READ_RETRY_BACKOFF_SECONDS

    while True:
        try:
            return _open_shared(file_path)
        except PermissionError:
            if os.path.isdir(file_path):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(delay, remaining))
            delay *= 2


def looks_unreadable(magic: bytes, size: int) -> bool:
    """True when a file has bytes but we got none of them.

    A locked file yields an empty read, which is indistinguishable from an
    empty file unless the size is checked too. Without this, `classify` scores
    the file as entropy 0.0 and calls it benign - the encryption is missed
    silently, which is the worst possible failure for a detector.
    """
    return not magic and size > 0


def read_sample(file_path: str, retry: bool = True) -> bytes:
    """The leading bytes that both entropy and the byte statistics score.

    Split out so one event can read a file once and derive both. Reading it
    twice was the old behaviour and it bought nothing - the two measurements
    are taken over exactly the same prefix.
    """
    try:
        with open_for_read(file_path, retry=retry) as handle:
            return handle.read(ENTROPY_SAMPLE_BYTES)
    except (OSError, ValueError):
        return b""


def read_tail(file_path: str, size: int, retry: bool = True) -> bytes:
    """The trailing CONTAINER_TAIL_BYTES, for the structural checks.

    ZIP's central directory, PNG's IEND, JPEG's EOI and PDF's `%%EOF` all live
    at the *end* of a file, and `read_sample` only ever sees the front. This is
    a second seek on the detection path, so it is only paid when it can tell us
    something new: a file that fits inside the leading sample is already
    entirely in hand, and `sample_file` returns that sample as its own tail
    rather than opening it twice.
    """
    if size <= 0:
        return b""
    try:
        with open_for_read(file_path, retry=retry) as handle:
            if size > CONTAINER_TAIL_BYTES:
                handle.seek(size - CONTAINER_TAIL_BYTES)
            return handle.read(CONTAINER_TAIL_BYTES)
    except (OSError, ValueError):
        return b""


def sample_file(file_path: str, size: int, retry: bool = True) -> tuple[bytes, bytes]:
    """The leading sample and a trailing sample, in as few reads as possible.

    Returns `(head, tail)` where `tail` is a genuine suffix of the file - which
    is what `containers.container_status` requires to do offset arithmetic. For
    a file at or under ENTROPY_SAMPLE_BYTES the head *is* the whole file, so it
    is returned as both and no second read happens. That covers the great
    majority of events; only files over a megabyte pay for the tail.
    """
    head = read_sample(file_path, retry=retry)
    if size <= len(head):
        return head, head
    return head, read_tail(file_path, size, retry=retry)


def consistent_sample(file_path: str, magic: bytes, size: int,
                      retry: bool = True) -> tuple[bytes, int, bytes, bytes]:
    """`sample_file`, with the magic and the size taken from the same read.

    The detection path reads a file three times: the magic, then the size,
    then the sample. A file being written changes between them. The benign
    soak caught it 31 times in two hours (2026-12-11, LIMITATIONS §27): `git gc`
    had just created `tmp_pack_*`, so the magic read found it empty and the
    stat said 0 bytes; by the sample read git had written a megabyte of pack.
    The sample scored 8.0 bits/byte and the empty magic named no container, so
    a real packfile was flagged with "no recognised container header".

    Every measurement must describe the same bytes. The magic is taken from the
    head that entropy scored, and a file that grew past the stale size is
    re-sized from what was read (or re-stat'd, when the head is a full sample
    and the file may be longer still) before the tail is chosen.
    """
    head, tail = sample_file(file_path, size, retry=retry)
    if len(head) > size:  # the file grew between the stat and the read
        if len(head) < ENTROPY_SAMPLE_BYTES:
            size, tail = len(head), head  # the read reached the end: all of it is in hand
        else:
            try:
                size = max(os.path.getsize(file_path), len(head))
            except OSError:
                size = len(head)
            tail = head if size <= len(head) else read_tail(file_path, size, retry=retry)
    if head:
        magic = head[:MAGIC_BYTES_READ]
    return magic, size, head, tail


def calculate_entropy(file_path: str, retry: bool = True) -> float:
    """Shannon entropy in bits/byte over the first ENTROPY_SAMPLE_BYTES.

    Returns 0.0 for an unreadable file. Callers that act on the verdict must
    pair this with `looks_unreadable`, because a locked file and a file of
    zeroes both score 0.0 here.
    """
    return entropy_of(read_sample(file_path, retry=retry))


def entropy_of(data: bytes) -> float:
    """Entropy of an in-memory buffer. Split out so tests need no file I/O."""
    return _entropy_from(Counter(data), len(data))


def _entropy_from(counts: Counter, total: int) -> float:
    if not total:
        return 0.0

    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return round(entropy, 2)


def block_entropy_profile(data: bytes, block: int = ENTROPY_BLOCK_BYTES) -> list[float]:
    """Entropy of each `block`-sized window, in order.

    Split out from `measure` so tests and analysis scripts can look at the shape
    of a file directly. The detector itself goes through `measure`, which
    derives this and the whole-file figures from the same single pass.
    """
    return _profile(data, block)[2]


def _profile(data: bytes, block: int) -> tuple[Counter, int, list[float]]:
    """One pass: per-block entropies and the histogram of the whole buffer.

    The whole-file histogram is the sum of the per-block ones, so the block
    profile costs a dictionary merge per block rather than a second walk over
    the bytes. A trailing block shorter than MIN_ENTROPY_BLOCK_BYTES is counted
    into the total but left out of the profile - too few bytes to fill 256 bins
    is measured as low entropy no matter what is in it, and a short tail block
    would drag `entropy_block_spread` down on every file.
    """
    totals: Counter = Counter()
    blocks: list[float] = []

    for start in range(0, len(data), block):
        chunk = data[start : start + block]
        counts = Counter(chunk)
        totals.update(counts)
        if len(chunk) >= MIN_ENTROPY_BLOCK_BYTES:
            blocks.append(_entropy_from(counts, len(chunk)))

    return totals, len(data), blocks


def _block_scalars(blocks: list[float]) -> dict:
    """The three numbers the verdict and the ML feature vector read.

    Reported as 0.0 rather than None for a file with no measurable blocks. The
    model needs a number in every column, and "no high-entropy blocks were
    found" and "there were no blocks to look at" both mean the same thing to
    every rule that consumes these.
    """
    if not blocks:
        return {
            "entropy_max_block": 0.0,
            "entropy_block_spread": 0.0,
            "high_entropy_block_fraction": 0.0,
            "entropy_blocks": 0,
        }

    high = sum(1 for value in blocks if value >= HIGH_ENTROPY_BLOCK)
    return {
        "entropy_max_block": round(max(blocks), 2),
        "entropy_block_spread": round(max(blocks) - min(blocks), 2),
        "high_entropy_block_fraction": round(high / len(blocks), 4),
        "entropy_blocks": len(blocks),
    }


def looks_partially_encrypted(statistics: dict) -> bool:
    """Ciphertext in part of a file whose average hides it.

    Deliberately not applied to a structurally valid container - `classify` gates
    on that, and it is the difference between this rule and a false-positive
    generator. A PDF with an embedded JPEG, a .docx, an MP4 and a ZIP of photos
    all have exactly this profile by design: high-entropy regions inside a
    low-entropy frame. What separates them from a partially encrypted document is
    that they are still the format they claim to be.
    """
    return (
        statistics.get("entropy_blocks", 0) >= MIN_PROFILE_BLOCKS
        and statistics.get("high_entropy_block_fraction", 0.0) >= PARTIAL_BLOCK_FRACTION
        and statistics.get("entropy_block_spread", 0.0) >= PARTIAL_BLOCK_SPREAD
    )


def measure(data: bytes) -> tuple[float, dict]:
    """Entropy, byte statistics and the block profile from one pass over the buffer.

    All three are a function of the same byte histograms, so counting once and
    deriving them together is what keeps the per-event cost flat. Building the
    histogram twice put detection latency at 62ms p95 where sharing it holds
    ~30ms (measured over 40 files, 4KB-2MB, on Windows 11 build 26200) - still
    inside the 100ms target either way, but the target is not the reason to pay
    double. The block profile was added under the same discipline: it is derived
    from the per-block histograms that the whole-file histogram is summed from,
    not from a second walk.
    """
    counts, total, blocks = _profile(data, ENTROPY_BLOCK_BYTES)
    statistics = _statistics_from(counts, total)
    statistics.update(_block_scalars(blocks))
    return _entropy_from(counts, total), statistics


def byte_statistics(file_path: str, retry: bool = True) -> dict:
    """Byte-distribution stats the ML engine's behavioural model consumes.

    Measured here because the Monitor has already read the file. Without them
    the ML service has to estimate all three from entropy alone, which is much
    weaker on the cases that matter - header-spoofed ciphertext and partially
    encrypted files both sit in the middle of that estimate.
    """
    return statistics_of(read_sample(file_path, retry=retry))


def statistics_of(data: bytes) -> dict:
    """Byte statistics and block-entropy scalars of an in-memory buffer.

    Note that uniform random bytes are ~37% printable ASCII (95 of the 256 byte
    values), so a *low* printable ratio means text, not ciphertext.

    Returns exactly the same keys `measure` puts in its second slot. It has to:
    `/features` reaches the feature dict through here and `handle_event` reaches
    it through `measure`, and a consumer that got different columns depending on
    which door it came in by would be scoring two different models.
    """
    return measure(data)[1]


def _statistics_from(counts: Counter, total: int) -> dict:
    if not total:
        return {"printable_ratio": 0.0, "byte_value_std": 0.0, "chi_square_uniformity": 0.0}

    printable = sum(count for value, count in counts.items() if 32 <= value < 127) / total
    mean = sum(value * count for value, count in counts.items()) / total
    variance = sum(count * (value - mean) ** 2 for value, count in counts.items()) / total
    expected = total / 256
    chi_square = sum((counts.get(value, 0) - expected) ** 2 for value in range(256)) / expected

    return {
        "printable_ratio": round(printable, 4),
        "byte_value_std": round(math.sqrt(variance), 4),
        # Normalised so file size does not dominate the statistic.
        "chi_square_uniformity": round(chi_square / total, 4),
    }


def read_magic(file_path: str, retry: bool = True) -> bytes:
    try:
        with open_for_read(file_path, retry=retry) as handle:
            return handle.read(MAGIC_BYTES_READ)
    except (OSError, ValueError):
        return b""


def get_magic_bytes(file_path: str) -> str:
    """First four bytes as uppercase hex - the shape the API contract returns."""
    magic = read_magic(file_path)[:4]
    return magic.hex().upper() if magic else "UNKNOWN"


def identify_container(magic: bytes) -> str | None:
    """Name the compressed/media container a header declares, if any."""
    if not magic:
        return None

    for signature, name in _CONTAINER_SIGNATURES:
        if magic.startswith(signature):
            return name

    if magic[_FTYP_OFFSET : _FTYP_OFFSET + len(_FTYP_MAGIC)] == _FTYP_MAGIC:
        return "iso-bmff"

    return None


def sha256_file(file_path: str, retry: bool = True) -> str | None:
    """SHA-256 of a file. This is the `file_hash` the ledger event carries."""
    digest = hashlib.sha256()
    try:
        with open_for_read(file_path, retry=retry) as handle:
            for chunk in iter(lambda: handle.read(HASH_CHUNK_BYTES), b""):
                digest.update(chunk)
    except (OSError, ValueError):
        return None
    return digest.hexdigest()


def has_ransom_extension(file_path: str) -> bool:
    return os.path.splitext(file_path)[1].lower() in RANSOM_EXTENSIONS


class _PathHistory:
    """One path's readings, plus the floor they can never rise above again.

    `readings` is the bounded window; `minimum` is the lowest substantive
    reading ever taken on this path in this session, and it is not in the window
    and cannot be evicted from it. See `EntropyHistory.observe`.
    """

    __slots__ = ("readings", "minimum")

    def __init__(self, window: int, first: float):
        self.readings: deque = deque([first], maxlen=window)
        self.minimum: float = first

    def record(self, entropy: float) -> None:
        self.readings.append(entropy)
        if entropy < self.minimum:
            self.minimum = entropy


class EntropyHistory:
    """Entropy readings per path - the "over time" half of the detection.

    One reading says how random a file looks. A sequence says whether it *became*
    that way, which is the difference between an archive someone created and a
    document someone encrypted. Ransomware overwrites existing files, so the
    signature is a large rise on a path that already existed.

    The baseline is a floor, not a recent value
    -------------------------------------------
    Taking the previous reading lets a multi-pass encryptor walk the entropy up
    in steps too small for any single delta to be a rise, which is what the
    `staged` family does. Taking the minimum of a bounded window fixes that, and
    was what this class did - but a window is still a thing an attacker can
    empty. With ENTROPY_HISTORY_WINDOW at 5, five writes at any entropy below the
    rise floor push the original 4.65 reading out of the deque, and the sixth
    write can be ciphertext: the rise is measured against the warm-up writes
    instead of against the document, comes out under ENTROPY_RISE_THRESHOLD, and
    a ZIP magic over the top then collects the container exemption as well. Both
    of Table 5.7's built mitigations, defeated by six writes. That is the
    `grinder` family in scripts/ransomware_simulator.py, and it is why the
    minimum is now kept separately from the window and never evicted from it.

    Every substantive reading updates the minimum, including - especially -
    readings below the rise floor. Those are exactly the writes an attacker uses
    to flush the window, and a floor that ignored them would be flushable in the
    same way.

    The cost of this is a detector that grows more sensitive on a long-lived
    path: a file that legitimately spends time at low entropy and later holds
    compressed content will read as a rise. That is a real false-positive
    source, and it is bounded the same way everything else here is - the minimum
    lives inside the per-path record, so the 4096-path eviction and `forget()`
    on delete both drop it, and a monitor restart clears it entirely.

    Bounded in both directions - readings per path, and paths overall, evicted
    oldest-first. Watchdog threads share one instance, so it takes a lock.
    """

    def __init__(
        self,
        window: int = ENTROPY_HISTORY_WINDOW,
        max_paths: int = ENTROPY_HISTORY_PATHS,
        min_baseline_bytes: int = MIN_BASELINE_BYTES,
    ):
        self._window = window
        self._max_paths = max_paths
        self._min_baseline_bytes = min_baseline_bytes
        self._readings: OrderedDict[str, _PathHistory] = OrderedDict()
        self._lock = threading.Lock()

    def observe(self, file_path: str, entropy: float, size: int) -> float | None:
        """Record a reading and return the rise over the floor established before it.

        Returns None when there is no baseline to compare against - a file seen
        for the first time, or one that has only ever been too small to measure
        meaningfully. None means "no evidence", which is not the same as 0.0.
        """
        substantive = size >= self._min_baseline_bytes and entropy > 0.0

        with self._lock:
            history = self._readings.get(file_path)
            baseline = history.minimum if history is not None else None

            if substantive:
                if history is None:
                    self._readings[file_path] = _PathHistory(self._window, entropy)
                else:
                    history.record(entropy)
                self._readings.move_to_end(file_path)
                while len(self._readings) > self._max_paths:
                    self._readings.popitem(last=False)

        if baseline is None:
            return None
        return round(entropy - baseline, 2)

    def baseline(self, file_path: str) -> float | None:
        """The floor a rise on this path is currently measured against."""
        with self._lock:
            history = self._readings.get(file_path)
            return history.minimum if history is not None else None

    def forget(self, file_path: str) -> None:
        """Drop a path's history. A deleted file's readings describe nothing."""
        with self._lock:
            self._readings.pop(file_path, None)

    def clear(self) -> None:
        with self._lock:
            self._readings.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._readings)


# --------------------------------------------------- container exemption policy

# The high-entropy container exemption is the Monitor's most-used
# evidence-cancelling path (docs/MITIGATION_INVENTORY.md, M-06) and the one
# Phase 5 measured as costing an attacker nothing to walk through
# (reports/capability_calibration.json: a standard-library valid container is
# NEGLIGIBLE). Phase 6's repair is selected from that frozen table, and it is a
# policy rather than a rewrite so that the three arms of the experiment are
# three settings of one switch rather than three versions of the code.
#
#   legacy    what shipped through Phase 5. A container header exempts high
#             entropy unless the structure was checked and failed - so "no
#             validator ran" and "the validator passed" are the same outcome.
#             This is Arm A, and it stays the default until D5 says otherwise.
#   strict    the exemption requires a validator to have actually run and
#             passed. None stops meaning yes. This is the core repair, and it is
#             what Chapter 9 section 9.3 finding 1 describes.
#   ratio     strict, plus: a general-purpose compressor that compressed
#             nothing has not explained anything. This is the D4 extension -
#             without it, gzip.compress(ciphertext) still returns
#             benign_compressed under strict.
#   inner     ratio, plus one appeal: an archive that compressed nothing keeps
#             the exemption if what it carries identifies as a recognised
#             container and survives a head-level structural check. A gzip of a
#             JPEG and a gzip of ciphertext are the same file to the ratio
#             clause and different files one level in. Added after the three-arm
#             measurement showed the ratio clause costing 30 validated-format
#             false positives, and reported as the post-hoc refinement it is.
#   off       no container exemption at all. The null control, Arm B. Not a
#             candidate for shipping; it exists to price the exemption.
CONTAINER_POLICY_LEGACY = "legacy"
CONTAINER_POLICY_STRICT = "strict-unvalidated"
CONTAINER_POLICY_RATIO = "strict-unvalidated+ratio"
CONTAINER_POLICY_INNER = "strict-unvalidated+ratio+inner"
CONTAINER_POLICY_OFF = "off"

CONTAINER_POLICIES = (
    CONTAINER_POLICY_LEGACY,
    CONTAINER_POLICY_STRICT,
    CONTAINER_POLICY_RATIO,
    CONTAINER_POLICY_INNER,
    CONTAINER_POLICY_OFF,
)

# The policies that require a validator to have run and passed. `inner` is
# `ratio` with one appeal added, so anything true of `ratio` is true of it.
_RATIO_POLICIES = (CONTAINER_POLICY_RATIO, CONTAINER_POLICY_INNER)

# The policies that refuse INCOMPLETE as positive structural proof, and so the
# ones under which a flag on a half-written container is a *deferral* rather
# than a judgement. `legacy` is not among them: under legacy an INCOMPLETE
# container is exempted, which is the silent benign cancellation
# NOVELTY_PROOF_PLAN.md §9 row 3 forbids and Arm A of the Phase 6 experiment
# measured. That behaviour is left exactly as it was measured.
_DEFERRING_POLICIES = (
    CONTAINER_POLICY_STRICT,
    CONTAINER_POLICY_RATIO,
    CONTAINER_POLICY_INNER,
)

# §7.1's "explicit deferred state", and the verdict name services/dashboard
# already renders (GOVERNANCE_OUTCOMES, "no verdict was reached on this event").
# It is not a third truth value: `suspicious` stays True and the signal is
# unchanged, so the alert stands and admissibility ranks it exactly as before.
# What changes is that the record says the validator did not finish, instead of
# claiming a conclusion the evidence does not carry.
DEFERRED = "deferred"

# Off by default, per section 9.4.2 and P6.1: the repair does not ship until the
# measured false-positive cost has been put through D5. An unrecognised value is
# not silently coerced - that would turn a typo in a deployment into a policy
# change nobody chose - so it raises where it is read, at import.
DEFAULT_CONTAINER_POLICY = os.getenv("CONTAINER_EXEMPTION_POLICY", CONTAINER_POLICY_LEGACY)
if DEFAULT_CONTAINER_POLICY not in CONTAINER_POLICIES:
    raise ValueError(
        "CONTAINER_EXEMPTION_POLICY=%r is not one of %s"
        % (DEFAULT_CONTAINER_POLICY, ", ".join(CONTAINER_POLICIES))
    )


def container_explains_entropy(
    container: str | None,
    container_valid: bool | None,
    policy: str,
    compression: dict | None = None,
    inner: dict | None = None,
    status: str | None = None,
) -> tuple[bool, str]:
    """Does the declared container explain high entropy under `policy`?

    Returns `(explains, why)`. `why` names the rule that decided, so a verdict
    can say which policy produced it and an experiment can attribute a flip to a
    specific clause rather than to "the repair".

    The compression clause fails *open*: `compressed is None` means the archive
    did not declare enough to measure, and a policy that flags on missing
    evidence flags on ZIP64 and on truncated reads. Only a measured "compressed
    nothing" withdraws the exemption.
    """
    if not container:
        return False, "no recognised container header"
    if container_valid is False:
        return False, f"the {container} structure is not there behind the header"
    if policy == CONTAINER_POLICY_OFF:
        return False, "the container exemption is disabled"
    if policy == CONTAINER_POLICY_LEGACY:
        if container_valid is True:
            return True, f"a structurally valid {container} container"
        # The decision is unchanged - legacy exempts on the header, which is
        # what Arm A measured - but the sentence has to be true. A truncated ZIP
        # was being recorded as a format with no validator, which is a different
        # gap from the one it is, and both are exempted here for the same wrong
        # reason: the header alone.
        if status == CONTAINER_INCOMPLETE:
            return True, (
                f"a {container} header whose structure is incomplete (the validator "
                "ran and could not finish; legacy exempts on the header anyway)"
            )
        return True, f"a {container} header (this format has no structural validator)"

    # strict, and ratio on top of it
    if container_valid is not True:
        if status == CONTAINER_INCOMPLETE:
            # A validator ran and could not finish - a file still being written,
            # or a truncated one. Saying "no validator ran on it" here was
            # wrong, and it is the difference between a gap in coverage and a
            # measurement that is not finished yet.
            return False, (
                f"the {container} structure is incomplete - the validator ran and "
                "could not finish, so nothing about this file is verified yet"
            )
        return False, (
            f"a {container} header, but no structural validator ran on it - "
            "nothing about this file was verified"
        )
    if policy in _RATIO_POLICIES and compression is not None:
        if compression.get("compressed") is False:
            declared = (
                "declared compression that achieved nothing"
                if compression.get("declares_compression")
                else "stored its payload uncompressed"
            )
            # The appeal. Only `inner` hears it, and only a measured yes wins it:
            # `explains is None` is "could not look", which changes nothing.
            if policy == CONTAINER_POLICY_INNER and inner is not None:
                if inner.get("explains") is True:
                    return True, (
                        f"a structurally valid {container} container that {declared}, "
                        f"but it carries {inner.get('inner_format')} content that "
                        f"validates as {inner.get('inner_status')} - a backup of an "
                        "already-compressed file, not an encryption of a plain one"
                    )
            return False, (
                f"a structurally valid {container} container, but it {declared} "
                f"({compression.get('basis')}) - the format transformed nothing, so it "
                "does not explain the entropy"
            )
    return True, f"a structurally valid {container} container"


def classify(
    file_path: str,
    entropy: float,
    magic: bytes,
    threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    readable: bool = True,
    entropy_delta: float | None = None,
    container_valid: bool | None = None,
    statistics: dict | None = None,
    compression: dict | None = None,
    inner_content: dict | None = None,
    policy: str | None = None,
    container_status: str | None = None,
) -> dict:
    """Decide whether a file event looks like encryption.

    Returns the verdict plus the reason for it, so the ledger entry records why
    something was flagged rather than just that it was, and a `signal` naming
    which of the four detections fired. The signal is what
    services/monitor/admissibility.py adjudicates against: the rules differ in
    how much it costs an attacker to avoid them, so a suppression that may
    cancel one may not be allowed to cancel another, and "suspected_encryption"
    on its own does not say which one this was.

    `readable=False` means the bytes could not be obtained at all. That is a
    third outcome, not a benign one: no measurement was taken, so none is
    reported. Saying "benign" here would be a claim the evidence does not
    support, and on Windows locked files are common enough that folding them
    into "benign" hides real encryption.

    `container_valid` is `containers.validate_container`'s tri-state: True the
    structure holds, False the header is forged, None no opinion (no validator,
    or a file still being written). None keeps the behaviour this function had
    before structural validation existed, which is why it is the default - a
    caller that cannot supply it is not silently opted in to a stricter rule.

    `statistics` is `measure`'s second return value; the block-entropy scalars in
    it are what catch intermittent encryption. Omitting it disables that rule
    rather than guessing at it.

    `container_status` is `containers.container_status`'s name for the same
    validation - VALID / FORGED / INCOMPLETE / UNVALIDATED / UNREADABLE. It is
    strictly more information than `container_valid`, which collapses the last
    three to None, and it is echoed onto the verdict as `validation_state` so
    the ledger entry can say which of them it was. Optional, because a caller
    that does not supply it gets the same decision it always got.

    `compression` is `containers.compression_evidence`'s reading, and `policy`
    one of CONTAINER_POLICIES. Both default to the deployed setting, which is
    `legacy` unless CONTAINER_EXEMPTION_POLICY says otherwise, so a caller that
    supplies neither gets exactly the behaviour this function had before the
    Phase 6 repair existed. The three-arm experiment passes `policy` explicitly.
    """
    policy = policy or DEFAULT_CONTAINER_POLICY
    container = identify_container(magic)
    ransom_ext = has_ransom_extension(file_path)
    high_entropy = entropy >= threshold
    statistics = statistics or {}
    partial = looks_partially_encrypted(statistics)
    # Did the validator run and fail to finish, under a policy that refuses to
    # read that as proof? Then a flag here is a deferral. Gated on INCOMPLETE
    # specifically: UNVALIDATED is a different answer - no validator exists for
    # this format - and naming both `deferred` would hide the coverage gap the
    # repair is about behind a word that sounds like a temporary condition.
    deferring = container_status == CONTAINER_INCOMPLETE and policy in _DEFERRING_POLICIES
    encryption_verdict = DEFERRED if deferring else "suspected_encryption"

    def verdict_of(suspicious: bool, verdict: str, reason: str, signal: str | None) -> dict:
        return {
            "suspicious": suspicious,
            "verdict": verdict,
            "reason": reason,
            "signal": signal,
            "entropy": entropy if readable else None,
            "container_format": container if readable else None,
            "container_valid": container_valid,
            # The validator's own word, and the policy that read it. Both travel
            # with the verdict so every consumer down the chain records the same
            # two values rather than re-reading a global that may have changed.
            "validation_state": container_status,
            "policy": policy,
            "ransom_extension": ransom_ext,
            "entropy_delta": entropy_delta,
        }

    if not readable:
        # A ransomware extension is still a signal even with no bytes to score.
        return verdict_of(
            ransom_ext,
            "suspicious_extension" if ransom_ext else "unreadable",
            "file could not be read (locked by another process); "
            + (
                "flagged on its known ransomware extension alone"
                if ransom_ext
                else "no entropy verdict was possible"
            ),
            "ransom_extension" if ransom_ext else None,
        )

    # Differential entropy, checked before everything else because it is the
    # signal that survives a spoofed header *and* a forged structure: an
    # encryptor can write "PK\x03\x04" over its ciphertext and can even emit a
    # real archive around it, but it cannot make the file look like it was
    # always that random. A rise this size on a path already measured means the
    # content was replaced, not edited.
    if entropy_delta is not None and entropy_delta >= ENTROPY_RISE_THRESHOLD and entropy >= ENTROPY_RISE_FLOOR:
        reason = (
            f"entropy rose {entropy_delta} to {entropy} on a file already being watched, "
            "which is replacement rather than editing"
        )
        if container:
            reason += f"; the {container} header does not explain a rise this large"
        return verdict_of(True, "suspected_encryption", reason, "entropy_rise")

    # Structural validation. The container exemption below is what makes a
    # legitimate archive benign, and until this check existed it could be
    # borrowed for the price of four bytes - `spoofer` in the simulator does
    # exactly that and went undetected 8 times out of 8. A header whose format
    # is not there behind it is evidence, not an explanation.
    if container and container_valid is False and (high_entropy or partial):
        return verdict_of(
            True,
            "suspected_encryption",
            f"the file declares a {container} container but the {container} structure is not "
            f"there behind it, and the content is high entropy ({entropy})",
            "structural_mismatch",
        )

    # Intermittent encryption. Whole-file entropy is under the threshold, but a
    # substantial run of blocks is at ciphertext entropy and the rest is not -
    # which is an average hiding a file that is part ciphertext, not a file that
    # is uniformly ordinary. Gated on the container *not* being structurally
    # valid: a real PDF with an embedded JPEG, and every .docx, has this profile
    # by design.
    # `container_valid is not True` under legacy: only a validator that ran and
    # passed cancels this signal, so the "no validator" case never reached it.
    # Under `ratio` a valid-but-uncompressing container stops cancelling it too,
    # which is what catches a ZIP_STORED archive of alternating ciphertext and
    # prose - measured at 6.84 bits/byte in P5.4 and returned as plain `benign`.
    partial_explained = container_valid is True and policy != CONTAINER_POLICY_OFF
    if partial_explained and policy in _RATIO_POLICIES and compression is not None:
        partial_explained = compression.get("compressed") is not False
        if not partial_explained and policy == CONTAINER_POLICY_INNER:
            partial_explained = (inner_content or {}).get("explains") is True
    if not high_entropy and partial and not partial_explained:
        return verdict_of(
            True,
            encryption_verdict,
            f"whole-file entropy {entropy} is below {threshold}, but "
            f"{statistics['high_entropy_block_fraction']:.0%} of its "
            f"{statistics['entropy_blocks']} blocks are at or above {HIGH_ENTROPY_BLOCK} "
            f"with a spread of {statistics['entropy_block_spread']} - part of this file was "
            "replaced with ciphertext and the rest was left alone"
            + (
                "; the container's own validator did not finish, so this is deferred "
                "rather than concluded"
                if deferring
                else ""
            ),
            "partial_entropy",
        )

    # The false-positive mitigation: high entropy explained by the format. What
    # counts as an explanation is the policy's decision, and the reason string
    # carries whichever clause decided, either way.
    explains, why = container_explains_entropy(
        container, container_valid, policy, compression, inner_content, container_status
    )
    if high_entropy and explains and not ransom_ext:
        return verdict_of(
            False, "benign_compressed", f"entropy {entropy} explained by {why}", None
        )

    if high_entropy:
        reason = f"entropy {entropy} >= {threshold}; {why}"
        if ransom_ext:
            reason += " and a known ransomware extension"
        return verdict_of(True, encryption_verdict, reason, "static_entropy")

    if ransom_ext:
        return verdict_of(
            True,
            "suspicious_extension",
            f"known ransomware extension on a low-entropy file (entropy {entropy})",
            "ransom_extension",
        )

    return verdict_of(False, "benign", f"entropy {entropy} below threshold {threshold}", None)
