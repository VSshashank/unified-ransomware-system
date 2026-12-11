"""Structural validation of a declared container format - AS.

The false-positive mitigation in detection.py trusts a file's first four bytes:
high entropy that a declared ZIP, PNG or JPEG header explains is compression,
not encryption. Four bytes cost an attacker nothing. The `spoofer` family in
scripts/ransomware_simulator.py writes exactly those four bytes over its
ciphertext, and reports/simulator_families.json records the result - 0 of 8
files flagged, verdict `benign_compressed`, reason "entropy 7.99 explained by
zip container". The mitigation was turned into the evasion.

This module asks the question a magic byte cannot: is the rest of the file
shaped like the format it claims to be? A container format is a structure, not a
prefix. ZIP frames each member in a local header and closes with a central
directory. PNG CRCs its image header and ends with IEND. JPEG chains
length-prefixed marker segments up to the start of scan. PDF numbers its objects
and names the offset of its cross-reference table. ISO base media tiles its boxes
end to end. Ciphertext satisfies none of them, and an encryptor that wanted to
satisfy them would have to leave enough real structure behind to still *be* that
format - which is the whole point. The cost of borrowing the exemption goes from
four bytes to a working encoder.

Three outcomes, not two
-----------------------
A file that is still being written also fails a structural check, and it fails
it for an innocent reason: an archiver appending to a 500MB ZIP has no central
directory yet, and a video export has no `moov` yet. Calling that forged would
invent a false-positive class that did not exist before - and it would fire on
every large legitimate write, which is worse than the hole it closes.

So every validator here separates two questions:

    does the *leading* structure parse?   -> is this the format at all
    is the *terminal* structure present?  -> is it finished

    head ok, tail ok      VALID        the format, complete
    head ok, tail absent  INCOMPLETE   the format, still being written
    head bad              FORGED       a header pasted over something else

`container_status` returns those by name; `validate_container` projects them to
the tri-state the detector consumes, where INCOMPLETE and "no validator for this
format" both become None - no verdict, keep the behaviour that existed before
this module. A file mid-write gets the benefit of the doubt and is judged
properly on the next write event, which arrives milliseconds later.

`None` for an unvalidated format is load-bearing and is not a failure. Treating
"I cannot parse RAR" as "this RAR is encrypted" would convert every format
without a validator into an alert, which is precisely the false-positive failure
this layer exists to prevent. Only the formats in `_VALIDATORS` are decided;
everything else keeps the behaviour it had before.

Known limits, stated rather than hidden:

  * A ZIP whose central directory sits between the sampled head and the sampled
    tail is checked for bounds but not for signature - reaching it would mean a
    third read on the detection path.
  * GZIP has no terminal check here. Its CRC-32 trailer can only be verified by
    inflating the whole member, so a truncated GZIP reads as VALID.
  * A JPEG truncated *before* its start-of-scan marker - the first few hundred
    bytes of a write - reads as FORGED rather than INCOMPLETE.

Every check is bounded. This runs on the detection path, which has a sub-100ms
budget, so each walk stops after MAX_WALK_RECORDS records or MAX_WALK_BYTES
bytes, and nothing inflates more than _GZIP_PROBE_OUTPUT bytes.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zlib

# How much of the end of a file the terminal checks need. A ZIP's
# end-of-central-directory record may be followed by a comment of up to 65535
# bytes, which is the longest any validator here has to reach back through.
CONTAINER_TAIL_BYTES = 64 * 1024

# Walk bounds. A forged structure fails inside the first record or two; walking
# further buys nothing and costs latency on every legitimate file.
MAX_WALK_RECORDS = 64
MAX_WALK_BYTES = 256 * 1024

VALID = "valid"
FORGED = "forged"
INCOMPLETE = "incomplete"
UNVALIDATED = "unvalidated"
UNREADABLE = "unreadable"


# ------------------------------------------------------------------------ zip

_ZIP_LOCAL_HEADER = b"PK\x03\x04"
_ZIP_CENTRAL_HEADER = b"PK\x01\x02"
_ZIP_EOCD = b"PK\x05\x06"
_ZIP_SPANNED = b"PK\x07\x08"
_ZIP_EOCD_SIZE = 22
_ZIP_LOCAL_HEADER_SIZE = 30

# Compression methods APPNOTE assigns. Stored and deflate are essentially all
# that occur; the rest are listed so a legitimate exotic archive is not called a
# forgery. The value matters because it is two bytes an encryptor does not get
# to choose - random bytes land outside this set 99.97% of the time.
_ZIP_METHODS = frozenset({0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 19, 20, 93, 94, 95, 96, 97, 98})


def _zip_head(head: bytes) -> bool:
    """Does the first local file header parse as one?"""
    if head.startswith(_ZIP_EOCD):
        return True  # an empty archive is nothing but its EOCD

    body = head[4:] if head.startswith(_ZIP_SPANNED) else head
    if not body.startswith(_ZIP_LOCAL_HEADER) or len(body) < _ZIP_LOCAL_HEADER_SIZE:
        return False

    version, flags, method, _time, _date, _crc, _csize, _usize, name_length, extra_length = struct.unpack(
        "<HHHHHIIIHH", body[4:_ZIP_LOCAL_HEADER_SIZE]
    )
    if method not in _ZIP_METHODS or version > 100:
        return False
    if not 1 <= name_length <= 4096 or extra_length > 4096:
        return False

    name = body[_ZIP_LOCAL_HEADER_SIZE : _ZIP_LOCAL_HEADER_SIZE + name_length]
    if len(name) < name_length:
        return True  # header is sound, the name is past the sample
    # Member names are text. Control bytes in one mean these were never a name.
    return all(byte >= 0x20 or byte in (0x09,) for byte in name)


def _zip_tail(head: bytes, tail: bytes, size: int) -> bool:
    index = tail.rfind(_ZIP_EOCD)
    if index < 0 or len(tail) - index < _ZIP_EOCD_SIZE:
        return False

    record = tail[index : index + _ZIP_EOCD_SIZE]
    entries, directory_size, directory_offset, comment_length = struct.unpack("<HIIH", record[10:22])

    # Everything after the record is the archive comment, and its length is
    # declared. A record whose declared comment does not reach exactly the end
    # of the file is not the record that closes this archive.
    if len(tail) - index - _ZIP_EOCD_SIZE != comment_length:
        return False
    if entries == 0:
        return directory_size == 0

    # `tail` is a suffix of the file, so its own start is size - len(tail).
    tail_start = size - len(tail)
    if directory_offset + directory_size > tail_start + index:
        return False

    signature = _bytes_at(head, tail, tail_start, directory_offset, len(_ZIP_CENTRAL_HEADER))
    return signature is None or signature == _ZIP_CENTRAL_HEADER


def _validate_zip(head: bytes, tail: bytes, size: int) -> str:
    if not _zip_head(head):
        return FORGED
    return VALID if _zip_tail(head, tail, size) else INCOMPLETE


def _bytes_at(head: bytes, tail: bytes, tail_start: int, offset: int, length: int) -> bytes | None:
    """`length` bytes at absolute `offset`, or None when neither sample holds them."""
    if offset < 0 or length <= 0:
        return None
    if offset + length <= len(head):
        return head[offset : offset + length]
    if offset >= tail_start:
        start = offset - tail_start
        if start + length <= len(tail):
            return tail[start : start + length]
    return None


# ----------------------------------------------------------------------- gzip

# Enough of the stream to prove it inflates, and a cap on what that is allowed
# to produce. A gzip member is self-describing from its first block, so a
# forgery fails immediately; the caps exist so a legitimate 1MB member does not
# cost a megabyte of inflation on the detection path.
_GZIP_PROBE_BYTES = 64 * 1024
_GZIP_PROBE_OUTPUT = 64 * 1024


def _validate_gzip(head: bytes, tail: bytes, size: int) -> str:
    """Header fields, then a bounded inflate.

    The two header bytes after the magic are checkable on their own - deflate is
    the only compression method ever assigned, and three of the flag bits are
    reserved and must be zero - but they are only two bytes, and two bytes are
    as forgeable as four. The inflate is what actually costs something: to pass
    it an encryptor has to emit a real deflate stream.

    No INCOMPLETE state: gzip's only terminal structure is a CRC-32 over the
    uncompressed data, which cannot be checked without inflating the whole
    member. A truncated gzip therefore reads as VALID here.
    """
    if len(head) < 18:  # 10-byte header + a minimal member + 8-byte trailer
        return FORGED
    if head[2] != 8:  # CM: deflate
        return FORGED
    if head[3] & 0xE0:  # FLG: reserved bits
        return FORGED

    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    produced = decompressor.decompress(head[:_GZIP_PROBE_BYTES], _GZIP_PROBE_OUTPUT)
    # A truncated member is expected - only a prefix was fed in - so "no error"
    # is the pass condition rather than "reached the end". It still has to have
    # produced something, or a file that is all header would pass.
    return VALID if (produced or decompressor.eof) else FORGED


# ----------------------------------------------------------------------- zlib

def _validate_zlib(head: bytes, tail: bytes, size: int) -> str:
    """A bare RFC 1950 stream: header checksum, then the same bounded inflate.

    Same posture as gzip, for the same reason. The two header bytes are only
    two bytes; what costs an encryptor something is emitting a deflate stream
    that inflates. No INCOMPLETE state: the Adler-32 trailer is only checked
    when the whole stream fits in the sample, so a truncated stream reads VALID.

    What this does not stop, stated: `zlib.compress(ciphertext)` is a real
    stream and passes, exactly as `gzip.compress(ciphertext)` already does.
    Under the deployed `legacy` policy both are exempted; the `ratio` policy's
    compression-yield clause is what catches them (COMPRESSION_MEASURED_FORMATS).
    """
    if len(head) < 6:  # 2-byte header + a minimal block + 4-byte Adler-32
        return FORGED
    if head[0] & 0x0F != 8 or ((head[0] << 8) | head[1]) % 31 or head[1] & 0x20:
        return FORGED  # not deflate, bad header checksum, or a preset dictionary

    decompressor = zlib.decompressobj(zlib.MAX_WBITS)
    produced = decompressor.decompress(head[:_GZIP_PROBE_BYTES], _GZIP_PROBE_OUTPUT)
    return VALID if (produced or decompressor.eof) else FORGED


# ------------------------------------------------------------------------ ole

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OLE_SPECIAL_SECTORS = {0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC}  # free, end, FAT, DIFAT


def _validate_ole(head: bytes, tail: bytes, size: int) -> str:
    """A Compound File Binary ([MS-CFB]): legacy .doc, .xls, .ppt, .msi, .msg.

    Registered because Govdocs1's real documents showed what leaving it out
    costs: 92 of 971 files flagged by the rule, every one an OLE file (or a
    Flash file), 67 of them PowerPoint decks of compressed pictures
    (2026-12-11).

    Three things are checked, and the second and third are the ones an encryptor
    pays for. (1) The 512-byte header's fixed fields. (2) Every FAT sector the
    header lists that lies inside the head or tail sample: each entry must be a
    sector inside the file or one of the four special values; a sector of
    ciphertext is 128 or 1,024 random 32-bit words and essentially none pass.
    (3) The first directory entry, if it lies in a sample, must be the root
    storage (object type 5, a red/black colour flag, an even name length of at
    most 64 bytes). The root's *name* is not checked: real files in Govdocs1
    store it as "R", not "Root Entry". At least one of (2) and (3) must be
    reachable. A header-preserving encryptor that keeps 512 bytes keeps the
    header and loses (2) and (3), and is FORGED.

    What this does not stop, stated: an encryptor that keeps the header, the FAT
    and the directory intact and encrypts only stream contents leaves a VALID
    compound file, and under the deployed `legacy` policy a VALID container is
    exempt. That is format-aware encryption, the same class as an encrypted
    member inside a valid ZIP. When neither a FAT sector nor the directory lies
    in the samples the answer is FORGED, not UNVALIDATED: `legacy` exempts any
    header that is not FORGED, so "could not look" would hand the exemption to
    a header-preserving encryptor - the behaviour before registration, where
    such a file was judged on its entropy alone, is the safe one.
    """
    if len(head) < 512 or not head.startswith(_OLE_MAGIC):
        return FORGED
    _minor, major, order, shift, mini_shift = struct.unpack_from("<HHHHH", head, 24)
    if order != 0xFFFE or (major, shift) not in ((3, 9), (4, 12)) or mini_shift != 6:
        return FORGED
    if head[34:40] != b"\x00" * 6 or struct.unpack_from("<I", head, 56)[0] != 4096:
        return FORGED
    fat_count, first_dir = struct.unpack_from("<II", head, 44)
    sector = 1 << shift
    sectors = max(0, (size - sector + sector - 1) // sector)  # sectors after the header
    fat_sectors = struct.unpack_from("<109I", head, 76)[:min(fat_count, 109)]
    if fat_count == 0 or first_dir >= sectors or any(f >= sectors for f in fat_sectors):
        return FORGED

    def read(offset: int, length: int) -> bytes | None:
        if offset + length <= len(head):
            return head[offset:offset + length]
        tail_start = size - len(tail)
        if offset >= tail_start and offset + length <= size:
            return tail[offset - tail_start:offset - tail_start + length]
        return None

    checked = 0
    per_sector = sector // 4
    for fat_sector in fat_sectors:
        fat = read((fat_sector + 1) * sector, sector)
        if fat is None:
            continue
        checked += 1
        entries = struct.unpack(f"<{per_sector}I", fat)
        if any(e >= sectors and e not in _OLE_SPECIAL_SECTORS for e in entries):
            return FORGED
    root = read((first_dir + 1) * sector, 128)
    if root is not None:
        checked += 1
        name_length, object_type, colour = struct.unpack_from("<HBB", root, 64)
        if object_type != 5 or colour > 1 or name_length > 64 or name_length % 2:
            return FORGED
    return VALID if checked else FORGED


# ------------------------------------------------------------------------ png

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_PNG_IEND = b"\x00\x00\x00\x00IEND\xaeB`\x82"
_PNG_IHDR_LENGTH = 13
_PNG_HEADER_END = 8 + 4 + 4 + _PNG_IHDR_LENGTH + 4


def _validate_png(head: bytes, tail: bytes, size: int) -> str:
    """IHDR first with a correct CRC, IEND last.

    The CRC-32 is what makes this expensive to forge: four bytes computed over a
    header the encryptor does not control, so it cannot be carried across from
    the original file while the pixel data underneath is replaced.
    """
    if not head.startswith(_PNG_MAGIC) or len(head) < _PNG_HEADER_END:
        return FORGED
    if head[12:16] != b"IHDR" or int.from_bytes(head[8:12], "big") != _PNG_IHDR_LENGTH:
        return FORGED
    if zlib.crc32(head[12:29]) != int.from_bytes(head[29:33], "big"):
        return FORGED
    if int.from_bytes(head[16:20], "big") == 0 or int.from_bytes(head[20:24], "big") == 0:
        return FORGED

    return VALID if tail.endswith(_PNG_IEND) else INCOMPLETE


# ----------------------------------------------------------------------- jpeg

# Markers that stand alone - no length field follows them.
_JPEG_STANDALONE = frozenset({0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9})
_JPEG_SOS = 0xDA
_JPEG_EOI = b"\xff\xd9"
# Some encoders and camera pipelines append a little padding after EOI. A short
# allowance keeps those legitimate without letting the check pass on a file
# where those two bytes merely occur by chance somewhere in the middle.
_JPEG_EOI_SLACK = 64


def _jpeg_head(head: bytes, size: int) -> bool:
    """Walk the marker chain from SOI to the start of scan.

    Reaching SOS is the bar rather than "some segments parsed", because every
    encoder writes the whole header block before any scan data - so a JPEG
    caught mid-write still has SOS, while random bytes have to guess their way
    to a 0xDA marker through length fields they do not control.
    """
    if not head.startswith(b"\xff\xd8"):
        return False

    offset = 2
    segments = 0
    limit = min(len(head), MAX_WALK_BYTES)

    while offset + 4 <= limit and segments < MAX_WALK_RECORDS:
        if head[offset] != 0xFF:
            return False
        marker = head[offset + 1]
        if marker == 0xFF:  # fill byte before the real marker
            offset += 1
            continue
        if marker in _JPEG_STANDALONE:
            offset += 2
            continue
        if marker == _JPEG_SOS:
            # Entropy-coded scan data follows and is not length-framed.
            return segments > 0
        length = int.from_bytes(head[offset + 2 : offset + 4], "big")
        if length < 2 or offset + 2 + length > size:
            return False
        offset += 2 + length
        segments += 1

    return False


def _validate_jpeg(head: bytes, tail: bytes, size: int) -> str:
    if not _jpeg_head(head, size):
        return FORGED
    complete = tail.rfind(_JPEG_EOI) >= len(tail) - len(_JPEG_EOI) - _JPEG_EOI_SLACK
    return VALID if complete else INCOMPLETE


# ------------------------------------------------------------------------ pdf

_PDF_OBJECT = re.compile(rb"\d+\s+\d+\s+obj")
_PDF_OBJECT_PROBE = 64 * 1024
_PDF_EOF = b"%%EOF"
# The trailer is the last thing written and %%EOF closes it. A little trailing
# whitespace is normal; a megabyte of ciphertext after it is not.
_PDF_EOF_SLACK = 64


def _validate_pdf(head: bytes, tail: bytes, size: int) -> str:
    """`%PDF-` and a numbered object, then `startxref` and `%%EOF` at the end.

    The five-byte header alone is no better than a magic number, so the leading
    check also requires a real indirect-object definition - `12 0 obj`. Random
    bytes produce that pattern about once in 70,000 sampled files.
    """
    if not head.startswith(b"%PDF-"):
        return FORGED
    if not _PDF_OBJECT.search(head[:_PDF_OBJECT_PROBE]):
        return FORGED

    if b"startxref" not in tail and b"startxref" not in head:
        return INCOMPLETE
    index = tail.rfind(_PDF_EOF)
    complete = index >= 0 and len(tail) - index - len(_PDF_EOF) <= _PDF_EOF_SLACK
    return VALID if complete else INCOMPLETE


# ------------------------------------------------------------------- iso-bmff

_BOX_TYPE = re.compile(rb"[A-Za-z0-9 \xa9\-_]{4}")
# Box types large enough to run past the end of a file that is still being
# written. A declared size that overruns EOF is only forgiven for one of these -
# random bytes reach a four-character type from this set about once in 10^9
# files, so the forgiveness cannot be borrowed by a forgery.
_BMFF_STREAMING_BOXES = frozenset({b"mdat", b"moov", b"moof", b"mfra", b"free", b"skip", b"meta", b"uuid"})


def _validate_iso_bmff(head: bytes, tail: bytes, size: int) -> str:
    """MP4/MOV/M4A: a chain of length-prefixed boxes with `ftyp` first.

    Every box declares its own size and the sizes have to tile the file exactly.
    A real container's media payload is high entropy - that is what compressed
    video is - but the frame around it is not, and the frame is what is checked.
    """
    if head[4:8] != b"ftyp":
        return FORGED

    offset = 0
    boxes = 0
    limit = min(len(head), MAX_WALK_BYTES)

    while offset + 8 <= limit and boxes < MAX_WALK_RECORDS:
        box_size = int.from_bytes(head[offset : offset + 4], "big")
        box_type = head[offset + 4 : offset + 8]
        if not _BOX_TYPE.fullmatch(box_type):
            return FORGED

        if box_size == 1:  # 64-bit size in the eight bytes that follow
            if offset + 16 > len(head):
                return INCOMPLETE
            box_size = int.from_bytes(head[offset + 8 : offset + 16], "big")
        elif box_size == 0:  # runs to end of file; only legal for the last box
            return VALID if boxes >= 1 else FORGED

        if box_size < 8:
            return FORGED
        if offset + box_size > size:
            # The chain is sound up to a box that has not finished landing.
            return INCOMPLETE if box_type in _BMFF_STREAMING_BOXES else FORGED

        offset += box_size
        boxes += 1
        if offset == size:
            return VALID if boxes >= 2 else FORGED

    # Ran out of sampled head with the chain still intact. `ftyp` plus at least
    # one more box that tiles correctly is as much as a bounded read can see.
    return VALID if boxes >= 2 else FORGED


# ------------------------------------------------------------------- git pack

# A git packfile: "PACK", a version, an object count, the objects, then a SHA-1
# of everything before it. Before this was registered the benign soak flagged
# about 1,830 pack and index writes an hour, and suspended git once an hour
# (docs/LIMITATIONS.md §27).
_GIT_PACK_MAGIC = b"PACK"
_GIT_IDX_MAGIC = b"\xfftOc"
_GIT_SHA1 = 20
# Object types 1-4 are commit, tree, blob, tag; 6 and 7 are the two deltas.
# 0 and 5 are never written.
_GIT_OBJECT_TYPES = frozenset({1, 2, 3, 4, 6, 7})
_GIT_OFS_DELTA, _GIT_REF_DELTA = 6, 7
# The most inflation one validation may do. A pack of ordinary source inflates
# 3-5x, so a full 1 MiB sample stays well inside this; a pack whose first
# megabyte inflates past it is not walked further (see the limits below).
_GIT_INFLATE_BUDGET = 16 * 1024 * 1024
_GIT_INFLATE_STEP = 1024 * 1024
_GIT_FEED_BYTES = 64 * 1024


def _git_inflate(data: bytes, pos: int, declared: int, budget: list[int]) -> int | None:
    """Inflate one object's zlib stream starting at `pos`.

    Returns the offset just past the stream, -1 if the data ran out first (a
    file still being written), or None if the stream is not one: a bad zlib
    header, a deflate error, or an inflated length that is not the length the
    object header declared.
    """
    if pos + 2 > len(data):
        return -1
    if data[pos] & 0x0F != 8 or ((data[pos] << 8) | data[pos + 1]) % 31:
        return None
    decompressor = zlib.decompressobj()
    produced = 0
    cursor = pos
    pending = b""
    while not decompressor.eof:
        if not pending:
            if cursor >= len(data):
                return -1
            pending = data[cursor:cursor + _GIT_FEED_BYTES]
            cursor += len(pending)
        out = decompressor.decompress(pending, _GIT_INFLATE_STEP)
        pending = decompressor.unconsumed_tail
        produced += len(out)
        budget[0] -= len(out)
        if produced > declared:
            return None
        if budget[0] < 0:
            raise _GitBudgetSpent
    if produced != declared:
        return None
    return cursor - len(decompressor.unused_data) - len(pending)


class _GitBudgetSpent(Exception):
    pass


def _validate_git_pack(head: bytes, tail: bytes, size: int) -> str:
    """Walk every object in the sample: header, delta base, inflated length.

    Whole file in hand (anything up to the 1 MiB head sample, which is most
    packs a working copy writes): a pack whose trailing SHA-1 matches is VALID
    outright. Otherwise the objects are walked from the start. Each must carry
    a real type, inflate as zlib, and inflate to exactly the length its header
    declares; a delta's base offset must point back inside the pack. Ciphertext
    fails one of those on its first object. Data that simply stops part-way -
    `git index-pack` receiving a clone, `pack-objects` during gc - is
    INCOMPLETE; a complete walk with a wrong or missing trailer is FORGED.

    Limits, stated: a pack larger than the head sample is walked over the head
    only, and the SHA-1 cannot be checked without reading all of it, so a pack
    whose first megabyte is intact and whose remainder was encrypted reads
    VALID - the same first-megabyte limit as the entropy sample itself. A walk
    that spends _GIT_INFLATE_BUDGET stops and is judged on what it saw.
    """
    if head[:4] != _GIT_PACK_MAGIC:
        return FORGED
    if len(head) >= 8 and struct.unpack(">I", head[4:8])[0] not in (2, 3):
        return FORGED
    if len(head) < 12:
        return INCOMPLETE  # git has not finished writing its own 12-byte header
    count = struct.unpack(">I", head[8:12])[0]
    whole = size <= len(head)
    data = head[:size] if whole else head
    if whole and size >= 12 + _GIT_SHA1 and \
            hashlib.sha1(data[:-_GIT_SHA1]).digest() == data[-_GIT_SHA1:]:
        return VALID

    budget = [_GIT_INFLATE_BUDGET]
    pos, walked = 12, 0
    try:
        while walked < count:
            start = pos
            if pos >= len(data):
                return INCOMPLETE if whole else VALID
            byte = data[pos]
            kind = (byte >> 4) & 7
            declared, shift = byte & 0x0F, 4
            pos += 1
            while byte & 0x80:
                if pos >= len(data):
                    return INCOMPLETE if whole else VALID
                byte = data[pos]
                declared |= (byte & 0x7F) << shift
                shift += 7
                pos += 1
                if shift > 70:
                    return FORGED
            if kind not in _GIT_OBJECT_TYPES:
                return FORGED
            if kind == _GIT_OFS_DELTA:
                if pos >= len(data):
                    return INCOMPLETE if whole else VALID
                byte = data[pos]
                distance = byte & 0x7F
                pos += 1
                while byte & 0x80:
                    if pos >= len(data):
                        return INCOMPLETE if whole else VALID
                    byte = data[pos]
                    distance = ((distance + 1) << 7) | (byte & 0x7F)
                    pos += 1
                if distance == 0 or distance > start - 12:
                    return FORGED  # a base before the first object, or itself
            elif kind == _GIT_REF_DELTA:
                pos += _GIT_SHA1
            end = _git_inflate(data, pos, declared, budget)
            if end is None:
                return FORGED
            if end == -1:
                return INCOMPLETE if whole else VALID
            pos = end
            walked += 1
    except _GitBudgetSpent:
        return VALID if walked else INCOMPLETE
    if not whole:
        return VALID
    remaining = len(data) - pos
    if remaining < _GIT_SHA1:
        return INCOMPLETE  # every object written, the trailer not yet
    # Every declared object parsed and the trailer is there, but the SHA-1
    # check at the top already failed: altered bytes, or extra bytes after it.
    return FORGED


def _validate_git_idx(head: bytes, tail: bytes, size: int) -> str:
    """A version-2 pack index: fan-out table, sorted names, checksummed.

    The fan-out table is 256 cumulative counts and must never decrease; its
    last entry is the object count N, which fixes the file's length up to the
    large-offset table. The N object names that follow must be strictly
    ascending and each must sit in the fan-out bucket its first byte names.
    With the whole file in hand the trailing SHA-1 settles it. Ciphertext
    breaks the monotone fan-out within its first few entries.

    An index still being written (git writes it in one pass to a temporary
    file) is INCOMPLETE when everything present checks out. Limit, stated: past
    the head sample only the length arithmetic is checked.
    """
    if head[:4] != _GIT_IDX_MAGIC:
        return FORGED
    if len(head) < 8:
        return INCOMPLETE
    if struct.unpack(">I", head[4:8])[0] != 2:
        return FORGED
    present = min(256, (min(len(head), size) - 8) // 4)
    fanout = struct.unpack(f">{present}I", head[8:8 + 4 * present])
    if any(b < a for a, b in zip(fanout, fanout[1:])):
        return FORGED
    if present < 256:
        return INCOMPLETE  # shorter than its own fan-out table, and what is there is monotone
    count = fanout[-1]
    minimum = 8 + 1024 + count * (_GIT_SHA1 + 4 + 4) + 2 * _GIT_SHA1
    complete = size >= minimum
    if complete and ((size - minimum) % 8 or (size - minimum) // 8 > count):
        return FORGED
    whole = size <= len(head)
    data = head[:size] if whole else head

    names_at = 8 + 1024
    available = min(count, max(0, (len(data) - names_at) // _GIT_SHA1))
    previous = None
    for i in range(available):
        name = data[names_at + i * _GIT_SHA1:names_at + (i + 1) * _GIT_SHA1]
        if previous is not None and name <= previous:
            return FORGED
        bucket = name[0]
        if not (fanout[bucket - 1] if bucket else 0) <= i < fanout[bucket]:
            return FORGED
        previous = name

    if whole and complete:
        if hashlib.sha1(data[:-_GIT_SHA1]).digest() != data[-_GIT_SHA1:]:
            return FORGED
        return VALID
    if whole:
        return INCOMPLETE
    return VALID


# -------------------------------------------------------------------- dispatch

_VALIDATORS = {
    "zip": _validate_zip,
    "gzip": _validate_gzip,
    "zlib": _validate_zlib,
    "ole": _validate_ole,
    "git-pack": _validate_git_pack,
    "git-idx": _validate_git_idx,
    "png": _validate_png,
    "jpeg": _validate_jpeg,
    "pdf": _validate_pdf,
    "iso-bmff": _validate_iso_bmff,
}

# The formats a FORGED can be returned for. Exposed so callers - and the
# write-up - can state exactly which containers are decided and which are taken
# on trust, rather than implying the check is universal.
VALIDATED_FORMATS = frozenset(_VALIDATORS)


def container_status(
    head: bytes, tail: bytes, container: str | None, size: int | None = None
) -> str:
    """VALID / FORGED / INCOMPLETE / UNVALIDATED / UNREADABLE for one file.

    `head` is the leading sample the detector already read; `tail` must be a
    suffix of the same file (pass `head` itself when the file is small enough
    that the head *is* the whole file). `size` is the file's real length, which
    ZIP's offset arithmetic and ISO-BMFF's box tiling both need; it defaults to
    the larger sample, which is correct exactly when the file fits in one.
    """
    validator = _VALIDATORS.get(container or "")
    if validator is None:
        return UNVALIDATED
    if not head:
        # No bytes to judge. A locked or empty file is not a forged one, and
        # answering FORGED here would flag every file the reader lost a race with.
        return UNREADABLE
    if size is None:
        size = max(len(head), len(tail))

    try:
        return validator(head, tail, size)
    except (struct.error, ValueError, IndexError, zlib.error):
        # A structure that cannot be parsed at all has failed, and failing is
        # the answer - not an exception escaping onto the detection path.
        return FORGED


def tristate(status: str) -> bool | None:
    """A `container_status` name projected to the tri-state the detector consumes.

    True is VALID, False is FORGED, and None is everything else - no validator,
    still being written, or nothing readable. None means "no verdict", and the
    caller must keep whatever behaviour it had without this check.

    Exposed separately from `validate_container` so a caller that needs both the
    name and the tri-state pays for one validation rather than two. The name is
    what the ledger records: it is the difference between "this format has no
    validator" and "the validator ran and could not finish", and after the fact
    the tri-state's None cannot tell those apart.
    """
    if status == VALID:
        return True
    if status == FORGED:
        return False
    return None


def validate_container(
    head: bytes, tail: bytes, container: str | None, size: int | None = None
) -> bool | None:
    """`container_status` as the tri-state the detector consumes."""
    return tristate(container_status(head, tail, container, size))


# --------------------------------------------------- declared compression yield

# The high-entropy container exemption rests on a premise: the format explains
# the randomness. For the two general-purpose compressors that have validators
# here, that premise is checkable against the container's own declarations. If
# the archive stored its payload verbatim, or ran a compressor over it that
# achieved nothing, then the container transformed nothing - and whatever made
# the bytes random was there before the container was.
#
# This is deliberately not a new structural validator. Chapter 9 §9.13 rules
# those out for the eleven unvalidated formats, and nothing here validates
# anything: it reads sizes a valid archive has already declared about itself.

_ZIP_CENTRAL_SIZE = 46
_ZIP64_SENTINEL = 0xFFFFFFFF
_ZIP_STORED = 0
_ZIP_MAX_MEMBERS = 256

# 0.95 rather than 1.0. Deflate over incompressible input still emits stored
# blocks with a five-byte header every 65535 bytes, and a small archive pays a
# fixed central-directory cost - both put a genuinely-uncompressed ratio either
# side of 1.0. Anything that compressed even five percent is credited.
COMPRESSION_YIELD_THRESHOLD = 0.95

# Formats this is measured for. Deliberately only the general-purpose
# compressors: a noisy photograph is genuinely explained by JPEG, and a PNG of
# noise is a real PNG whose deflate could not help it. Holding those to a
# compression ratio would call the format a liar for doing its job.
COMPRESSION_MEASURED_FORMATS = frozenset({"zip", "gzip", "zlib"})

# wbits for zlib.decompressobj: gzip framing, or a bare zlib stream.
_STREAM_WBITS = {"gzip": 16 + zlib.MAX_WBITS, "zlib": zlib.MAX_WBITS}


def _zip_declared_sizes(tail: bytes) -> tuple[int, int, bool, int]:
    """Sum the central directory's declared sizes.

    Returns `(compressed, uncompressed, any_method_declared, members_read)`.
    The central directory sits at the end of the archive, so `tail` is where it
    is; a member whose sizes are the ZIP64 sentinel keeps its real sizes in an
    extra field and is skipped rather than guessed at.
    """
    compressed = uncompressed = members = 0
    declares = False
    index = tail.find(_ZIP_CENTRAL_HEADER)
    while index >= 0 and members < _ZIP_MAX_MEMBERS:
        record = tail[index : index + _ZIP_CENTRAL_SIZE]
        if len(record) < _ZIP_CENTRAL_SIZE:
            break
        (method,) = struct.unpack("<H", record[10:12])
        csize, usize = struct.unpack("<II", record[20:28])
        if method != _ZIP_STORED:
            declares = True
        if csize != _ZIP64_SENTINEL and usize != _ZIP64_SENTINEL and usize > 0:
            compressed += csize
            uncompressed += usize
            members += 1
        index = tail.find(_ZIP_CENTRAL_HEADER, index + 1)
    return compressed, uncompressed, declares, members


def _gzip_yield(head: bytes, container: str = "gzip") -> tuple[float | None, str]:
    """Bytes produced per byte consumed by a bounded inflate of the head.

    `_validate_gzip` already runs this inflate to prove the stream is real; this
    reads the same operation for a second fact. Deflate over ciphertext emits
    stored blocks, so it returns very close to one byte out per byte in. Deflate
    over anything compressible returns several.
    """
    consumed_input = head[:_GZIP_PROBE_BYTES]
    if len(consumed_input) < (18 if container == "gzip" else 6):
        return None, f"member shorter than a {container} header and trailer"
    decompressor = zlib.decompressobj(_STREAM_WBITS[container])
    produced = decompressor.decompress(consumed_input, _GZIP_PROBE_OUTPUT)
    consumed = len(consumed_input) - len(decompressor.unconsumed_tail)
    if consumed <= 0 or not produced:
        return None, "inflate produced nothing measurable"
    return len(produced) / consumed, (
        f"bounded inflate: {len(produced)} bytes out of {consumed} in"
    )


def compression_evidence(
    head: bytes, tail: bytes, container: str | None, size: int | None = None
) -> dict | None:
    """Did this container actually compress what it carries?

    Returns None for every format outside COMPRESSION_MEASURED_FORMATS - the
    question is not asked there, and an absent answer must never read as a
    negative one. Otherwise:

        ratio       compressed bytes per uncompressed byte, or None when the
                    archive did not declare enough to say
        compressed  ratio <= COMPRESSION_YIELD_THRESHOLD, or None when unknown
        declares_compression
                    whether any member declares a compression method at all

    `compressed is None` means the measurement could not be taken, and callers
    must treat that as "no finding" rather than as "did not compress". A policy
    that flags on missing evidence flags on ZIP64 archives and truncated reads.
    """
    if container not in COMPRESSION_MEASURED_FORMATS:
        return None
    if not head:
        return None

    evidence = {
        "format": container,
        "declares_compression": None,
        "ratio": None,
        "compressed": None,
        "basis": "",
    }

    try:
        if container == "zip":
            csize, usize, declares, members = _zip_declared_sizes(tail or head)
            evidence["declares_compression"] = declares
            evidence["members_read"] = members
            if members and usize > 0:
                ratio = csize / usize
                evidence["ratio"] = round(ratio, 4)
                evidence["compressed"] = ratio <= COMPRESSION_YIELD_THRESHOLD
                evidence["basis"] = (
                    f"central directory: {csize} compressed / {usize} uncompressed "
                    f"over {members} member(s)"
                )
            else:
                evidence["basis"] = (
                    "no member declared usable sizes (empty, ZIP64, or the central "
                    "directory was past the tail sample)"
                )
        else:  # gzip or zlib: one deflate stream either way
            expansion, basis = _gzip_yield(head, container)
            evidence["declares_compression"] = True  # deflate is the only method
            evidence["basis"] = basis
            if expansion:
                ratio = 1.0 / expansion
                evidence["ratio"] = round(ratio, 4)
                evidence["compressed"] = ratio <= COMPRESSION_YIELD_THRESHOLD
    except (struct.error, ValueError, IndexError, zlib.error) as error:
        # Same posture as container_status: nothing escapes onto the detection
        # path. Unlike there, the answer is "unknown", not "failed" - a parse
        # error here is a measurement that did not happen, and D5's tolerance is
        # spent on files that were measured.
        evidence["basis"] = f"unreadable declaration ({type(error).__name__})"

    return evidence


# ------------------------------------------------------------- inner content

# The compression-yield check above cannot separate a backup of an
# already-compressed file from an encryption of a plaintext one: a gzip of a
# JPEG and a gzip of ciphertext both compressed nothing, and on that evidence
# they are the same file. One level further in, they are not. The JPEG is still
# a JPEG.
#
# Chapter 9's D4 names inner-content validation as one of the three admissible
# responses when a repair proves insufficient, and this is that. It identifies
# what the container carries and asks the existing validators for a head-level
# opinion on it. No validator is written for any of the eleven unvalidated
# formats, so section 9.13 is untouched.
#
# What this raises the attacker's price to, stated rather than implied: they
# must produce inner content whose *head* survives a real structural check - a
# genuine marker chain, not four magic bytes. That is more than the single
# standard-library call P5.4 measured, and it is not out of reach. The
# three-arm harness measures the attack that does it rather than leaving the
# limit to be discovered later.

# The signature registry lives in detection.py, which imports this module - so
# the import is taken at call time to keep the cycle from closing at import time.
def _identify(payload: bytes) -> str | None:
    import detection

    return detection.identify_container(payload[:32])


_INNER_PROBE_BYTES = 64 * 1024
_ZIP_DEFLATED = 8


def _zip_first_member_payload(head: bytes) -> tuple[bytes | None, str]:
    """A bounded prefix of the first member's *uncompressed* content."""
    body = head[4:] if head.startswith(_ZIP_SPANNED) else head
    if not body.startswith(_ZIP_LOCAL_HEADER) or len(body) < _ZIP_LOCAL_HEADER_SIZE:
        return None, "no parseable local file header"
    (
        _version, _flags, method, _time, _date, _crc, _csize, _usize,
        name_length, extra_length,
    ) = struct.unpack("<HHHHHIIIHH", body[4:_ZIP_LOCAL_HEADER_SIZE])
    start = _ZIP_LOCAL_HEADER_SIZE + name_length + extra_length
    payload = body[start : start + _INNER_PROBE_BYTES]
    if not payload:
        return None, "the member's content starts past the leading sample"
    if method == _ZIP_STORED:
        return payload, f"{len(payload)} stored bytes read directly"
    if method == _ZIP_DEFLATED:
        decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
        produced = decompressor.decompress(payload, _INNER_PROBE_BYTES)
        if not produced:
            return None, "the deflate stream produced nothing"
        return produced, f"{len(produced)} bytes from a bounded raw inflate"
    return None, f"compression method {method} is not one this reads"


def _gzip_member_payload(head: bytes, container: str = "gzip") -> tuple[bytes | None, str]:
    decompressor = zlib.decompressobj(_STREAM_WBITS[container])
    produced = decompressor.decompress(head[:_GZIP_PROBE_BYTES], _INNER_PROBE_BYTES)
    if not produced:
        return None, "the deflate stream produced nothing"
    return produced, f"{len(produced)} bytes from a bounded inflate"


def inner_content_evidence(
    head: bytes, tail: bytes, container: str | None, size: int | None = None
) -> dict | None:
    """What is inside this container, and does it survive a head-level check?

    Returns None where the question is not asked. Otherwise `explains` is:

        True   the content identifies as a recognised container and does not
               fail structural validation
        False  there is content, and it is neither
        None   the content could not be reached - a ZIP64 member, an unusual
               compression method, a payload past the leading sample

    `explains is None` must be read as "not measured", never as "failed". The
    caller keeps whatever it decided without this evidence.
    """
    if container not in COMPRESSION_MEASURED_FORMATS or not head:
        return None

    evidence = {"format": container, "inner_format": None, "inner_status": None,
                "explains": None, "basis": ""}
    try:
        payload, basis = (
            _zip_first_member_payload(head)
            if container == "zip"
            else _gzip_member_payload(head, container)
        )
        evidence["basis"] = basis
        if payload is None:
            return evidence

        inner = _identify(payload)
        evidence["inner_format"] = inner
        if inner is None:
            evidence["explains"] = False
            evidence["basis"] = f"{basis}; they carry no recognised container header"
            return evidence

        # Head-level only. The probe is a prefix, so a real JPEG has no EOI in it
        # and a real ZIP no central directory - both come back INCOMPLETE, which
        # is not a failure. FORGED is: it means the marker chain itself is wrong.
        status = container_status(payload, payload, inner, len(payload))
        evidence["inner_status"] = status
        evidence["explains"] = status != FORGED
        evidence["basis"] = f"{basis}; they declare {inner} and validate as {status}"
    except (struct.error, ValueError, IndexError, zlib.error) as error:
        evidence["basis"] = f"unreadable inner content ({type(error).__name__})"
    return evidence
