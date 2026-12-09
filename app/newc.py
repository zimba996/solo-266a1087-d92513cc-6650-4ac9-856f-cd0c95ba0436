"""SVR4 "newc" (070701) cpio constants, streaming parser and segment walker.

Design properties:

* Inputs are concatenations of raw newc segments and gzip-compressed newc
  segments.  Segment boundaries are detected from the outer byte stream, so a
  corrupt member can be reported with its 1-based segment number.
* Everything is parsed with fixed-size read buffers.  File bodies are streamed
  through a sink; the parser never holds a whole file in memory, so peak extra
  memory does not grow with archive length.
* Any structural violation raises :class:`RejectError` carrying the segment
  number and a byte offset.

There is a single physical position counter (:class:`OuterStream`).  Segment
detection only *peeks* at the two-byte magic; each segment reader then consumes
those bytes itself, which avoids push-back/re-read accounting entirely.
"""

import base64
import zlib

from .errors import RejectError

NEWC_MAGIC = b"070701"
GZIP_MAGIC = b"\x1f\x8b"
HEADER_SIZE = 110
FIELD_COUNT = 13
ALIGN = 4
BLOCK = 512
TRAILER_NAME = b"TRAILER!!!"

S_IFMT = 0o170000
S_IFREG = 0o100000
S_IFDIR = 0o040000
S_IFLNK = 0o120000
S_IFCHR = 0o020000
S_IFBLK = 0o060000
S_IFIFO = 0o010000
S_IFSOCK = 0o140000


def _align4(n):
    return (ALIGN - (n % ALIGN)) % ALIGN


class OuterStream:
    """Physical input stream with a two-byte look-aside buffer."""

    def __init__(self, raw):
        self.raw = raw
        self._pending = b""
        self.pos = 0

    def read(self, n):
        if self._pending:
            head = self._pending[:n]
            self._pending = self._pending[n:]
            if len(head) == n:
                return head
            tail = self.raw.read(n - len(head))
            self.pos += len(tail)
            return head + tail
        out = self.raw.read(n)
        self.pos += len(out)
        return out

    def peek_magic(self):
        """Return up to the next two bytes without consuming them."""
        if len(self._pending) < 2:
            chunk = self.raw.read(2 - len(self._pending))
            self.pos += len(chunk)
            self._pending += chunk
        return self._pending[:2]

    def prepend(self, data):
        """Place already-read outer bytes back at the front (no position move).

        Used for compressed bytes that a gzip member reported as unused; they
        were already counted in ``pos`` when physically read.
        """
        if data:
            self._pending = data + self._pending


class _ExactReader:
    """Strict short-read handling on top of ``read``/``tell``."""

    def readexactly(self, n, what, segment):
        chunks = []
        remaining = n
        while remaining:
            chunk = self.read(remaining)
            if not chunk:
                reason = ("truncated_body" if what == "file body"
                          else "truncated_segment")
                raise RejectError(
                    reason, segment, self.tell(),
                    f"short read while expecting {what}",
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)


class RawReader(_ExactReader):
    """Uncompressed segment; offsets are relative to the segment start."""

    kind = "raw"

    def __init__(self, outer, segment):
        self.outer = outer
        self.segment = segment
        # Independent logical cursor: bytes served from the magic prefix are
        # counted here even though they never moved the physical position.
        self._logical = 0
        prefix = outer.read(2)
        if prefix != NEWC_MAGIC[:2]:
            raise RejectError("bad_magic", segment, outer.pos)
        self._prefix = prefix

    def read(self, n):
        out = b""
        if self._prefix:
            head = self._prefix[:n]
            self._prefix = self._prefix[n:]
            out += head
            n -= len(head)
        if n:
            out += self.outer.read(n)
        self._logical += len(out)
        return out

    def tell(self):
        return self._logical


class GunzipReader(_ExactReader):
    """Streaming single-member gzip reader with a decompression ceiling."""

    kind = "gzip"
    _COMP_CHUNK = 65536

    def __init__(self, outer, limit, segment):
        self.outer = outer
        self.limit = limit
        self.segment = segment
        # The outer probe already consumed the gzip member magic; the zlib
        # gzip decoder needs those two bytes, so seed them into the stream.
        self._seed = GZIP_MAGIC
        self._dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self._buf = b""        # decompressed bytes waiting to be read
        self._carry = b""      # outer bytes past this gzip member
        self._eof = False
        self.logical = 0
        self.produced = 0

    def read(self, n):
        while not self._buf and not self._eof:
            self._pump()
        out = self._buf[:n]
        self._buf = self._buf[n:]
        self.logical += len(out)
        return out

    def tell(self):
        # Logical (decompressed) offset inside the member.
        return self.logical

    def _next_compressed(self):
        if self._seed:
            data = self._seed
            self._seed = b""
            return data
        return self.outer.read(self._COMP_CHUNK)

    def _pump(self):
        comp = self._next_compressed()
        if not comp:
            self._finish_stream()
            return
        try:
            out = self._dec.decompress(comp)
        except zlib.error as exc:
            raise RejectError("gzip_decode_error", self.segment,
                              self.logical, str(exc))
        self._emit(out)
        if not self._dec.eof:
            return
        # zlib reports the exact member boundary via unused_data; those bytes
        # belong to the next outer segment and are returned as carry without
        # rewinding the physical stream.
        if self._dec.unused_data:
            self._carry = self._dec.unused_data + self._carry
        self._eof = True

    def _finish_stream(self):
        try:
            tail = self._dec.flush()
        except zlib.error as exc:
            raise RejectError("gzip_decode_error", self.segment,
                              self.logical, str(exc))
        self._emit(tail)
        if not self._dec.eof:
            raise RejectError(
                "truncated_gzip_member", self.segment, self.logical,
                "gzip member ends before end of stream",
            )
        self._eof = True

    def take_carry(self):
        """Return compressed bytes read past the member end (next segment)."""
        data = self._carry
        self._carry = b""
        return data

    def _emit(self, data):
        if not data:
            return
        self.produced += len(data)
        if self.produced > self.limit:
            raise RejectError(
                "decompression_limit_exceeded", self.segment, self.logical,
                f"decompressed member exceeds {self.limit} bytes",
            )
        self._buf += data


def _validate_name(name_bytes, segment, offset, cfg):
    if len(name_bytes) == 0:
        raise RejectError("empty_path", segment, offset)
    if len(name_bytes) > cfg.max_name_bytes:
        raise RejectError("name_too_long", segment, offset,
                          f"name exceeds {cfg.max_name_bytes} bytes")
    try:
        text = name_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise RejectError("invalid_utf8_path", segment, offset)
    if text.startswith("/"):
        raise RejectError("absolute_path", segment, offset, text)
    parts = text.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise RejectError("path_escapes_root", segment, offset, text)
    return text


def _expect_zeros(reader, n, segment, reason):
    if n == 0:
        return
    zeros = reader.readexactly(n, reason, segment)
    if zeros != b"\x00" * n:
        raise RejectError(reason, segment, reader.tell(),
                          f"expected {n} NUL padding bytes")


def _parse_header(reader, segment):
    offset = reader.tell()
    header = reader.readexactly(HEADER_SIZE, "cpio header", segment)
    if header[:6] != NEWC_MAGIC:
        raise RejectError("bad_magic", segment, offset,
                          f"got {header[:6]!r}")
    try:
        values = tuple(
            int(header[6 + i * 8:14 + i * 8], 16)
            for i in range(FIELD_COUNT)
        )
    except ValueError:
        raise RejectError("non_hex_header", segment, offset)
    return values, offset


def parse_archive(raw_file, sink, cfg):
    """Parse every segment of an upload, streaming bodies into ``sink``.

    ``sink`` must implement:
      * ``begin_segment(index)``
      * ``directory(entry)``
      * ``symlink(entry, target_bytes)``
      * ``whiteout(entry)``
      * ``regular(reader, segment, entry, filesize, is_carrier, group_state)``
      * ``end_segment(index, group_states)``
      * ``finish()``
    """
    outer = OuterStream(raw_file)
    segment = 0
    saw_segment = False

    while True:
        phys_start = outer.pos
        magic = outer.peek_magic()
        if magic == b"":
            break
        segment += 1
        if segment > cfg.max_segments:
            raise RejectError("too_many_segments", segment, phys_start,
                              f"segment count exceeds {cfg.max_segments}")
        if len(magic) < 2:
            raise RejectError("truncated_segment", segment, phys_start,
                              "segment shorter than magic")
        if magic == GZIP_MAGIC:
            outer.read(2)  # consume the gzip magic
            reader = GunzipReader(outer, cfg.max_decompressed_per_segment,
                                  segment)
        elif magic == NEWC_MAGIC[:2]:
            reader = RawReader(outer, segment)
        else:
            raise RejectError(
                "bad_magic", segment, phys_start,
                f"expected 070701 or gzip member, got {magic.hex()}",
            )

        saw_segment = True
        sink.begin_segment(segment)
        _parse_one_segment(reader, segment, sink, cfg)
        if reader.kind == "gzip":
            extra = reader.read(1)
            if extra:
                raise RejectError(
                    "trailing_data_in_segment", segment, reader.tell(),
                    "gzip member contains bytes beyond the 512-byte boundary",
                )
            outer.prepend(reader.take_carry())

    if not saw_segment:
        raise RejectError("empty_archive", None, 0, "no segments found")
    sink.finish()


def _parse_one_segment(reader, segment, sink, cfg):
    groups = {}
    seen_paths = set()
    entry_count = 0

    while True:
        if entry_count >= cfg.max_entries:
            raise RejectError(
                "too_many_entries", segment, reader.tell(),
                f"entry count exceeds {cfg.max_entries}",
            )
        values, header_off = _parse_header(reader, segment)
        (ino, mode, uid, gid, nlink, mtime, filesize,
         devmajor, devminor, rdevmajor, rdevminor, namesize, _check) = values

        name_off = reader.tell()
        if namesize < 1 or namesize > cfg.max_name_bytes + 1:
            raise RejectError("bad_name_size", segment, name_off)
        name_blob = reader.readexactly(namesize, "entry name", segment)
        if not name_blob.endswith(b"\x00"):
            raise RejectError("bad_name_terminator", segment, name_off)
        if b"\x00" in name_blob[:-1]:
            raise RejectError("embedded_nul_in_name", segment, name_off)
        # GNU newc name padding aligns header + namesize (NUL included).
        _expect_zeros(reader, _align4(HEADER_SIZE + namesize),
                      segment, "bad_alignment")

        name_bytes = name_blob[:-1]
        if name_bytes == TRAILER_NAME:
            if filesize != 0 or ino != 0 or mode != 0:
                raise RejectError("bad_trailer", segment, header_off)
            _finalize_groups(groups, segment, reader.tell())
            sink.end_segment(segment, groups)
            # Same name-padding convention as ordinary entries.
            _expect_zeros(reader, _align4(HEADER_SIZE + namesize),
                          segment, "bad_alignment")
            # Pad the physical/decompressed stream out to a 512 boundary.
            _expect_zeros(reader,
                          (BLOCK - (reader.tell() % BLOCK)) % BLOCK,
                          segment, "bad_block_padding")
            return

        path = _validate_name(name_bytes, segment, name_off, cfg)
        if path in seen_paths:
            raise RejectError("duplicate_path", segment, name_off, path)
        seen_paths.add(path)
        entry_count += 1

        ftype = mode & S_IFMT
        common = {
            "path": path,
            "mode": mode,
            "uid": uid,
            "gid": gid,
            "nlink": nlink,
            "mtime": mtime,
            "devmajor": devmajor,
            "devminor": devminor,
            "rdevmajor": rdevmajor,
            "rdevminor": rdevminor,
            "segment": segment,
            "ino": ino,
        }

        # Overlay-style whiteout: char device 0/0 means "delete this path".
        is_whiteout = ftype == S_IFCHR and rdevmajor == 0 and rdevminor == 0
        if is_whiteout:
            if filesize != 0 or nlink != 1:
                raise RejectError("bad_whiteout", segment, header_off, path)
            sink.whiteout(common)
            continue

        if ftype == S_IFDIR:
            if filesize != 0:
                raise RejectError("directory_with_body", segment,
                                  header_off, path)
            if nlink < 1:
                raise RejectError("bad_nlink", segment, header_off, path)
            sink.directory(common)
            continue

        if ftype == S_IFLNK:
            if nlink < 1:
                raise RejectError("bad_nlink", segment, header_off, path)
            if filesize > cfg.max_target_bytes:
                raise RejectError("symlink_target_too_long", segment,
                                  header_off, path)
            target = reader.readexactly(filesize, "symlink target", segment)
            # The name field ends on a 4-boundary, so body padding depends
            # only on the data length.
            _expect_zeros(
                reader, _align4(filesize),
                segment, "bad_alignment",
            )
            entry = dict(common)
            entry["target_b64"] = base64.b64encode(target).decode("ascii")
            sink.symlink(entry, target)
            continue

        if ftype == S_IFREG:
            if nlink < 1:
                raise RejectError("bad_nlink", segment, header_off, path)
            state = groups.get(ino)
            if state is None:
                state = {
                    "nlink": nlink,
                    "mode": mode, "uid": uid, "gid": gid,
                    "members": [], "carrier": None,
                }
                groups[ino] = state
            else:
                if state["nlink"] != nlink:
                    raise RejectError("hardlink_nlink_mismatch", segment,
                                      header_off, path)
                if (state["mode"] != mode or state["uid"] != uid
                        or state["gid"] != gid):
                    raise RejectError("hardlink_metadata_mismatch", segment,
                                      header_off, path)
            if len(state["members"]) >= state["nlink"]:
                raise RejectError("hardlink_group_overflow", segment,
                                  header_off, path)
            state["members"].append(path)

            is_carrier = filesize != 0
            if is_carrier:
                if state["carrier"] is not None:
                    # Only the last member may carry a body.  A second
                    # non-zero body therefore either breaks the single-carrier
                    # rule or represents two divergent bodies; both are
                    # rejected as hardlink_inconsistent_body.
                    raise RejectError(
                        "hardlink_inconsistent_body", segment, header_off,
                        f"inode {ino}: non-zero body on {path} conflicts with "
                        f"the body already carried by {state['carrier']}",
                    )
                state["carrier"] = path
                state["carrier_size"] = filesize
            entry = dict(common)
            entry["size"] = filesize
            sink.regular(reader, segment, entry, filesize, is_carrier, state)
            # Bodies are streamed through the sink; verify it consumed them
            # all before validating the trailing alignment padding.
            _expect_zeros(
                reader, _align4(filesize),
                segment, "bad_alignment",
            )
            continue

        raise RejectError(
            "unsupported_entry_type", segment, header_off,
            f"mode {mode:o} ({path}) is not regular/dir/symlink/whiteout",
        )


def _finalize_groups(groups, segment, offset):
    for ino, state in groups.items():
        if len(state["members"]) != state["nlink"]:
            raise RejectError(
                "hardlink_group_incomplete", segment, offset,
                f"inode {ino}: header nlink={state['nlink']} but "
                f"{len(state['members'])} members present",
            )
        if state["nlink"] > 1 and state["carrier"] is None:
            # All members claimed size 0: legal empty file group.
            state["carrier_size"] = 0
            continue
        if (state["carrier"] is not None
                and state["carrier"] != state["members"][-1]):
            raise RejectError(
                "hardlink_inconsistent_body", segment, offset,
                f"inode {ino}: body must be carried by the last member "
                f"({state['carrier']} carries it, last is "
                f"{state['members'][-1]})",
            )
