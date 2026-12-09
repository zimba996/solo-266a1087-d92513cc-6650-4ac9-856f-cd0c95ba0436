"""Synthesize a canonical single-segment newc (070701) archive from a manifest.

The manifest is an ordered list of entry dicts.  Hardlink groups are emitted
with sequential inode numbers; exactly one member per group (the last one in
manifest order) carries the file body in its header, matching the
single-carrier convention enforced on ingest.
"""

import base64
import os

from .newc import (
    ALIGN, BLOCK, HEADER_SIZE, NEWC_MAGIC,
    TRAILER_NAME,
)

_FIELDS = (
    "ino", "mode", "uid", "gid", "nlink", "mtime", "filesize",
    "devmajor", "devminor", "rdevmajor", "rdevminor", "namesize", "check",
)


def _align(n, step=ALIGN):
    return (step - (n % step)) % step


def _header(fields):
    out = NEWC_MAGIC
    for i, name in enumerate(_FIELDS):
        width = 8
        out += f"{fields[i]:08x}".encode("ascii")
    assert len(out) == HEADER_SIZE
    return out


def _name_bytes(path):
    if isinstance(path, bytes):
        return path + b"\x00"
    return path.encode("utf-8") + b"\x00"


def assign_ino_numbers(manifest):
    """Return mapping path -> (ino_number, nlink) for a synthesized archive."""
    mapping = {}
    next_ino = 1
    for e in manifest:
        if e["type"] != "regular":
            continue
        gid = e.get("group")
        if gid is None:
            mapping[e["path"]] = (next_ino, 1)
            next_ino += 1
    # Grouped entries need a shared inode: assign group ids deterministically.
    group_ino = {}
    for e in manifest:
        if e["type"] != "regular" or e.get("group") is None:
            continue
        gid = e["group"]
        if gid not in group_ino:
            group_ino[gid] = (next_ino, e["nlink"])
            next_ino += 1
        ino, nlink = group_ino[gid]
        mapping[e["path"]] = (ino, nlink)
    return mapping


def measure(manifest, blob_size_func):
    """Return the exact byte length of the synthesized archive."""
    ino_map = assign_ino_numbers(manifest)
    total = 0
    for e in manifest:
        name = _name_bytes(e["path"])
        # Name padding aligns header+namesize; data begins 4-aligned and its
        # padding depends only on the data length.
        head = HEADER_SIZE + len(name)
        if e["type"] == "directory":
            body_len = 0
        elif e["type"] == "symlink":
            body_len = len(base64.b64decode(e["target_b64"]))
        else:
            ino, _nlink = ino_map[e["path"]]
            body_len = blob_size_func(e["blob_id"]) if e.get("carrier") else 0
        total += head + _align(head)
        total += body_len + _align(body_len)
    trailer = _name_bytes(TRAILER_NAME)
    head = HEADER_SIZE + len(trailer)
    total += head + _align(head)
    total += _align(total, BLOCK)
    return total


def iter_synthesized(manifest, open_blob_func, chunk_size):
    """Yield chunks of a canonical single-segment newc archive."""
    ino_map = assign_ino_numbers(manifest)

    def emit_entry(name, fields, body_len, body=b"", blob_id=None):
        # Name padding aligns header+namesize; data padding uses data length.
        head = HEADER_SIZE + len(name)
        yield _header(fields) + name + b"\x00" * _align(head)
        if blob_id is not None:
            f = open_blob_func(blob_id)
            try:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    yield chunk
            finally:
                f.close()
        else:
            yield body
        yield b"\x00" * _align(body_len)

    for e in manifest:
        name = _name_bytes(e["path"])

        if e["type"] == "directory":
            fields = [
                0, e["mode"], e["uid"], e["gid"], max(1, e["nlink"]),
                e["mtime"], 0, e["devmajor"], e["devminor"],
                e["rdevmajor"], e["rdevminor"], len(name), 0,
            ]
            yield from emit_entry(name, fields, 0)
            continue

        if e["type"] == "symlink":
            target = base64.b64decode(e["target_b64"])
            fields = [
                0, e["mode"], e["uid"], e["gid"], max(1, e["nlink"]),
                e["mtime"], len(target), e["devmajor"], e["devminor"],
                e["rdevmajor"], e["rdevminor"], len(name), 0,
            ]
            yield from emit_entry(name, fields, len(target), body=target)
            continue

        # regular file (hardlink members included)
        ino, nlink = ino_map[e["path"]]
        if e.get("carrier"):
            f = open_blob_func(e["blob_id"])
            try:
                size = f.seek(0, os.SEEK_END)
                f.seek(0)
            finally:
                f.close()
        else:
            size = 0
        fields = [
            ino, e["mode"], e["uid"], e["gid"], nlink, e["mtime"], size,
            e["devmajor"], e["devminor"], e["rdevmajor"], e["rdevminor"],
            len(name), 0,
        ]
        if e.get("carrier"):
            yield from emit_entry(name, fields, size,
                                   blob_id=e["blob_id"])
        else:
            yield from emit_entry(name, fields, 0)

    trailer = _name_bytes(TRAILER_NAME)
    head = HEADER_SIZE + len(trailer)
    # 13 fields: namesize at index 11, check (always 0) at index 12.
    trailer_fields = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, len(trailer), 0]
    yield (_header(trailer_fields) + trailer
           + b"\x00" * _align(head))


def stream(manifest, open_blob_func, chunk_size):
    """Full streaming generator including the final 512-byte block padding."""
    length = 0
    for chunk in iter_synthesized(manifest, open_blob_func, chunk_size):
        length += len(chunk)
        yield chunk
    pad = _align(length, BLOCK)
    if pad:
        yield b"\x00" * pad
