"""Builders for newc archives used by the test suite (test-only code)."""

import gzip
import io
import os

MAGIC = b"070701"
ALIGN = 4
BLOCK = 512
TRAILER = b"TRAILER!!!"


def _align(n, step=ALIGN):
    return (step - (n % step)) % step


def _field(v):
    return f"{v:08x}".encode("ascii")


def header(ino, mode, uid=0, gid=0, nlink=1, mtime=0, filesize=0,
           devmajor=0, devminor=0, rdevmajor=0, rdevminor=0,
           namesize=None, check=0, name=None):
    if name is None:
        name = b""
    if namesize is None:
        namesize = len(name) + 1
    parts = [ino, mode, uid, gid, nlink, mtime, filesize, devmajor,
             devminor, rdevmajor, rdevminor, namesize, check]
    out = MAGIC + b"".join(_field(p) for p in parts)
    assert len(out) == 110
    return out


def entry(path, body=b"", ino=1, mode=None, nlink=1, uid=0, gid=0,
          mtime=0, rdevmajor=0, rdevminor=0, override_size=None,
          override_namesize=None, ftype_override=None):
    if isinstance(path, str):
        name = path.encode()
    else:
        name = path
    if mode is None:
        mode = 0o100644
    size = len(body) if override_size is None else override_size
    namesize = (len(name) + 1) if override_namesize is None else override_namesize
    hdr = header(ino, mode, uid=uid, gid=gid, nlink=nlink, mtime=mtime,
                 filesize=size, rdevmajor=rdevmajor, rdevminor=rdevminor,
                 namesize=namesize)
    out = hdr + name + b"\x00"
    # GNU newc name padding aligns header + namesize (NUL included). After
    # this the position is on a 4-boundary.
    name_pad = _align(110 + namesize)
    out += b"\x00" * name_pad
    out += body
    # File data begins 4-aligned, so its padding only depends on its length.
    out += b"\x00" * _align(size)
    return out


def dir_entry(path, ino, mode=0o040755, nlink=2):
    return entry(path, body=b"", ino=ino, mode=mode, nlink=nlink)


def symlink_entry(path, target, ino, nlink=1, mode=0o120777):
    if isinstance(target, str):
        target = target.encode()
    return entry(path, body=target, ino=ino, mode=mode, nlink=nlink)


def whiteout_entry(path, ino):
    return entry(path, body=b"", ino=ino, mode=0o020000, nlink=1,
                 rdevmajor=0, rdevminor=0)


def hardlink_group(paths, body, ino, mode=0o100644, carrier_last=True):
    """All zero-size members except the last, which carries the body."""
    out = b""
    n = len(paths)
    for i, p in enumerate(paths):
        is_last = i == n - 1
        member_body = body if (is_last and carrier_last) else b""
        size = len(body) if (is_last and carrier_last) else 0
        out += entry(p, body=member_body, ino=ino, mode=mode,
                     nlink=n, override_size=size)
    return out


def trailer_and_pad(current_len):
    namesize = len(TRAILER) + 1
    out = header(0, 0, namesize=namesize) + TRAILER + b"\x00"
    out += b"\x00" * _align(110 + namesize)
    # Final padding brings the whole segment up to a 512-byte boundary.
    position = current_len + len(out)
    out += b"\x00" * _align(position, BLOCK)
    return out


def archive(*chunks):
    """Wrap entry chunks with TRAILER!!! and final 512-byte padding."""
    body = b"".join(chunks)
    return body + trailer_and_pad(len(body))


def gzip_member(data):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def concat(*parts):
    return b"".join(parts)


def corrupt_at(blob, offset, replacement=b"XX"):
    return blob[:offset] + replacement + blob[offset + len(replacement):]
