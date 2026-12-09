"""Persistent storage, patch application and version/pin lifecycle.

On-disk layout under ``DATA_DIR``::

    packages/<pkg>/blobs/<sha256>      content-addressed file bodies
    packages/<pkg>/manifests/v<n>.json ordered entry metadata for a version
    packages/<pkg>/db.sqlite           versions, tickets, blob refcounts ...
    spool/<name>.bin                   uploaded bytes while an order runs
    tmp/<name>                         streaming bodies before blob adoption

Concurrency (single process, threaded HTTP server):

* a per-package lock serializes baseline creation and patches;
* an RLock guards every SQLite transaction;
* in-memory pin counts keep retired versions alive until in-flight downloads
  finish; unpin triggers reference-count-based garbage collection.
"""

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import threading
import time

from .errors import Conflict, Gone, NotFound, RejectError
from .newc import parse_archive

_PKG_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_EMPTY_SHA = hashlib.sha256(b"").hexdigest()


def validate_pkg_id(pkg_id):
    if not isinstance(pkg_id, str) or not _PKG_RE.match(pkg_id):
        raise NotFound("unknown_package",
                       "package id must match [A-Za-z0-9_-]{1,64}")
    return pkg_id


class ApplySink:
    """Parser sink that overlays an upload onto a base manifest."""

    def __init__(self, store, pkg_id, base_manifest, upload_tag, cfg):
        self.store = store
        self.pkg_id = pkg_id
        self.cfg = cfg
        self.upload_tag = upload_tag
        base_manifest = base_manifest or []
        self._entries = {e["path"]: dict(e) for e in base_manifest}
        self._order = [e["path"] for e in base_manifest]
        self._seg_groups = {}
        self._new_blobs = set()
        self.group_seq = 0

    # ---- overlay helpers -------------------------------------------------
    def _overlay(self, entry):
        path = entry["path"]
        if path in self._entries:
            idx = self._order.index(path)
            self._entries[path] = entry
            self._order[idx] = path
        else:
            self._entries[path] = entry
            self._order.append(path)

    def _remove(self, path):
        if path in self._entries:
            del self._entries[path]
            self._order.remove(path)

    def _stream_blob(self, reader, size):
        tmp_path = self.store.tmp_path(f"body-{os.getpid()}-{threading.get_ident()}")
        h = hashlib.sha256()
        remaining = size
        with open(tmp_path, "wb") as out:
            while remaining:
                chunk = reader.read(min(self.cfg.io_chunk, remaining))
                if not chunk:
                    raise RejectError(
                        "truncated_body", reader.segment, reader.tell(),
                        f"{remaining} body bytes missing",
                    )
                h.update(chunk)
                out.write(chunk)
                remaining -= len(chunk)
        digest = h.hexdigest()
        adopted = self.store.adopt_blob(self.pkg_id, digest, tmp_path)
        if adopted:
            self._new_blobs.add(digest)
        return digest

    # ---- parser sink interface ------------------------------------------
    def begin_segment(self, segment):
        self._seg_groups[segment] = {}

    def directory(self, entry):
        new = self._common(entry)
        new["type"] = "directory"
        self._overlay(new)

    def symlink(self, entry, target):
        new = self._common(entry)
        new["type"] = "symlink"
        new["target_b64"] = entry["target_b64"]
        self._overlay(new)

    def whiteout(self, entry):
        self._remove(entry["path"])

    def regular(self, reader, segment, entry, filesize, is_carrier, state):
        seg_groups = self._seg_groups.setdefault(segment, {})
        gstate = seg_groups.get(entry["ino"])
        if gstate is None:
            self.group_seq += 1
            gstate = {"gid": f"{self.upload_tag}-s{segment}-i{entry['ino']}"}
            seg_groups[entry["ino"]] = gstate
        gid = gstate["gid"] if entry["nlink"] > 1 else None

        new = self._common(entry)
        new.update({
            "type": "regular",
            "size": filesize,
            "group": gid,
            "carrier": bool(is_carrier),
            "blob_id": None,
        })
        if is_carrier:
            blob_id = self._stream_blob(reader, filesize)
            new["blob_id"] = blob_id
        self._overlay(new)

    def end_segment(self, segment, parser_groups):
        # Copy blob identity onto every hardlink member and handle the
        # all-zero-body case (parser leaves carrier unset).
        seg_entries = self._seg_groups.pop(segment)
        for ino, state in parser_groups.items():
            members = state["members"]
            if state.get("carrier") is None:
                # Entire group had size 0: last member becomes the carrier of
                # the canonical empty blob.
                carrier_path = members[-1]
                entry = self._entries[carrier_path]
                entry["carrier"] = True
                entry["blob_id"] = _EMPTY_SHA
                entry["size"] = 0
                self.store.ensure_blob(self.pkg_id, _EMPTY_SHA, 0)
                self._new_blobs.add(_EMPTY_SHA)
                state["carrier"] = carrier_path
                state["blob_id"] = _EMPTY_SHA
                state["carrier_size"] = 0
            else:
                state["blob_id"] = self._entries[state["carrier"]]["blob_id"]
            for path in members:
                entry = self._entries[path]
                entry["blob_id"] = state["blob_id"]
                entry["size"] = state["carrier_size"]

    def finish(self):
        # Reconcile hardlink groups against deletions/replacements so that
        # surviving paths always retain the original body.
        groups = {}
        for path in self._order:
            entry = self._entries[path]
            if entry["type"] == "regular" and entry["group"]:
                groups.setdefault(entry["group"], []).append(path)

        for gid, paths in groups.items():
            members = [self._entries[p] for p in paths]
            carrier = next((e for e in members if e["carrier"]), None)
            blob_id = next((e["blob_id"] for e in members
                            if e["blob_id"] is not None), None)
            size = next((e["size"] for e in members
                         if e.get("size") is not None), 0)
            if blob_id is None:
                # Whole group was replaced by zero-size entries without bodies.
                blob_id, size = _EMPTY_SHA, 0
                self.store.ensure_blob(self.pkg_id, _EMPTY_SHA, 0)
                self._new_blobs.add(_EMPTY_SHA)
            if len(members) == 1:
                only = members[0]
                only["group"] = None
                only["nlink"] = 1
                only["carrier"] = True
                only["blob_id"] = blob_id
                only["size"] = size
                continue
            for e in members:
                e["nlink"] = len(members)
                e["carrier"] = False
                e["blob_id"] = blob_id
                e["size"] = size
            if carrier is None or carrier["path"] not in paths:
                carrier = members[-1]
            # Canonical order: carrier must be the last member of the group.
            if not carrier["carrier"] or members[-1]["path"] != carrier["path"]:
                carrier["carrier"] = True
                last = members[-1]
                if last is not carrier:
                    last["carrier"] = False
                    ci = self._order.index(carrier["path"])
                    li = self._order.index(last["path"])
                    self._order[ci], self._order[li] = (
                        self._order[li], self._order[ci])
            else:
                carrier["carrier"] = True

        # Singleton regular files always carry their own body.
        for path in self._order:
            e = self._entries[path]
            if e["type"] == "regular" and not e["group"]:
                e["nlink"] = 1
                e["carrier"] = True
                if e["blob_id"] is None:
                    e["blob_id"] = _EMPTY_SHA
                    e["size"] = 0
                    self.store.ensure_blob(self.pkg_id, _EMPTY_SHA, 0)
                    self._new_blobs.add(_EMPTY_SHA)

        return [self._entries[p] for p in self._order], self._new_blobs

    @staticmethod
    def _common(entry):
        return {
            "path": entry["path"],
            "mode": entry["mode"],
            "uid": entry["uid"],
            "gid": entry["gid"],
            "nlink": entry["nlink"],
            "mtime": entry["mtime"],
            "devmajor": entry["devmajor"],
            "devminor": entry["devminor"],
            "rdevmajor": entry["rdevmajor"],
            "rdevminor": entry["rdevminor"],
        }

    def rollback_blobs(self):
        for digest in self._new_blobs:
            self.store.remove_blob_if_unreferenced(self.pkg_id, digest)


class Store:
    def __init__(self, cfg):
        self.cfg = cfg
        self.root = cfg.data_dir
        self.pkg_root = os.path.join(self.root, "packages")
        self.spool_root = os.path.join(self.root, "spool")
        self.tmp_root = os.path.join(self.root, "tmp")
        cfg.ensure_dirs()
        self._db_lock = threading.RLock()
        self._pkg_locks = {}
        self._pkg_locks_guard = threading.Lock()
        self._pins = {}
        self._pin_lock = threading.Condition()
        self._manifest_cache = {}
        self._blob_size_cache = {}
        self.db_path = os.path.join(self.root, "meta.sqlite")
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()
        self._startup_sweep()

    # ---- plumbing --------------------------------------------------------
    def _init_schema(self):
        with self._db_lock:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS packages(
                    pkg_id TEXT PRIMARY KEY,
                    created_at REAL NOT NULL,
                    retired INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS versions(
                    pkg_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    parent INTEGER,
                    manifest_path TEXT NOT NULL,
                    body_digest TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY(pkg_id, version)
                );
                CREATE TABLE IF NOT EXISTS heads(
                    pkg_id TEXT PRIMARY KEY,
                    head INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS blobs(
                    pkg_id TEXT NOT NULL,
                    blob_id TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    refcount INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(pkg_id, blob_id)
                );
                CREATE TABLE IF NOT EXISTS tickets(
                    pkg_id TEXT NOT NULL,
                    ticket TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    body_digest TEXT NOT NULL,
                    base_version INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY(pkg_id, ticket)
                );
                """
            )
            self._db.commit()

    def package_lock(self, pkg_id):
        with self._pkg_locks_guard:
            lock = self._pkg_locks.get(pkg_id)
            if lock is None:
                lock = threading.Lock()
                self._pkg_locks[pkg_id] = lock
            return lock

    def pkg_dir(self, pkg_id):
        return os.path.join(self.pkg_root, pkg_id)

    def blob_path(self, pkg_id, digest):
        return os.path.join(self.pkg_dir(pkg_id), "blobs", digest)

    def manifest_path(self, pkg_id, version):
        return os.path.join(self.pkg_dir(pkg_id), "manifests",
                            f"v{version}.json")

    def spool_path(self, name):
        return os.path.join(self.spool_root, name)

    def tmp_path(self, name):
        return os.path.join(self.tmp_root, name)

    # ---- blob store ------------------------------------------------------
    def adopt_blob(self, pkg_id, digest, tmp_path):
        """Move a temp file into the content-addressed store. True if new."""
        target = self.blob_path(pkg_id, digest)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.exists(target):
            os.unlink(tmp_path)
            return False
        os.rename(tmp_path, target)
        return True

    def ensure_blob(self, pkg_id, digest, size):
        path = self.blob_path(pkg_id, digest)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.exists(path):
            with open(path, "wb"):
                pass
        with self._db_lock:
            self._db.execute(
                "INSERT OR IGNORE INTO blobs(pkg_id, blob_id, size, refcount)"
                " VALUES(?,?,?,0)", (pkg_id, digest, size))
            self._db.commit()
        self._blob_size_cache[(pkg_id, digest)] = size

    def remove_blob_if_unreferenced(self, pkg_id, digest):
        with self._db_lock:
            row = self._db.execute(
                "SELECT refcount FROM blobs WHERE pkg_id=? AND blob_id=?",
                (pkg_id, digest)).fetchone()
            if row is not None and row["refcount"] <= 0:
                self._db.execute(
                    "DELETE FROM blobs WHERE pkg_id=? AND blob_id=?",
                    (pkg_id, digest))
                self._db.commit()
        path = self.blob_path(pkg_id, digest)
        if os.path.exists(path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        self._blob_size_cache.pop((pkg_id, digest), None)

    def open_blob(self, pkg_id, digest):
        return open(self.blob_path(pkg_id, digest), "rb")

    def blob_size(self, pkg_id, digest):
        key = (pkg_id, digest)
        if key not in self._blob_size_cache:
            with self._db_lock:
                row = self._db.execute(
                    "SELECT size FROM blobs WHERE pkg_id=? AND blob_id=?",
                    key).fetchone()
            if row is None:
                raise NotFound("blob_missing", digest)
            self._blob_size_cache[key] = row["size"]
        return self._blob_size_cache[key]

    # ---- manifests -------------------------------------------------------
    def load_manifest(self, pkg_id, version):
        key = (pkg_id, version)
        if key not in self._manifest_cache:
            path = self.manifest_path(pkg_id, version)
            if not os.path.exists(path):
                raise NotFound("unknown_version", f"{pkg_id} v{version}")
            with open(path, "r", encoding="utf-8") as f:
                self._manifest_cache[key] = json.load(f)
        return self._manifest_cache[key]

    def _write_manifest_atomic(self, pkg_id, version, manifest):
        path = self.manifest_path(pkg_id, version)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(manifest, f, separators=(",", ":"), sort_keys=True)
        os.rename(tmp, path)
        self._manifest_cache[(pkg_id, version)] = manifest

    # ---- package / version lifecycle ------------------------------------
    def package_exists(self, pkg_id):
        with self._db_lock:
            row = self._db.execute(
                "SELECT 1 FROM packages WHERE pkg_id=?", (pkg_id,)).fetchone()
        return row is not None

    def _head_locked(self, pkg_id):
        row = self._db.execute(
            "SELECT head FROM heads WHERE pkg_id=?", (pkg_id,)).fetchone()
        return row["head"] if row else None

    def head_version(self, pkg_id):
        with self._db_lock:
            head = self._head_locked(pkg_id)
        if head is None:
            raise NotFound("unknown_package", pkg_id)
        return head

    def version_status(self, pkg_id, version):
        with self._db_lock:
            row = self._db.execute(
                "SELECT status FROM versions WHERE pkg_id=? AND version=?",
                (pkg_id, version)).fetchone()
        if row is None:
            raise NotFound("unknown_version", f"{pkg_id} v{version}")
        return row["status"]

    def create_package(self, pkg_id, spool_file, ticket, body_digest, cfg):
        validate_pkg_id(pkg_id)
        with self.package_lock(pkg_id):
            with self._db_lock:
                if self._head_locked(pkg_id) is not None:
                    raise Conflict("package_exists", pkg_id)
                existing = (self._lookup_ticket(pkg_id, ticket)
                            if ticket else None)
            if existing is not None:
                if existing["body_digest"] == body_digest:
                    return existing["version"], True
                raise Conflict(
                    "ticket_conflict",
                    f"ticket {ticket} already used with different payload",
                )
            version = self._apply(spool_file, pkg_id, base_version=None,
                                  ticket=ticket, body_digest=body_digest,
                                  cfg=cfg)
            with self._db_lock:
                self._db.execute(
                    "INSERT INTO packages(pkg_id, created_at, retired)"
                    " VALUES(?, ?, 0)", (pkg_id, time.time()))
                self._db.commit()
            return version, False

    def submit_patch(self, pkg_id, spool_file, ticket, base_version,
                     body_digest, cfg):
        validate_pkg_id(pkg_id)
        with self.package_lock(pkg_id):
            with self._db_lock:
                head = self._head_locked(pkg_id)
                if head is None:
                    raise NotFound("unknown_package", pkg_id)
                pkg = self._db.execute(
                    "SELECT retired FROM packages WHERE pkg_id=?",
                    (pkg_id,)).fetchone()
            if pkg["retired"]:
                raise Gone("package_retired", pkg_id)

            if ticket:
                old = self._lookup_ticket(pkg_id, ticket)
                if old is not None:
                    # A replayed order must carry the identical bytes. The
                    # stored base_version is the concrete head the original
                    # order applied to (0 for a baseline), while a patch
                    # client may omit base_version; compare against the head
                    # that was current for this submission.
                    same_body = old["body_digest"] == body_digest
                    same_base = (
                        base_version is None
                        or old["base_version"] == base_version
                    )
                    if same_body and same_base:
                        return old["version"], True
                    raise Conflict(
                        "ticket_conflict",
                        f"ticket {ticket} already used with different payload"
                        f" or base version",
                    )

            if base_version is not None and base_version != head:
                raise Conflict(
                    "base_version_conflict",
                    f"expected base {head}, got {base_version}",
                )
            version = self._apply(spool_file, pkg_id, base_version=head,
                                  ticket=ticket, body_digest=body_digest,
                                  cfg=cfg)
            return version, False

    def _lookup_ticket(self, pkg_id, ticket):
        return self._db.execute(
            "SELECT * FROM tickets WHERE pkg_id=? AND ticket=?",
            (pkg_id, ticket)).fetchone()

    def _apply(self, spool_file, pkg_id, base_version, ticket,
               body_digest, cfg):
        base_manifest = (
            self.load_manifest(pkg_id, base_version)
            if base_version is not None else None
        )
        upload_tag = hashlib.sha256(
            f"{pkg_id}:{body_digest}:{time.time_ns()}".encode()).hexdigest()[:16]
        sink = ApplySink(self, pkg_id, base_manifest, upload_tag, cfg)
        try:
            spool_file.seek(0)
            parse_archive(spool_file, sink, cfg)
            manifest, new_blobs = sink.finish()
        except BaseException:
            sink.rollback_blobs()
            raise

        with self._db_lock:
            next_version = (base_version or 0) + 1
            old_carriers = self._carrier_blobs(base_manifest)
            new_carriers = self._carrier_blobs(manifest)
            self._write_manifest_atomic(pkg_id, next_version, manifest)
            now = time.time()
            self._db.execute(
                "INSERT INTO versions(pkg_id, version, parent, manifest_path,"
                " body_digest, status, created_at) VALUES(?,?,?,?,?, 'active',?)",
                (pkg_id, next_version, base_version,
                 self.manifest_path(pkg_id, next_version), body_digest, now))
            self._db.execute(
                "INSERT INTO heads(pkg_id, head) VALUES(?,?)"
                " ON CONFLICT(pkg_id) DO UPDATE SET head=excluded.head",
                (pkg_id, next_version))
            for digest, size in new_carriers.items():
                self._db.execute(
                    "INSERT INTO blobs(pkg_id, blob_id, size, refcount)"
                    " VALUES(?,?,?,0) ON CONFLICT(pkg_id, blob_id)"
                    " DO UPDATE SET size=excluded.size",
                    (pkg_id, digest, size))
            deltas = {}
            for digest, n in new_carriers.items():
                deltas[digest] = deltas.get(digest, 0) + 1
            for digest, n in old_carriers.items():
                deltas[digest] = deltas.get(digest, 0) - 1
            for digest, delta in deltas.items():
                if delta == 0:
                    continue
                self._db.execute(
                    "UPDATE blobs SET refcount = refcount + ?"
                    " WHERE pkg_id=? AND blob_id=?",
                    (delta, pkg_id, digest))
            if ticket:
                self._db.execute(
                    "INSERT INTO tickets(pkg_id, ticket, version, body_digest,"
                    " base_version, created_at) VALUES(?,?,?,?,?,?)",
                    (pkg_id, ticket, next_version, body_digest,
                     base_version or 0, now))
            self._db.commit()
        # Blobs are never deleted at commit time: a blob that the new HEAD no
        # longer references may still be needed by an older, still-active
        # version.  Reclamation is solely the job of garbage_collect(), which
        # computes the union of every active (and in-flight pinned) manifest.
        return next_version

    @staticmethod
    def _carrier_blobs(manifest):
        out = {}
        for e in manifest or []:
            if e.get("type") == "regular" and e.get("carrier"):
                out.setdefault(e["blob_id"], e.get("size", 0))
        return out

    def _refcount_locked(self, pkg_id, digest):
        row = self._db.execute(
            "SELECT refcount FROM blobs WHERE pkg_id=? AND blob_id=?",
            (pkg_id, digest)).fetchone()
        return row["refcount"] if row else 0

    # ---- pins / retirement / GC -----------------------------------------
    @contextlib.contextmanager
    def pinned_version(self, pkg_id, version):
        with self._pin_lock:
            status = self.version_status(pkg_id, version)
            if status == "retired":
                raise Gone("version_retired", f"{pkg_id} v{version}")
            key = (pkg_id, version)
            self._pins[key] = self._pins.get(key, 0) + 1
        try:
            yield self.load_manifest(pkg_id, version)
        finally:
            with self._pin_lock:
                self._pins[key] -= 1
                if self._pins[key] == 0:
                    del self._pins[key]
                    retired = self.version_status(pkg_id, version) == "retired"
                else:
                    retired = False
            if retired:
                self.garbage_collect(pkg_id)

    def retire(self, pkg_id, version=None):
        validate_pkg_id(pkg_id)
        with self.package_lock(pkg_id):
            with self._db_lock:
                if self._head_locked(pkg_id) is None:
                    raise NotFound("unknown_package", pkg_id)
                if version is None:
                    self._db.execute(
                        "UPDATE versions SET status='retired' WHERE pkg_id=?",
                        (pkg_id,))
                    self._db.execute(
                        "UPDATE packages SET retired=1 WHERE pkg_id=?",
                        (pkg_id,))
                else:
                    row = self._db.execute(
                        "SELECT status FROM versions WHERE pkg_id=? AND version=?",
                        (pkg_id, version)).fetchone()
                    if row is None:
                        raise NotFound("unknown_version",
                                       f"{pkg_id} v{version}")
                    self._db.execute(
                        "UPDATE versions SET status='retired'"
                        " WHERE pkg_id=? AND version=?",
                        (pkg_id, version))
                self._db.commit()
            self.garbage_collect(pkg_id)

    def _active_blob_set(self, pkg_id):
        protected = set()
        with self._db_lock:
            rows = self._db.execute(
                "SELECT version FROM versions WHERE pkg_id=? AND status='active'",
                (pkg_id,)).fetchall()
        for row in rows:
            for e in self.load_manifest(pkg_id, row["version"]):
                if e.get("type") == "regular":
                    protected.add(e["blob_id"])
        # Pinned (in-flight) retired versions also keep their blobs alive.
        with self._pin_lock:
            pinned_versions = sorted(v for (p, v) in self._pins if p == pkg_id)
        for version in pinned_versions:
            for e in self.load_manifest(pkg_id, version):
                if e.get("type") == "regular":
                    protected.add(e["blob_id"])
        return protected

    def garbage_collect(self, pkg_id):
        protected = self._active_blob_set(pkg_id)
        blob_dir = os.path.join(self.pkg_dir(pkg_id), "blobs")
        if not os.path.isdir(blob_dir):
            return
        for digest in os.listdir(blob_dir):
            if digest in protected:
                continue
            path = os.path.join(blob_dir, digest)
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            with self._db_lock:
                self._db.execute(
                    "DELETE FROM blobs WHERE pkg_id=? AND blob_id=?",
                    (pkg_id, digest))
                self._db.commit()
            self._blob_size_cache.pop((pkg_id, digest), None)

    def _startup_sweep(self):
        # Pins cannot survive a restart; drop blobs that no active version
        # references (leftovers from a crash during retirement/GC).
        if not os.path.isdir(self.pkg_root):
            return
        for pkg_id in os.listdir(self.pkg_root):
            if not self.package_exists(pkg_id):
                continue
            try:
                self.garbage_collect(pkg_id)
            except Exception:
                # Never let cleanup crash the service; live data is intact.
                pass

    # ---- introspection ---------------------------------------------------
    def list_packages(self):
        with self._db_lock:
            rows = self._db.execute(
                "SELECT p.pkg_id, h.head, p.retired FROM packages p"
                " LEFT JOIN heads h ON h.pkg_id=p.pkg_id"
                " ORDER BY p.pkg_id").fetchall()
        return [dict(r) for r in rows]

    def list_versions(self, pkg_id):
        if not self.package_exists(pkg_id):
            raise NotFound("unknown_package", pkg_id)
        with self._db_lock:
            rows = self._db.execute(
                "SELECT version, parent, status, body_digest, created_at"
                " FROM versions WHERE pkg_id=? ORDER BY version",
                (pkg_id,)).fetchall()
        return [dict(r) for r in rows]

    def close(self):
        with self._db_lock:
            self._db.close()
