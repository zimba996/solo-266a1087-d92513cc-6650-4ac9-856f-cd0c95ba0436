"""Persistent storage, patch/batch application and version/pin lifecycle.

On-disk layout under ``DATA_DIR``::

    objects/<sha256>                 global content-addressed object store:
                                     one physical copy per unique body across
                                     the whole repository (all packages)
    packages/<pkg>/manifests/v<n>.json
    meta.sqlite                      packages, versions, heads, tickets,
                                     batch_tickets
    spool/<name>.bin                 uploaded bytes while an order runs
    tmp/<name>                       streaming bodies before object adoption

Volumes written by older releases (per-package ``packages/<pkg>/blobs/`` and a
``blobs`` table) are migrated automatically at startup.

Crash safety: every order (single package or batch) commits through exactly one
SQLite transaction; manifests are written (tmp + rename) before the commit and
object files are adopted (rename) before that.  A kill at any point therefore
leaves either the old state or the new state visible after the startup sweep,
never a mix.  The sweep removes spool/tmp leftovers, orphan manifests, orphan
package directories and unreferenced objects, and rebuilds the in-memory object
reference counts from the active manifests.  Recovery is idempotent across any
number of restarts.

Concurrency (single process, threaded HTTP server):

* a per-ticket lock serializes duplicate batch submissions;
* per-package locks (always acquired in sorted order) serialize patches and
  batches touching the same packages, so interleaved orders never deadlock
  and never mix versions;
* an RLock guards every SQLite transaction;
* in-memory pin counts keep retired versions alive until in-flight downloads
  finish; unpin triggers reference-count-based garbage collection.
"""

import contextlib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import threading
import time
import uuid

from .errors import Conflict, Gone, NotFound, RejectError
from .newc import parse_archive

_PKG_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_EMPTY_SHA = hashlib.sha256(b"").hexdigest()
_MANIFEST_RE = re.compile(r"^v(\d+)\.json$")


def validate_pkg_id(pkg_id):
    if not isinstance(pkg_id, str) or not _PKG_RE.match(pkg_id):
        raise NotFound("unknown_package",
                       "package id must match [A-Za-z0-9_-]{1,64}")
    return pkg_id


def _manifest_blobs(manifest):
    """The set of object digests a manifest references (regular files)."""
    return {e["blob_id"] for e in manifest
            if e.get("type") == "regular" and e.get("blob_id")}


def _batch_fingerprint(targets, body_digest):
    """Canonical identity of a batch order: targets as given + body bytes."""
    canon = sorted(([pkg, base] for pkg, base in targets))
    return json.dumps({"targets": canon, "body": body_digest},
                      separators=(",", ":"), sort_keys=True)


class OrderObjects:
    """Tracks the object adoptions of one in-flight order.

    Every adopted digest is pinned (``_obj_pending``) until the order either
    commits (pins released, manifests' blob sets counted as references) or
    rolls back (pins released, files this order created are deleted when no
    committed reference and no other in-flight order remain).
    """

    def __init__(self, store):
        self.store = store
        self.adopted = []      # every digest pinned by this order (with dups)
        self.created = set()   # digests whose file this order created
        self._ensured = set()
        self._released = False

    def adopt(self, digest, tmp_path):
        created = self.store._adopt_object(digest, tmp_path)
        self.adopted.append(digest)
        if created:
            self.created.add(digest)

    def ensure(self, digest, size=0):
        if digest in self._ensured:
            return
        self._ensured.add(digest)
        created = self.store._ensure_object(digest, size)
        self.adopted.append(digest)
        if created:
            self.created.add(digest)

    def _release_locked(self):
        if self._released:
            return
        self._released = True
        pend = self.store._obj_pending
        for digest in self.adopted:
            n = pend.get(digest, 0) - 1
            if n > 0:
                pend[digest] = n
            else:
                pend.pop(digest, None)

    def commit(self, blob_sets):
        with self.store._objects_lock:
            ref = self.store._obj_ref
            for blobs in blob_sets:
                for digest in blobs:
                    ref[digest] = ref.get(digest, 0) + 1
            self._release_locked()

    def rollback(self, blob_sets=None):
        with self.store._objects_lock:
            if blob_sets:
                ref = self.store._obj_ref
                for blobs in blob_sets:
                    for digest in blobs:
                        n = ref.get(digest, 0) - 1
                        if n > 0:
                            ref[digest] = n
                        else:
                            ref.pop(digest, None)
            self._release_locked()
            for digest in self.created:
                if (self.store._obj_ref.get(digest, 0) == 0
                        and self.store._obj_pending.get(digest, 0) == 0):
                    self.store._delete_object_file(digest)


class DeltaSink:
    """Parser sink that records an upload as an ordered overlay delta.

    The delta is package-agnostic: the same parsed order can be applied to any
    number of base manifests (batch orders), while every body is streamed to
    the global object store exactly once, so identical bodies across packages
    occupy a single physical object.
    """

    def __init__(self, store, tracker, upload_tag, cfg):
        self.store = store
        self.tracker = tracker
        self.cfg = cfg
        self.upload_tag = upload_tag
        self.ops = []
        self._seg_groups = {}
        self._seg_entries = {}
        self.group_seq = 0

    # ---- parser sink interface ------------------------------------------
    def begin_segment(self, segment):
        self._seg_groups[segment] = {}
        self._seg_entries[segment] = {}

    def directory(self, entry):
        new = self._common(entry)
        new["type"] = "directory"
        self.ops.append({"op": "set", "entry": new})

    def symlink(self, entry, target):
        new = self._common(entry)
        new["type"] = "symlink"
        new["target_b64"] = entry["target_b64"]
        self.ops.append({"op": "set", "entry": new})

    def whiteout(self, entry):
        self.ops.append({"op": "remove", "path": entry["path"]})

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
            new["blob_id"] = self._stream_object(reader, filesize)
        self.ops.append({"op": "set", "entry": new})
        self._seg_entries[segment][new["path"]] = new

    def end_segment(self, segment, parser_groups):
        # Copy blob identity onto every hardlink member and handle the
        # all-zero-body case (parser leaves carrier unset).
        self._seg_groups.pop(segment, None)
        entries = self._seg_entries.pop(segment)
        for ino, state in parser_groups.items():
            members = state["members"]
            if state.get("carrier") is None:
                # Entire group had size 0: last member becomes the carrier of
                # the canonical empty object.
                carrier_path = members[-1]
                entry = entries[carrier_path]
                entry["carrier"] = True
                entry["blob_id"] = _EMPTY_SHA
                entry["size"] = 0
                self.tracker.ensure(_EMPTY_SHA, 0)
                state["carrier"] = carrier_path
                state["blob_id"] = _EMPTY_SHA
                state["carrier_size"] = 0
            else:
                state["blob_id"] = entries[state["carrier"]]["blob_id"]
            for path in members:
                entry = entries[path]
                entry["blob_id"] = state["blob_id"]
                entry["size"] = state["carrier_size"]

    def finish(self):
        return self.ops

    # ---- helpers ---------------------------------------------------------
    def _stream_object(self, reader, size):
        tmp_path = self.store.tmp_path(
            f"body-{os.getpid()}-{threading.get_ident()}-{uuid.uuid4().hex}")
        h = hashlib.sha256()
        remaining = size
        try:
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
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        digest = h.hexdigest()
        self.tracker.adopt(digest, tmp_path)
        return digest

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


def apply_delta(tracker, base_manifest, ops):
    """Overlay a parsed delta onto a base manifest (None for baselines)."""
    entries = {e["path"]: dict(e) for e in base_manifest or []}
    order = [e["path"] for e in base_manifest or []]
    for op in ops:
        if op["op"] == "remove":
            path = op["path"]
            if path in entries:
                del entries[path]
                order.remove(path)
            continue
        entry = dict(op["entry"])
        path = entry["path"]
        if path in entries:
            entries[path] = entry
        else:
            entries[path] = entry
            order.append(path)
    return _reconcile(tracker, entries, order)


def _reconcile(tracker, entries, order):
    """Reconcile hardlink groups against deletions/replacements so that
    surviving paths always retain the original body, then fix up singletons."""
    groups = {}
    for path in order:
        entry = entries[path]
        if entry["type"] == "regular" and entry["group"]:
            groups.setdefault(entry["group"], []).append(path)

    for gid, paths in groups.items():
        members = [entries[p] for p in paths]
        carrier = next((e for e in members if e["carrier"]), None)
        blob_id = next((e["blob_id"] for e in members
                        if e["blob_id"] is not None), None)
        size = next((e["size"] for e in members
                     if e.get("size") is not None), 0)
        if blob_id is None:
            # Whole group was replaced by zero-size entries without bodies.
            blob_id, size = _EMPTY_SHA, 0
            tracker.ensure(_EMPTY_SHA, 0)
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
                ci = order.index(carrier["path"])
                li = order.index(last["path"])
                order[ci], order[li] = order[li], order[ci]
        else:
            carrier["carrier"] = True

    # Singleton regular files always carry their own body.
    for path in order:
        e = entries[path]
        if e["type"] == "regular" and not e["group"]:
            e["nlink"] = 1
            e["carrier"] = True
            if e["blob_id"] is None:
                e["blob_id"] = _EMPTY_SHA
                e["size"] = 0
                tracker.ensure(_EMPTY_SHA, 0)

    return [entries[p] for p in order]


class Store:
    def __init__(self, cfg):
        self.cfg = cfg
        self.root = cfg.data_dir
        self.pkg_root = os.path.join(self.root, "packages")
        self.objects_root = os.path.join(self.root, "objects")
        self.spool_root = os.path.join(self.root, "spool")
        self.tmp_root = os.path.join(self.root, "tmp")
        cfg.ensure_dirs()
        self._db_lock = threading.RLock()
        self._pkg_locks = {}
        self._pkg_locks_guard = threading.Lock()
        self._ticket_locks = {}
        self._ticket_locks_guard = threading.Lock()
        self._pins = {}
        self._pin_lock = threading.Condition()
        self._manifest_cache = {}
        # Global object store state (guarded by _objects_lock).  Rebuilt from
        # the active manifests at startup, then maintained incrementally.
        self._objects_lock = threading.RLock()
        self._obj_ref = {}       # digest -> references from active versions
        self._obj_pending = {}   # digest -> in-flight order pins
        self._obj_size = {}      # digest -> physical bytes on disk
        self.db_path = os.path.join(self.root, "meta.sqlite")
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()
        self._startup_recover()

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
                CREATE TABLE IF NOT EXISTS tickets(
                    pkg_id TEXT NOT NULL,
                    ticket TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    body_digest TEXT NOT NULL,
                    base_version INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY(pkg_id, ticket)
                );
                CREATE TABLE IF NOT EXISTS batch_tickets(
                    ticket TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    result TEXT NOT NULL,
                    created_at REAL NOT NULL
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

    def _ticket_lock(self, ticket):
        with self._ticket_locks_guard:
            lock = self._ticket_locks.get(ticket)
            if lock is None:
                lock = threading.Lock()
                self._ticket_locks[ticket] = lock
            return lock

    def pkg_dir(self, pkg_id):
        return os.path.join(self.pkg_root, pkg_id)

    def object_path(self, digest):
        return os.path.join(self.objects_root, digest)

    def manifest_path(self, pkg_id, version):
        return os.path.join(self.pkg_dir(pkg_id), "manifests",
                            f"v{version}.json")

    def spool_path(self, name):
        return os.path.join(self.spool_root, name)

    def tmp_path(self, name):
        return os.path.join(self.tmp_root, name)

    # ---- global object store ----------------------------------------------
    def _adopt_object(self, digest, tmp_path):
        """Move a temp body file into the object store.  True if created."""
        with self._objects_lock:
            self._obj_pending[digest] = self._obj_pending.get(digest, 0) + 1
            target = self.object_path(digest)
            if os.path.exists(target):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                return False
            os.rename(tmp_path, target)
            self._obj_size[digest] = os.path.getsize(target)
            return True

    def _ensure_object(self, digest, size=0):
        with self._objects_lock:
            self._obj_pending[digest] = self._obj_pending.get(digest, 0) + 1
            path = self.object_path(digest)
            if os.path.exists(path):
                return False
            with open(path, "wb"):
                pass
            self._obj_size[digest] = size
            return True

    def _delete_object_file(self, digest):
        # Caller must hold _objects_lock.
        try:
            os.unlink(self.object_path(digest))
        except FileNotFoundError:
            pass
        self._obj_size.pop(digest, None)

    def open_object(self, digest):
        return open(self.object_path(digest), "rb")

    def object_size(self, digest):
        size = self._obj_size.get(digest)
        if size is None:
            try:
                size = os.path.getsize(self.object_path(digest))
            except OSError:
                raise NotFound("blob_missing", digest)
            self._obj_size[digest] = size
        return size

    # ---- manifests -------------------------------------------------------
    def load_manifest(self, pkg_id, version):
        key = (pkg_id, version)
        if key not in self._manifest_cache:
            self._manifest_cache[key] = self._load_manifest_uncached(
                pkg_id, version)
        return self._manifest_cache[key]

    def _load_manifest_uncached(self, pkg_id, version):
        path = self.manifest_path(pkg_id, version)
        if not os.path.exists(path):
            raise NotFound("unknown_version", f"{pkg_id} v{version}")
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write_manifest_atomic(self, pkg_id, version, manifest, cache=True):
        path = self.manifest_path(pkg_id, version)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(manifest, f, separators=(",", ":"), sort_keys=True)
        os.rename(tmp, path)
        if cache:
            self._manifest_cache[(pkg_id, version)] = manifest

    def _discard_manifest(self, pkg_id, version):
        self._manifest_cache.pop((pkg_id, version), None)
        try:
            os.unlink(self.manifest_path(pkg_id, version))
        except OSError:
            pass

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

    def submit_batch(self, targets, spool_file, ticket, body_digest, cfg):
        """Apply one patch stream to every target package atomically.

        ``targets`` is a list of ``(pkg_id, base_version|None)`` in the order
        given by the client.  Returns ``(results, replayed)`` where results is
        a list of dicts with package/base_version/version/head.  The whole
        order commits through a single SQLite transaction, so across all
        target packages it is either fully effective or fully absent.
        """
        fingerprint = _batch_fingerprint(targets, body_digest)
        with self._ticket_lock(ticket):
            with self._db_lock:
                row = self._db.execute(
                    "SELECT fingerprint, result FROM batch_tickets"
                    " WHERE ticket=?", (ticket,)).fetchone()
            if row is not None:
                if row["fingerprint"] == fingerprint:
                    return json.loads(row["result"]), True
                raise Conflict(
                    "ticket_conflict",
                    f"ticket {ticket} already used with different targets"
                    f" or payload",
                )
            # Serialize with every other order touching these packages;
            # sorted acquisition keeps interleaved batches deadlock-free.
            pkgs = sorted({pkg for pkg, _ in targets})
            locks = [self.package_lock(p) for p in pkgs]
            for lock in locks:
                lock.acquire()
            try:
                heads = {}
                with self._db_lock:
                    for pkg, base in targets:
                        head = self._head_locked(pkg)
                        if head is None:
                            raise NotFound("unknown_package", pkg)
                        retired = self._db.execute(
                            "SELECT retired FROM packages WHERE pkg_id=?",
                            (pkg,)).fetchone()["retired"]
                        if retired:
                            raise Gone("package_retired", pkg)
                        if base is not None and base != head:
                            raise Conflict(
                                "base_version_conflict",
                                f"{pkg}: expected base {head}, got {base}",
                            )
                        heads[pkg] = head
                tracker = OrderObjects(self)
                written = []
                committed = None
                results = []
                try:
                    ops = self._parse_delta(spool_file, tracker,
                                            body_digest, cfg)
                    blob_sets = []
                    for pkg, _base in targets:
                        head = heads[pkg]
                        base_manifest = self._load_manifest_uncached(pkg, head)
                        manifest = apply_delta(tracker, base_manifest, ops)
                        version = head + 1
                        self._write_manifest_atomic(pkg, version, manifest,
                                                    cache=False)
                        written.append((pkg, version))
                        blob_sets.append(_manifest_blobs(manifest))
                        results.append({
                            "package": pkg,
                            "base_version": head,
                            "version": version,
                            "head": version,
                        })
                    tracker.commit(blob_sets)
                    committed = blob_sets
                    now = time.time()
                    with self._db_lock:
                        for item in results:
                            self._db.execute(
                                "INSERT INTO versions(pkg_id, version, parent,"
                                " manifest_path, body_digest, status,"
                                " created_at) VALUES(?,?,?,?,?,'active',?)",
                                (item["package"], item["version"],
                                 item["base_version"],
                                 self.manifest_path(item["package"],
                                                    item["version"]),
                                 body_digest, now))
                            self._db.execute(
                                "INSERT INTO heads(pkg_id, head) VALUES(?,?)"
                                " ON CONFLICT(pkg_id) DO UPDATE SET"
                                " head=excluded.head",
                                (item["package"], item["version"]))
                        self._db.execute(
                            "INSERT INTO batch_tickets(ticket, fingerprint,"
                            " result, created_at) VALUES(?,?,?,?)",
                            (ticket, fingerprint,
                             json.dumps(results, separators=(",", ":")), now))
                        self._db.commit()
                except BaseException:
                    tracker.rollback(committed)
                    for pkg, version in written:
                        self._discard_manifest(pkg, version)
                    raise
            finally:
                for lock in locks:
                    lock.release()
            return results, False

    def _lookup_ticket(self, pkg_id, ticket):
        return self._db.execute(
            "SELECT * FROM tickets WHERE pkg_id=? AND ticket=?",
            (pkg_id, ticket)).fetchone()

    def _parse_delta(self, spool_file, tracker, body_digest, cfg):
        upload_tag = hashlib.sha256(
            f"{body_digest}:{time.time_ns()}:{uuid.uuid4().hex}".encode()
        ).hexdigest()[:16]
        sink = DeltaSink(self, tracker, upload_tag, cfg)
        spool_file.seek(0)
        parse_archive(spool_file, sink, cfg)
        return sink.ops

    def _apply(self, spool_file, pkg_id, base_version, ticket,
               body_digest, cfg):
        base_manifest = (
            self.load_manifest(pkg_id, base_version)
            if base_version is not None else None
        )
        tracker = OrderObjects(self)
        next_version = (base_version or 0) + 1
        committed = None
        manifest_written = False
        try:
            ops = self._parse_delta(spool_file, tracker, body_digest, cfg)
            manifest = apply_delta(tracker, base_manifest, ops)
            self._write_manifest_atomic(pkg_id, next_version, manifest)
            manifest_written = True
            blobs = _manifest_blobs(manifest)
            tracker.commit([blobs])
            committed = [blobs]
            with self._db_lock:
                now = time.time()
                self._db.execute(
                    "INSERT OR IGNORE INTO packages(pkg_id, created_at,"
                    " retired) VALUES(?,?,0)", (pkg_id, now))
                self._db.execute(
                    "INSERT INTO versions(pkg_id, version, parent,"
                    " manifest_path, body_digest, status, created_at)"
                    " VALUES(?,?,?,?,?,'active',?)",
                    (pkg_id, next_version, base_version,
                     self.manifest_path(pkg_id, next_version),
                     body_digest, now))
                self._db.execute(
                    "INSERT INTO heads(pkg_id, head) VALUES(?,?)"
                    " ON CONFLICT(pkg_id) DO UPDATE SET head=excluded.head",
                    (pkg_id, next_version))
                if ticket:
                    self._db.execute(
                        "INSERT INTO tickets(pkg_id, ticket, version,"
                        " body_digest, base_version, created_at)"
                        " VALUES(?,?,?,?,?,?)",
                        (pkg_id, ticket, next_version, body_digest,
                         base_version or 0, now))
                self._db.commit()
        except BaseException:
            tracker.rollback(committed)
            if manifest_written:
                self._discard_manifest(pkg_id, next_version)
            raise
        return next_version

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
                self.garbage_collect()

    def retire(self, pkg_id, version=None):
        validate_pkg_id(pkg_id)
        newly_retired = []
        with self.package_lock(pkg_id):
            with self._db_lock:
                if self._head_locked(pkg_id) is None:
                    raise NotFound("unknown_package", pkg_id)
                if version is None:
                    rows = self._db.execute(
                        "SELECT version FROM versions WHERE pkg_id=?"
                        " AND status='active'", (pkg_id,)).fetchall()
                    newly_retired = [r["version"] for r in rows]
                    self._db.execute(
                        "UPDATE versions SET status='retired' WHERE pkg_id=?"
                        " AND status='active'", (pkg_id,))
                    self._db.execute(
                        "UPDATE packages SET retired=1 WHERE pkg_id=?",
                        (pkg_id,))
                else:
                    row = self._db.execute(
                        "SELECT status FROM versions WHERE pkg_id=?"
                        " AND version=?", (pkg_id, version)).fetchone()
                    if row is None:
                        raise NotFound("unknown_version",
                                       f"{pkg_id} v{version}")
                    if row["status"] == "active":
                        newly_retired = [version]
                        self._db.execute(
                            "UPDATE versions SET status='retired'"
                            " WHERE pkg_id=? AND version=?",
                            (pkg_id, version))
                self._db.commit()
            if newly_retired:
                # Drop the references the newly retired versions held.
                counts = {}
                for v in newly_retired:
                    for digest in _manifest_blobs(
                            self.load_manifest(pkg_id, v)):
                        counts[digest] = counts.get(digest, 0) + 1
                with self._objects_lock:
                    for digest, count in counts.items():
                        n = self._obj_ref.get(digest, 0) - count
                        if n > 0:
                            self._obj_ref[digest] = n
                        else:
                            self._obj_ref.pop(digest, None)
        self.garbage_collect()

    def garbage_collect(self):
        """Delete objects no active version, in-flight order or pinned
        (in-flight download of a retired) version references."""
        pinned_blobs = set()
        with self._pin_lock:
            pinned = list(self._pins)
        for pkg_id, version in pinned:
            try:
                manifest = self.load_manifest(pkg_id, version)
            except NotFound:
                continue
            pinned_blobs |= _manifest_blobs(manifest)
        with self._objects_lock:
            keep = {d for d, n in self._obj_ref.items() if n > 0}
            keep |= {d for d, n in self._obj_pending.items() if n > 0}
            keep |= pinned_blobs
            if not os.path.isdir(self.objects_root):
                return
            for entry in os.scandir(self.objects_root):
                if not entry.is_file() or entry.name in keep:
                    continue
                self._delete_object_file(entry.name)

    # ---- startup recovery / legacy migration -----------------------------
    def _startup_recover(self):
        # Every step is idempotent; any number of restarts converges to the
        # same clean state.  Steps are best-effort so cleanup can never
        # prevent the service from starting.
        for step in (self._drop_orphan_rows,
                     self._sweep_orphan_packages,
                     self._migrate_legacy_blobs,
                     self._sweep_temp_dirs,
                     self._sweep_orphan_manifests,
                     self._rebuild_object_state):
            try:
                step()
            except Exception:
                import traceback
                traceback.print_exc()

    def _drop_orphan_rows(self):
        # Rows left by a create that died between transactions can never
        # become visible consistently; drop them so the order counts as
        # never effective.
        with self._db_lock:
            self._db.execute(
                "DELETE FROM versions WHERE pkg_id NOT IN"
                " (SELECT pkg_id FROM packages)")
            self._db.execute(
                "DELETE FROM heads WHERE pkg_id NOT IN"
                " (SELECT pkg_id FROM packages)")
            self._db.execute(
                "DELETE FROM tickets WHERE pkg_id NOT IN"
                " (SELECT pkg_id FROM packages)")
            self._db.commit()

    def _sweep_orphan_packages(self):
        if not os.path.isdir(self.pkg_root):
            return
        for pkg_id in os.listdir(self.pkg_root):
            if not self.package_exists(pkg_id):
                shutil.rmtree(os.path.join(self.pkg_root, pkg_id),
                              ignore_errors=True)

    def _migrate_legacy_blobs(self):
        # Old volumes keep bodies per package at packages/<pkg>/blobs/<sha>
        # with a blobs(pkg_id, blob_id, ...) table.  Move every file into the
        # global object store (content addressing makes duplicates
        # impossible) and drop the legacy table.
        if os.path.isdir(self.pkg_root):
            for pkg_id in os.listdir(self.pkg_root):
                old_dir = os.path.join(self.pkg_root, pkg_id, "blobs")
                if not os.path.isdir(old_dir):
                    continue
                for name in os.listdir(old_dir):
                    src = os.path.join(old_dir, name)
                    dst = self.object_path(name)
                    if os.path.exists(dst):
                        os.unlink(src)
                    else:
                        os.rename(src, dst)
                try:
                    os.rmdir(old_dir)
                except OSError:
                    pass
        with self._db_lock:
            row = self._db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
                " AND name='blobs'").fetchone()
            if row is not None:
                self._db.execute("DROP TABLE blobs")
                self._db.commit()

    def _sweep_temp_dirs(self):
        for root in (self.spool_root, self.tmp_root):
            if not os.path.isdir(root):
                continue
            for name in os.listdir(root):
                path = os.path.join(root, name)
                try:
                    if os.path.isfile(path) or os.path.islink(path):
                        os.unlink(path)
                except OSError:
                    pass

    def _sweep_orphan_manifests(self):
        # Manifests written by orders that never committed (crash between
        # manifest rename and the DB transaction) have no versions row.
        with self._db_lock:
            rows = self._db.execute(
                "SELECT pkg_id, version FROM versions").fetchall()
        known = {(r["pkg_id"], r["version"]) for r in rows}
        if not os.path.isdir(self.pkg_root):
            return
        for pkg_id in os.listdir(self.pkg_root):
            mdir = os.path.join(self.pkg_root, pkg_id, "manifests")
            if not os.path.isdir(mdir):
                continue
            for name in os.listdir(mdir):
                path = os.path.join(mdir, name)
                try:
                    if name.endswith(".tmp"):
                        os.unlink(path)
                        continue
                    m = _MANIFEST_RE.match(name)
                    if m is None:
                        continue
                    if (pkg_id, int(m.group(1))) not in known:
                        os.unlink(path)
                except OSError:
                    pass

    def _rebuild_object_state(self):
        # Reference counts derive fully from the active manifests; rebuild
        # them and drop object files nothing references.  If any active
        # manifest is unreadable, keep every file (safe direction).
        ref = {}
        complete = True
        with self._db_lock:
            rows = self._db.execute(
                "SELECT pkg_id, version FROM versions"
                " WHERE status='active'").fetchall()
        for row in rows:
            try:
                manifest = self._load_manifest_uncached(
                    row["pkg_id"], row["version"])
            except Exception:
                complete = False
                continue
            for digest in _manifest_blobs(manifest):
                ref[digest] = ref.get(digest, 0) + 1
        sizes = {}
        if os.path.isdir(self.objects_root):
            for entry in os.scandir(self.objects_root):
                if not entry.is_file():
                    continue
                if ref.get(entry.name, 0) > 0 or not complete:
                    sizes[entry.name] = entry.stat().st_size
                else:
                    try:
                        os.unlink(entry.path)
                    except OSError:
                        pass
        with self._objects_lock:
            self._obj_ref = ref
            self._obj_size = sizes
            self._obj_pending = {}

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

    def storage_stats(self):
        """Repository-wide object accounting.

        * ``objects`` / ``physical_bytes``: unique objects and their total
          on-disk size (each shared body counted once);
        * ``logical_bytes``: bytes all active versions would occupy if every
          version stored its referenced bodies separately;
        * ``temp_bytes``: bytes currently held in spool/tmp (zero when idle).
        """
        objects = 0
        physical = 0
        if os.path.isdir(self.objects_root):
            for entry in os.scandir(self.objects_root):
                if entry.is_file():
                    objects += 1
                    physical += entry.stat().st_size
        logical = 0
        with self._db_lock:
            rows = self._db.execute(
                "SELECT pkg_id, version FROM versions"
                " WHERE status='active'").fetchall()
        for row in rows:
            try:
                manifest = self.load_manifest(row["pkg_id"], row["version"])
            except NotFound:
                continue
            for digest in _manifest_blobs(manifest):
                try:
                    logical += self.object_size(digest)
                except NotFound:
                    pass
        temp = 0
        for root in (self.spool_root, self.tmp_root):
            if os.path.isdir(root):
                for entry in os.scandir(root):
                    if entry.is_file():
                        temp += entry.stat().st_size
        return {
            "objects": objects,
            "physical_bytes": physical,
            "logical_bytes": logical,
            "temp_bytes": temp,
        }

    def close(self):
        with self._db_lock:
            self._db.close()
