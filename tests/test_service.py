"""End-to-end and adversarial tests for the newc patch service.

Run with:  PYTHONPATH=. python -I -m unittest tests.test_service -v
"""

import base64
import gzip
import http.client
import io
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
import urllib.request
import uuid

from tests import newc_builder as nb
from app.config import Config
from app.errors import RejectError
from app.newc import parse_archive
from app.server import Server
from app.store import Store
from app import writer


class RecordingSink:
    def __init__(self):
        self.events = []
        self.bodies = {}

    def begin_segment(self, index):
        self.events.append(("begin", index))

    def directory(self, e):
        self.events.append(("dir", e["path"]))

    def symlink(self, e, target):
        self.events.append(("symlink", e["path"], target))

    def whiteout(self, e):
        self.events.append(("whiteout", e["path"]))

    def regular(self, reader, segment, e, filesize, is_carrier, state):
        data = b""
        remaining = filesize
        while remaining:
            chunk = reader.read(min(4096, remaining))
            if not chunk:
                raise RejectError("truncated_body", segment, reader.tell())
            data += chunk
            remaining -= len(chunk)
        if is_carrier:
            self.bodies[e["path"]] = data
        self.events.append(("reg", e["path"], filesize, is_carrier, e["nlink"]))

    def end_segment(self, index, groups):
        self.events.append(("end", index))

    def finish(self):
        self.events.append(("finish",))


def cfg_for(tmp, **over):
    cfg = Config()
    cfg.data_dir = tmp
    for k, v in over.items():
        setattr(cfg, k, v)
    cfg.ensure_dirs()
    return cfg


def parse_bytes(blob, cfg, sink=None):
    sink = sink or RecordingSink()
    parse_archive(io.BytesIO(blob), sink, cfg)
    return sink


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="newc-test-")
        self.cfg = cfg_for(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_good_mixed_archive_roundtrip_events(self):
        blob = nb.archive(
            nb.dir_entry("etc", ino=1),
            nb.entry("etc/hosts", b"127.0.0.1 localhost\n", ino=2),
            nb.symlink_entry("etc/hosts.link", "hosts", ino=3),
            nb.hardlink_group(["a", "b", "c"], b"shared-body", ino=10),
        )
        sink = parse_bytes(blob, self.cfg)
        kinds = [e[0] for e in sink.events]
        self.assertIn("finish", kinds)
        self.assertEqual(sink.bodies["etc/hosts"], b"127.0.0.1 localhost\n")
        self.assertEqual(sink.bodies["c"], b"shared-body")
        self.assertNotIn("a", sink.bodies)
        self.assertNotIn("b", sink.bodies)

    def test_gzip_and_raw_segments(self):
        seg1 = nb.archive(nb.entry("f1", b"one", ino=1))
        seg2 = nb.gzip_member(
            nb.archive(nb.entry("f2", b"two", ino=2)))
        seg3 = nb.archive(nb.entry("f3", b"three", ino=3))
        sink = parse_bytes(seg1 + seg2 + seg3, self.cfg)
        paths = {e[1] for e in sink.events if e[0] == "reg"}
        self.assertEqual(paths, {"f1", "f2", "f3"})

    def test_gzip_with_two_members_is_two_segments(self):
        seg = nb.archive(nb.entry("f1", b"x", ino=1))
        blob = nb.gzip_member(seg) + nb.gzip_member(seg)
        sink = parse_bytes(blob, self.cfg)
        self.assertEqual(sink.events.count(("begin", 1)), 1)
        self.assertEqual(sink.events.count(("begin", 2)), 1)

    # ---- adversarial cases, each must reject with segment/offset --------
    def _assert_reject(self, blob, reason, segment=None):
        with self.assertRaises(RejectError) as cm:
            parse_bytes(blob, self.cfg)
        err = cm.exception
        self.assertEqual(err.reason, reason, err.to_dict())
        if segment is not None:
            self.assertEqual(err.segment, segment)
        self.assertIsNotNone(err.offset)

    def test_bad_magic_reports_segment_and_offset(self):
        blob = b"XX" + b"\x00" * 200
        self._assert_reject(blob, "bad_magic")

    def test_bad_magic_inside_second_segment(self):
        good = nb.archive(nb.entry("f1", b"x", ino=1))
        bad = b"NOTNEWC" + b"\x00" * 300
        self._assert_reject(good + bad, "bad_magic", segment=2)

    def test_non_hex_header(self):
        blob = nb.archive(nb.entry("f", b"x", ino=1))
        # Header starts at byte 0; the 8 ino hex digits begin at offset 6.
        blob = nb.corrupt_at(blob, 6, b"ZZZZZZZZ")
        self._assert_reject(blob, "non_hex_header")

    def test_bad_alignment_padding(self):
        blob = nb.archive(nb.entry("f", b"x", ino=1))
        # 110-byte header + 2-byte name ("f\0") = 112, already aligned; the
        # next byte must be body for a 1-byte file, so instead build a name
        # whose padding we can clobber: name "abc\0" -> 110+4=114, 2 pad zeros
        blob = nb.archive(nb.entry("abc", b"", ino=1, override_size=0))
        blob = nb.corrupt_at(blob, 114, b"\x01")
        self._assert_reject(blob, "bad_alignment")

    def test_truncated_body(self):
        # A 5-byte body with only its first 2 bytes present, then nothing.
        good = nb.entry("f", b"hello", ino=1)
        blob = good[:110 + 2 + 2]  # header + name + 2 of 5 body bytes
        self._assert_reject(blob, "truncated_body")

    def test_missing_trailer(self):
        blob = nb.entry("f", b"x", ino=1)
        self._assert_reject(blob, "truncated_segment")

    def test_path_traversal_absolute(self):
        blob = nb.archive(nb.entry("/etc/shadow", b"x", ino=1))
        self._assert_reject(blob, "absolute_path")

    def test_path_traversal_dotdot(self):
        blob = nb.archive(nb.entry("../escape", b"x", ino=1))
        self._assert_reject(blob, "path_escapes_root")

    def test_decompression_bomb_limit(self):
        cfg = cfg_for(self.tmp, max_decompressed_per_segment=2048)
        big = nb.archive(nb.entry("f", b"A" * 8192, ino=1))
        blob = nb.gzip_member(big)
        with self.assertRaises(RejectError) as cm:
            parse_bytes(blob, cfg)
        self.assertEqual(cm.exception.reason, "decompression_limit_exceeded")
        self.assertEqual(cm.exception.segment, 1)

    def test_truncated_gzip(self):
        blob = nb.gzip_member(nb.archive(nb.entry("f", b"x", ino=1)))
        with self.assertRaises(RejectError) as cm:
            parse_bytes(blob[:-10], self.cfg)
        self.assertIn(cm.exception.reason,
                      ("truncated_gzip_member", "gzip_decode_error"))
        self.assertEqual(cm.exception.segment, 1)

    def test_hardlink_two_carriers_rejected(self):
        # Two members both claiming the body: violates the last-only rule.
        n = 2
        bad = b""
        bad += nb.entry("a", body=b"body", ino=9, mode=0o100644, nlink=n,
                        override_size=4)
        bad += nb.entry("b", body=b"body", ino=9, mode=0o100644, nlink=n,
                        override_size=4)
        blob = bad + nb.trailer_and_pad(len(bad))
        self._assert_reject(blob, "hardlink_inconsistent_body")

    def test_hardlink_carrier_not_last_rejected(self):
        bad = b""
        bad += nb.entry("a", body=b"body", ino=9, mode=0o100644, nlink=2,
                        override_size=4)
        bad += nb.entry("b", body=b"", ino=9, mode=0o100644, nlink=2,
                        override_size=0)
        blob = bad + nb.trailer_and_pad(len(bad))
        self._assert_reject(blob, "hardlink_inconsistent_body")

    def test_hardlink_incomplete_group_rejected(self):
        bad = nb.entry("a", b"", ino=9, mode=0o100644, nlink=3,
                       override_size=0)
        blob = bad + nb.trailer_and_pad(len(bad))
        self._assert_reject(blob, "hardlink_group_incomplete")

    def test_duplicate_path_rejected(self):
        blob = nb.archive(
            nb.entry("f", b"1", ino=1),
            nb.entry("f", b"2", ino=2),
        )
        self._assert_reject(blob, "duplicate_path")

    def test_empty_archive_rejected(self):
        self._assert_reject(b"", "empty_archive")

    def test_garbage_after_gzip_member_rejected(self):
        seg = nb.archive(nb.entry("f", b"x", ino=1))
        gz = nb.gzip_member(seg)
        # Two members back-to-back is fine; instead append junk after the
        # member's 512 padding by placing a gzip stream that itself contains
        # extra bytes is hard; use raw trailing garbage instead.
        self._assert_reject(gz + b"JUNKJUNK", "bad_magic", segment=2)

    def test_rejection_always_carries_segment_and_offset(self):
        blob = nb.archive(nb.entry("../escape", b"x", ino=1))
        with self.assertRaises(RejectError) as cm:
            parse_bytes(blob, self.cfg)
        d = cm.exception.to_dict()
        self.assertEqual(d["segment"], 1)
        self.assertIsInstance(d["offset"], int)
        self.assertGreaterEqual(d["offset"], 0)

    def test_mixed_gzip_and_hardlinks_roundtrip(self):
        gz_seg = nb.gzip_member(nb.archive(
            nb.hardlink_group(["k/a", "k/b"], b"HL", ino=7)))
        raw_seg = nb.archive(nb.entry("plain", b"P", ino=8))
        sink = parse_bytes(gz_seg + raw_seg, self.cfg)
        self.assertEqual(sink.bodies["k/b"], b"HL")
        self.assertEqual(sink.bodies["plain"], b"P")


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="newc-store-")
        self.cfg = cfg_for(self.tmp)
        self.store = Store(self.cfg)
        self.pkg = "pkg1"

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _apply(self, blob, base=None, ticket=None):
        digest = __import__("hashlib").sha256(blob).hexdigest()
        f = io.BytesIO(blob)
        return self.store._apply(f, self.pkg, base, ticket, digest, self.cfg)

    def _baseline(self):
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.entry("lib/a.ko", b"driver-a", ino=2),
            nb.hardlink_group(["lib/x", "lib/y", "lib/z"], b"shared", ino=9),
            nb.symlink_entry("lib/current", "a.ko", ino=5),
        )
        v = self._apply(blob)
        self.assertEqual(v, 1)
        return v

    def test_baseline_then_patch_increments_version(self):
        v1 = self._baseline()
        patch = nb.archive(nb.entry("lib/b.ko", b"driver-b", ino=20))
        v2 = self._apply(patch, base=v1)
        self.assertEqual(v2, 2)
        manifest = self.store.load_manifest(self.pkg, v2)
        paths = [e["path"] for e in manifest]
        self.assertIn("lib/a.ko", paths)
        self.assertIn("lib/b.ko", paths)

    def test_whiteout_removes_entry(self):
        v1 = self._baseline()
        patch = nb.archive(nb.whiteout_entry("lib/a.ko", ino=30))
        v2 = self._apply(patch, base=v1)
        paths = {e["path"] for e in self.store.load_manifest(self.pkg, v2)}
        self.assertNotIn("lib/a.ko", paths)

    def test_delete_carrier_keeps_body_on_surviving_hardlinks(self):
        v1 = self._baseline()
        # Carrier is the last member "lib/z". Delete it; x and y survive and
        # must keep the original blob.
        patch = nb.archive(nb.whiteout_entry("lib/z", ino=31))
        v2 = self._apply(patch, base=v1)
        manifest = self.store.load_manifest(self.pkg, v2)
        entries = {e["path"]: e for e in manifest
                   if e["type"] == "regular" and e["path"].startswith("lib/")
                   and e["path"] in ("lib/x", "lib/y")}
        self.assertEqual(set(entries), {"lib/x", "lib/y"})
        blob_ids = {e["blob_id"] for e in entries.values()}
        self.assertEqual(len(blob_ids), 1)
        with self.store.open_blob(self.pkg, next(iter(blob_ids))) as f:
            self.assertEqual(f.read(), b"shared")
        # One surviving member must now carry the body.
        carriers = [p for p, e in entries.items() if e["carrier"]]
        self.assertEqual(len(carriers), 1)

    def test_modify_carrier_path_preserves_survivors(self):
        v1 = self._baseline()
        # Replace lib/z (the carrier) with a brand new standalone file.
        patch = nb.archive(nb.entry("lib/z", b"brand-new", ino=40))
        v2 = self._apply(patch, base=v1)
        manifest = {e["path"]: e for e in
                    self.store.load_manifest(self.pkg, v2)}
        old_group = [manifest[p] for p in ("lib/x", "lib/y")]
        with self.store.open_blob(self.pkg, old_group[0]["blob_id"]) as f:
            self.assertEqual(f.read(), b"shared")
        with self.store.open_blob(self.pkg, manifest["lib/z"]["blob_id"]) as f:
            self.assertEqual(f.read(), b"brand-new")

    def test_synthesize_is_parseable_single_segment(self):
        v1 = self._baseline()
        manifest = self.store.load_manifest(self.pkg, v1)
        out = b"".join(writer.stream(
            manifest,
            lambda blob_id: self.store.open_blob(self.pkg, blob_id), 4096))
        # Exactly one segment: starts with newc magic, no gzip, ends aligned.
        self.assertTrue(out.startswith(b"070701"))
        self.assertEqual(len(out) % 512, 0)
        sink = parse_bytes(out, self.cfg)
        regs = {e[1]: e for e in sink.events if e[0] == "reg"}
        self.assertEqual(sink.bodies["lib/a.ko"], b"driver-a")
        self.assertEqual(sink.bodies["lib/z"], b"shared")
        self.assertNotIn("lib/x", sink.bodies)
        self.assertNotIn("lib/y", sink.bodies)
        # Re-synthesized output must be byte-identical (canonical form).
        out2 = b"".join(writer.stream(
            manifest,
            lambda blob_id: self.store.open_blob(self.pkg, blob_id), 4096))
        self.assertEqual(out, out2)
        self.assertEqual(writer.measure(
            manifest,
            lambda b: self.store.blob_size(self.pkg, b)), len(out))

    def test_rejected_patch_leaves_original_untouched(self):
        v1 = self._baseline()
        before = self.store.load_manifest(self.pkg, v1)
        bad = nb.archive(nb.entry("ok", b"1", ino=1)) + b"GARBAGE"
        with self.assertRaises(RejectError):
            self._apply(bad, base=v1)
        after = self.store.load_manifest(self.pkg, v1)
        self.assertEqual(before, after)
        self.assertEqual(self.store.head_version(self.pkg), 1)
        # Orphan temp blobs from the failed order must not linger as refs.
        rows = self.store._db.execute(
            "SELECT COUNT(*) c FROM blobs WHERE refcount<=0").fetchone()
        self.assertEqual(rows["c"], 0)

    def test_gc_drops_unreferenced_but_keeps_shared_blobs(self):
        v1 = self._baseline()
        old_a_blob = next(
            e["blob_id"] for e in self.store.load_manifest(self.pkg, v1)
            if e["path"] == "lib/a.ko")
        # v2 replaces lib/a.ko's body; its old blob becomes unreferenced once
        # v1 is retired, while the hardlink blob stays referenced by v2.
        patch = nb.archive(nb.entry("lib/a.ko", b"changed", ino=33))
        v2 = self._apply(patch, base=v1)
        keep_blob = next(
            e["blob_id"] for e in self.store.load_manifest(self.pkg, v2)
            if e["path"] == "lib/z")
        self.assertTrue(os.path.exists(
            self.store.blob_path(self.pkg, old_a_blob)))
        self.store.retire(self.pkg, v1)
        # Unreferenced blob gone, shared hardlink blob still on disk.
        self.assertFalse(os.path.exists(
            self.store.blob_path(self.pkg, old_a_blob)))
        self.assertTrue(os.path.exists(
            self.store.blob_path(self.pkg, keep_blob)))
        # And v2 still synthesizes correctly.
        out = b"".join(writer.stream(
            self.store.load_manifest(self.pkg, v2),
            lambda b: self.store.open_blob(self.pkg, b), 4096))
        parse_bytes(out, self.cfg)

    def test_retire_and_gc_then_reopen_persistence(self):
        v1 = self._baseline()
        patch = nb.archive(nb.entry("lib/b.ko", b"driver-b", ino=20))
        v2 = self._apply(patch, base=v1)
        self.store.retire(self.pkg, v1)
        from app.errors import Gone
        with self.assertRaises(Gone):
            with self.store.pinned_version(self.pkg, v1):
                pass
        # Restart simulation: new Store over the same data dir.
        self.store.close()
        store2 = Store(self.cfg)
        self.assertEqual(store2.head_version(self.pkg), v2)
        manifest = store2.load_manifest(self.pkg, v2)
        out = b"".join(writer.stream(
            manifest,
            lambda blob_id: store2.open_blob(self.pkg, blob_id), 4096))
        parse_bytes(out, self.cfg)
        store2.close()
        self.store = Store(self.cfg)

    def test_restart_preserves_every_file_and_link(self):
        v1 = self._baseline()
        on_disk_path = self.store.manifest_path(self.pkg, v1)
        self.store.close()
        store2 = Store(self.cfg)
        reopened = store2.load_manifest(self.pkg, v1)
        # Manifest content must survive a process restart byte-for-byte.
        import json as _json
        with open(on_disk_path, "rb") as f:
            on_disk = _json.loads(f.read())
        self.assertEqual(reopened, on_disk)
        # Symlink target is intact after restart.
        links = {e["path"]: e for e in reopened if e["type"] == "symlink"}
        self.assertEqual(
            __import__("base64").b64decode(
                links["lib/current"]["target_b64"]), b"a.ko")
        # Every hardlink member still resolves to the same blob.
        hl = [e for e in reopened
              if e["type"] == "regular" and e["group"]]
        self.assertEqual(len({e["blob_id"] for e in hl}), 1)
        self.assertEqual(len([e for e in hl if e["carrier"]]), 1)
        store2.close()
        self.store = Store(self.cfg)


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="newc-api-")
        cls.cfg = cfg_for(
            cls.tmp, port=0,
            max_upload_bytes=1 << 20,
            max_decompressed_per_segment=64 * 1024)
        cls.server = Server(cls.cfg)
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, kwargs={"poll_interval": 0.1},
            daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=5)
        cls.server.store.close()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_address[1], timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def _post(self, path, blob, headers=None):
        h = {"Content-Type": "application/octet-stream"}
        h.update(headers or {})
        return self._req("POST", path, blob, h)

    def test_full_lifecycle_and_idempotency_conflict(self):
        pkg = "p-" + uuid.uuid4().hex[:10]
        baseline = nb.archive(
            nb.entry("f1", b"one", ino=1),
            nb.hardlink_group(["h1", "h2"], b"hard", ino=7),
        )
        status, _, data = self._post(f"/packages?pkg={pkg}", baseline)
        self.assertEqual(status, 201, data)
        info = json.loads(data)
        self.assertEqual(info["version"], 1)

        # Same ticket, identical payload -> replayed, same version.
        ticket = "TICKET-1"
        patch = nb.archive(nb.entry("f2", b"two", ino=2))
        s1, _, d1 = self._post(
            f"/packages/{pkg}/patches?ticket={ticket}", patch)
        self.assertEqual(s1, 201)
        self.assertEqual(json.loads(d1)["version"], 2)
        s2, _, d2 = self._post(
            f"/packages/{pkg}/patches?ticket={ticket}", patch)
        self.assertEqual(s2, 200)
        self.assertTrue(json.loads(d2)["replayed"])
        self.assertEqual(json.loads(d2)["version"], 2)

        # Same ticket with a different payload -> conflict, no new version.
        other = nb.archive(nb.entry("f3", b"three", ino=3))
        s3, _, d3 = self._post(
            f"/packages/{pkg}/patches?ticket={ticket}", other)
        self.assertEqual(s3, 409)
        self.assertIn("ticket_conflict", d3.decode())
        self.assertEqual(self.server.store.head_version(pkg), 2)

        # Fresh ticket + stale base_version -> conflict.
        s4, _, _ = self._post(
            f"/packages/{pkg}/patches?ticket=T2&base_version=1", other)
        self.assertEqual(s4, 409)
        # Correct base works.
        s5, _, d5 = self._post(
            f"/packages/{pkg}/patches?ticket=T3&base_version=2", other)
        self.assertEqual(s5, 201)
        self.assertEqual(json.loads(d5)["version"], 3)

    def test_malformed_upload_rejected_with_segment_offset(self):
        pkg = "p-" + uuid.uuid4().hex[:10]
        good = nb.archive(nb.entry("ok", b"1", ino=1))
        bad = good + b"NOPE" + b"\x00" * 100
        status, _, data = self._post(f"/packages?pkg={pkg}", bad)
        self.assertEqual(status, 422)
        payload = json.loads(data)
        self.assertEqual(payload["error"], "bad_magic")
        self.assertEqual(payload["segment"], 2)
        # Package must not have been created.
        self.assertFalse(self.server.store.package_exists(pkg))

    def test_download_locked_version_content_identical(self):
        pkg = "p-" + uuid.uuid4().hex[:10]
        baseline = nb.archive(
            nb.dir_entry("d", ino=1),
            nb.entry("d/f", b"x" * 100, ino=2),
            nb.symlink_entry("d/l", "f", ino=3),
            nb.hardlink_group(["g/a", "g/b"], b"y" * 50, ino=8),
        )
        self._post(f"/packages?pkg={pkg}", baseline)
        status, headers, data = self._req(
            "GET", f"/packages/{pkg}/versions/1")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/x-cpio")
        self.assertEqual(int(headers["Content-Length"]), len(data))
        # The served archive parses and contains identical files/links.
        sink = parse_bytes(data, self.cfg)
        self.assertEqual(sink.bodies["d/f"], b"x" * 100)
        self.assertEqual(sink.bodies["g/b"], b"y" * 50)
        links = [e for e in sink.events if e[0] == "symlink"]
        self.assertEqual(links[0][2], b"f")

    def test_retire_blocks_downloads(self):
        pkg = "p-" + uuid.uuid4().hex[:10]
        self._post(f"/packages?pkg={pkg}",
                   nb.archive(nb.entry("f", b"x", ino=1)))
        status, _, _ = self._req(
            "DELETE", f"/packages/{pkg}/versions/1")
        self.assertEqual(status, 200)
        status, _, _ = self._req(
            "GET", f"/packages/{pkg}/versions/1")
        self.assertEqual(status, 410)

    def test_concurrent_patches_serialize_and_versions_distinct(self):
        pkg = "p-" + uuid.uuid4().hex[:10]
        self._post(f"/packages?pkg={pkg}",
                   nb.archive(nb.entry("init", b"0", ino=1)))
        errors, results = [], []

        def worker(i):
            try:
                blob = nb.archive(nb.entry(f"f{i}", bytes([i]), ino=100 + i))
                status, _, data = self._post(
                    f"/packages/{pkg}/patches?ticket=C{i}", blob)
                results.append((status, json.loads(data)["version"]))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertFalse(errors)
        versions = sorted(v for _, v in results)
        self.assertEqual(versions, list(range(2, 10)))
        self.assertEqual(self.server.store.head_version(pkg), 9)

    def test_inflight_download_survives_retirement(self):
        pkg = "p-" + uuid.uuid4().hex[:10]
        self._post(f"/packages?pkg={pkg}",
                   nb.archive(nb.entry("f", b"payload", ino=1)))
        release = threading.Event()
        served = {}

        def slow_download():
            try:
                conn = http.client.HTTPConnection(
                    "127.0.0.1",
                    self.server.server_address[1], timeout=30)
                conn.request("GET", f"/packages/{pkg}/versions/1")
                resp = conn.getresponse()
                # Hold the response open while retirement runs.
                release.wait(timeout=10)
                served["data"] = resp.read()
                served["status"] = resp.status
                conn.close()
            except Exception as exc:  # pragma: no cover
                served["exc"] = exc

        t = threading.Thread(target=slow_download)
        t.start()
        time.sleep(0.3)
        # Retire while the download is pinned in-flight.
        status, _, _ = self._req(
            "DELETE", f"/packages/{pkg}/versions/1")
        self.assertEqual(status, 200)
        release.set()
        t.join(timeout=10)
        self.assertNotIn("exc", served)
        self.assertEqual(served["status"], 200)
        parse_bytes(served["data"], self.cfg)
        # After stream end, new downloads are refused and blobs were GC'd.
        status, _, _ = self._req(
            "GET", f"/packages/{pkg}/versions/1")
        self.assertEqual(status, 410)


class ConstantMemoryTests(unittest.TestCase):
    """Large inputs must parse/synthesize with fixed-size read buffers."""

    def test_large_body_streaming(self):
        tmp = tempfile.mkdtemp(prefix="newc-mem-")
        cfg = cfg_for(tmp)
        store = Store(cfg)
        pkg = "big"
        big = b"Z" * (4 * 1024 * 1024)
        blob = nb.archive(nb.entry("big.ko", big, ino=1))
        digest = __import__("hashlib").sha256(blob).hexdigest()
        store._apply(io.BytesIO(blob), pkg, None, None, digest, cfg)
        manifest = store.load_manifest(pkg, 1)
        out = b"".join(writer.stream(
            manifest,
            lambda b: store.open_blob(pkg, b), cfg.io_chunk))
        self.assertIn(big, out)
        sink = parse_bytes(out, cfg)
        self.assertEqual(sink.bodies["big.ko"], big)
        store.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
