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
        with self.store.open_object(next(iter(blob_ids))) as f:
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
        with self.store.open_object(old_group[0]["blob_id"]) as f:
            self.assertEqual(f.read(), b"shared")
        with self.store.open_object(manifest["lib/z"]["blob_id"]) as f:
            self.assertEqual(f.read(), b"brand-new")

    def test_synthesize_is_parseable_single_segment(self):
        v1 = self._baseline()
        manifest = self.store.load_manifest(self.pkg, v1)
        out = b"".join(writer.stream(
            manifest,
            lambda blob_id: self.store.open_object(blob_id), 4096))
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
            lambda blob_id: self.store.open_object(blob_id), 4096))
        self.assertEqual(out, out2)
        self.assertEqual(writer.measure(
            manifest,
            lambda b: self.store.object_size(b)), len(out))

    def test_rejected_patch_leaves_original_untouched(self):
        v1 = self._baseline()
        before = self.store.load_manifest(self.pkg, v1)
        objects_before = sorted(os.listdir(self.store.objects_root))
        bad = nb.archive(nb.entry("ok", b"1", ino=1)) + b"GARBAGE"
        with self.assertRaises(RejectError):
            self._apply(bad, base=v1)
        after = self.store.load_manifest(self.pkg, v1)
        self.assertEqual(before, after)
        self.assertEqual(self.store.head_version(self.pkg), 1)
        # Orphan objects from the failed order must not linger, and no
        # in-flight pins may leak.
        self.assertEqual(sorted(os.listdir(self.store.objects_root)),
                         objects_before)
        self.assertEqual(self.store._obj_pending, {})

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
            self.store.object_path(old_a_blob)))
        self.store.retire(self.pkg, v1)
        # Unreferenced object gone, shared hardlink object still on disk.
        self.assertFalse(os.path.exists(
            self.store.object_path(old_a_blob)))
        self.assertTrue(os.path.exists(
            self.store.object_path(keep_blob)))
        # And v2 still synthesizes correctly.
        out = b"".join(writer.stream(
            self.store.load_manifest(self.pkg, v2),
            lambda b: self.store.open_object(b), 4096))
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
            lambda blob_id: store2.open_object(blob_id), 4096))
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
            lambda b: store.open_object(b), cfg.io_chunk))
        self.assertIn(big, out)
        sink = parse_bytes(out, cfg)
        self.assertEqual(sink.bodies["big.ko"], big)
        store.close()
        shutil.rmtree(tmp, ignore_errors=True)


def _sha(b):
    return __import__("hashlib").sha256(b).hexdigest()


class BatchApiTests(unittest.TestCase):
    """POST /batch-patches and GET /storage end-to-end behaviour."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="newc-batch-")
        cls.cfg = cfg_for(
            cls.tmp, port=0,
            max_upload_bytes=1 << 20,
            max_decompressed_per_segment=64 * 1024)
        cls.server = Server(cls.cfg)
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, kwargs={"poll_interval": 0.1},
            daemon=True)
        cls.thread.start()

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

    def _mk_pkg(self, *entries):
        pkg = "p-" + uuid.uuid4().hex[:10]
        status, _, data = self._post(f"/packages?pkg={pkg}",
                                     nb.archive(*entries))
        self.assertEqual(status, 201, data)
        return pkg

    def _batch(self, ticket, targets, blob):
        return self._post(f"/batch-patches?ticket={ticket}&targets={targets}",
                          blob)

    def _download(self, pkg, version):
        status, _, data = self._req("GET", f"/packages/{pkg}/versions/{version}")
        self.assertEqual(status, 200)
        return data

    # ---- happy path ------------------------------------------------------
    def test_batch_applies_to_all_targets_and_dedups_objects(self):
        shared = b"generic-netdrv-" + b"D" * 2000
        pa = self._mk_pkg(nb.dir_entry("lib", ino=1),
                          nb.entry("lib/a.ko", b"a-old", ino=2),
                          nb.hardlink_group(["lib/x", "lib/y"], b"XY", ino=9))
        pb = self._mk_pkg(nb.entry("etc/conf", b"cfg", ino=1))
        pc = self._mk_pkg(nb.entry("z", b"z", ino=1))
        patch = nb.archive(
            nb.entry("drv/gdrv.ko", shared, ino=50),
            nb.hardlink_group(["lib/h1", "lib/h2"], b"HLBODY", ino=51),
        )
        status, _, data = self._batch("BT-1", f"{pa},{pb},{pc}", patch)
        self.assertEqual(status, 201, data)
        payload = json.loads(data)
        self.assertFalse(payload["replayed"])
        results = {r["package"]: r for r in payload["results"]}
        self.assertEqual({pa: 2, pb: 2, pc: 2},
                         {p: r["version"] for p, r in results.items()})
        for pkg in (pa, pb, pc):
            self.assertEqual(self.server.store.head_version(pkg), 2)
            sink = parse_bytes(self._download(pkg, 2), self.cfg)
            self.assertEqual(sink.bodies["drv/gdrv.ko"], shared)
            self.assertEqual(sink.bodies["lib/h2"], b"HLBODY")
        # Per-package fidelity: pa kept its own files and hardlink group.
        sink = parse_bytes(self._download(pa, 2), self.cfg)
        self.assertEqual(sink.bodies["lib/a.ko"], b"a-old")
        self.assertEqual(sink.bodies["lib/y"], b"XY")
        self.assertNotIn("lib/x", sink.bodies)
        # The shared driver body exists exactly once on the volume.
        digest = _sha(shared)
        self.assertTrue(os.path.exists(self.server.store.object_path(digest)))
        matches = [d for d in os.listdir(self.server.store.objects_root)
                   if d == digest]
        self.assertEqual(len(matches), 1)

    def test_batch_with_explicit_base_versions(self):
        pa = self._mk_pkg(nb.entry("f", b"1", ino=1))
        pb = self._mk_pkg(nb.entry("g", b"2", ino=1))
        patch = nb.archive(nb.entry("n", b"new", ino=3))
        status, _, data = self._batch("BT-2", f"{pa}:1,{pb}:1", patch)
        self.assertEqual(status, 201, data)
        results = {r["package"]: r for r in json.loads(data)["results"]}
        self.assertEqual(results[pa]["base_version"], 1)
        self.assertEqual(results[pa]["version"], 2)
        self.assertEqual(results[pb]["version"], 2)

    # ---- idempotency -----------------------------------------------------
    def test_batch_replay_returns_original_versions(self):
        pa = self._mk_pkg(nb.entry("f", b"1", ino=1))
        pb = self._mk_pkg(nb.entry("g", b"2", ino=1))
        patch = nb.archive(nb.entry("n", b"new", ino=3))
        s1, _, d1 = self._batch("BT-3", f"{pa},{pb}", patch)
        self.assertEqual(s1, 201)
        first = json.loads(d1)["results"]
        # Identical resubmission: original versions, no new versions.
        s2, _, d2 = self._batch("BT-3", f"{pa},{pb}", patch)
        self.assertEqual(s2, 200)
        second = json.loads(d2)
        self.assertTrue(second["replayed"])
        self.assertEqual(first, second["results"])
        self.assertEqual(self.server.store.head_version(pa), 2)
        self.assertEqual(self.server.store.head_version(pb), 2)
        # Heads moved by other orders in between: replay still returns the
        # original per-package versions.
        more = nb.archive(nb.entry("m", b"m", ino=4))
        s3, _, _ = self._post(f"/packages/{pa}/patches?ticket=BT-3-extra",
                              more)
        self.assertEqual(s3, 201)
        s4, _, d4 = self._batch("BT-3", f"{pa},{pb}", patch)
        self.assertEqual(s4, 200)
        self.assertEqual(json.loads(d4)["results"], first)
        self.assertEqual(self.server.store.head_version(pa), 3)

    def test_batch_replay_after_retirement_and_per_package_fidelity(self):
        # Same patch, different bases: whiteout deletes pa's hardlink
        # carrier and is a harmless no-op on pb.
        pa = self._mk_pkg(nb.hardlink_group(["lib/x", "lib/y", "lib/z"],
                                            b"shared", ino=9))
        pb = self._mk_pkg(nb.entry("other", b"o", ino=1))
        patch = nb.archive(nb.whiteout_entry("lib/z", ino=30),
                           nb.entry("new", b"n", ino=31))
        s1, _, d1 = self._batch("BT-5R", f"{pa},{pb}", patch)
        self.assertEqual(s1, 201, d1)
        # pa: carrier deleted, survivors keep the body with a new carrier.
        sink = parse_bytes(self._download(pa, 2), self.cfg)
        self.assertEqual(sink.bodies["lib/y"], b"shared")
        self.assertNotIn("lib/z", sink.bodies)
        # pb: whiteout was a no-op; only the new file appears.
        sink = parse_bytes(self._download(pb, 2), self.cfg)
        self.assertEqual(sink.bodies["new"], b"n")
        self.assertEqual(sink.bodies["other"], b"o")
        # Retire pa entirely, then replay the original order: the recorded
        # versions come back instead of an error.
        status, _, _ = self._req("DELETE", f"/packages/{pa}")
        self.assertEqual(status, 200)
        s2, _, d2 = self._batch("BT-5R", f"{pa},{pb}", patch)
        self.assertEqual(s2, 200)
        self.assertTrue(json.loads(d2)["replayed"])
        self.assertEqual(json.loads(d2)["results"],
                         json.loads(d1)["results"])

    def test_batch_ticket_conflict_on_changed_params_or_body(self):
        pa = self._mk_pkg(nb.entry("f", b"1", ino=1))
        pb = self._mk_pkg(nb.entry("g", b"2", ino=1))
        patch = nb.archive(nb.entry("n", b"new", ino=3))
        s1, _, _ = self._batch("BT-4", f"{pa},{pb}", patch)
        self.assertEqual(s1, 201)
        # Changed body.
        other = nb.archive(nb.entry("n", b"other", ino=3))
        s2, _, d2 = self._batch("BT-4", f"{pa},{pb}", other)
        self.assertEqual(s2, 409)
        self.assertIn("ticket_conflict", d2.decode())
        # Changed target set.
        s3, _, _ = self._batch("BT-4", f"{pa}", patch)
        self.assertEqual(s3, 409)
        # Changed base parameters.
        s4, _, _ = self._batch("BT-4", f"{pa}:1,{pb}:1", patch)
        self.assertEqual(s4, 409)
        # Nothing moved.
        self.assertEqual(self.server.store.head_version(pa), 2)
        self.assertEqual(self.server.store.head_version(pb), 2)

    # ---- whole-order rejection -------------------------------------------
    def test_batch_target_list_validation(self):
        pa = self._mk_pkg(nb.entry("f", b"1", ino=1))
        patch = nb.archive(nb.entry("n", b"x", ino=2))
        for path, reason in (
            ("/batch-patches?ticket=X1", "missing_targets"),
            ("/batch-patches?ticket=X2&targets=", "missing_targets"),
            ("/batch-patches?ticket=X3&targets=%s,,%s" % (pa, pa),
             "empty_target"),
            ("/batch-patches?ticket=X4&targets=%s,%s" % (pa, pa),
             "duplicate_target"),
            ("/batch-patches?ticket=X5&targets=%s:abc" % pa, "bad_target"),
            ("/batch-patches?ticket=X6&targets=%s:0" % pa, "bad_target"),
        ):
            status, _, data = self._post(path, patch)
            self.assertEqual(status, 400, (path, data))
            self.assertEqual(json.loads(data)["error"], reason, (path, data))
        # Missing ticket.
        status, _, data = self._post(f"/batch-patches?targets={pa}", patch)
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(data)["error"], "missing_ticket")
        self.assertEqual(self.server.store.head_version(pa), 1)

    def test_batch_missing_or_retired_package_rejected_atomically(self):
        pa = self._mk_pkg(nb.entry("f", b"1", ino=1))
        pr = self._mk_pkg(nb.entry("g", b"2", ino=1))
        patch = nb.archive(nb.entry("n", b"x", ino=2))
        # Missing package.
        status, _, data = self._batch("BT-5", f"{pa},no-such-pkg", patch)
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(data)["error"], "unknown_package")
        # Retire pr, then target it.
        status, _, _ = self._req("DELETE", f"/packages/{pr}")
        self.assertEqual(status, 200)
        status, _, data = self._batch("BT-6", f"{pa},{pr}", patch)
        self.assertEqual(status, 410)
        self.assertEqual(json.loads(data)["error"], "package_retired")
        # The whole order was refused: pa never moved.
        self.assertEqual(self.server.store.head_version(pa), 1)

    def test_batch_base_mismatch_rejected_atomically(self):
        pa = self._mk_pkg(nb.entry("f", b"1", ino=1))
        pb = self._mk_pkg(nb.entry("g", b"2", ino=1))
        patch = nb.archive(nb.entry("n", b"x", ino=2))
        status, _, data = self._batch("BT-7", f"{pa}:1,{pb}:9", patch)
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(data)["error"], "base_version_conflict")
        self.assertEqual(self.server.store.head_version(pa), 1)
        self.assertEqual(self.server.store.head_version(pb), 1)

    def test_batch_malformed_stream_rejected_atomically(self):
        pa = self._mk_pkg(nb.entry("f", b"1", ino=1))
        pb = self._mk_pkg(nb.entry("g", b"2", ino=1))
        objects_before = sorted(os.listdir(self.server.store.objects_root))
        bad = nb.archive(nb.entry("ok", b"1", ino=1)) + b"GARBAGE"
        status, _, data = self._batch("BT-8", f"{pa},{pb}", bad)
        self.assertEqual(status, 422)
        payload = json.loads(data)
        self.assertEqual(payload["error"], "bad_magic")
        self.assertEqual(payload["segment"], 2)
        self.assertIsInstance(payload["offset"], int)
        self.assertEqual(self.server.store.head_version(pa), 1)
        self.assertEqual(self.server.store.head_version(pb), 1)
        self.assertEqual(sorted(os.listdir(self.server.store.objects_root)),
                         objects_before)

    # ---- storage accounting ----------------------------------------------
    def test_storage_endpoint_reports_dedup_and_zero_temp(self):
        shared = b"shared-body-" + b"S" * 1500
        pa = self._mk_pkg(nb.entry("only-a", b"A" * 10, ino=1))
        pb = self._mk_pkg(nb.entry("only-b", b"B" * 20, ino=1))
        patch = nb.archive(nb.entry("drv.ko", shared, ino=5))
        status, _, _ = self._batch("BT-9", f"{pa},{pb}", patch)
        self.assertEqual(status, 201)
        status, _, data = self._req("GET", "/storage")
        self.assertEqual(status, 200)
        stats = json.loads(data)
        store = self.server.store
        # Ground truth from the filesystem.
        files = [f for f in os.listdir(store.objects_root)]
        self.assertEqual(stats["objects"], len(files))
        self.assertEqual(stats["physical_bytes"],
                         sum(os.path.getsize(store.object_path(f))
                             for f in files))
        # The shared body is stored once physically but referenced by both
        # packages' versions, so logical bytes exceed physical bytes.
        self.assertGreaterEqual(stats["logical_bytes"],
                                stats["physical_bytes"])
        shared_digest = _sha(shared)
        logical_shared = sum(
            1 for pkg in (pa, pb)
            for e in store.load_manifest(pkg, 2)
            if e["type"] == "regular" and e["blob_id"] == shared_digest)
        self.assertEqual(logical_shared, 2)
        # Cross-check logical bytes independently: sum over every active
        # version of its unique referenced object sizes.
        rows = store._db.execute(
            "SELECT pkg_id, version FROM versions WHERE status='active'"
        ).fetchall()
        expected_logical = 0
        for row in rows:
            manifest = store.load_manifest(row["pkg_id"], row["version"])
            expected_logical += sum(
                store.object_size(d) for d in {
                    e["blob_id"] for e in manifest
                    if e["type"] == "regular"})
        self.assertEqual(stats["logical_bytes"], expected_logical)
        self.assertEqual(stats["temp_bytes"], 0)

    # ---- interleaved concurrency -----------------------------------------
    def test_interleaved_batch_single_and_slow_downloads(self):
        pa = self._mk_pkg(nb.entry("a0", b"0", ino=1))
        pb = self._mk_pkg(nb.entry("b0", b"0", ino=1))
        pc = self._mk_pkg(nb.entry("c0", b"0", ino=1))
        errors, done = [], []
        stop = threading.Event()

        def run(name, fn):
            def w():
                try:
                    fn()
                    done.append(name)
                except Exception as exc:  # pragma: no cover
                    errors.append((name, exc))
            return threading.Thread(target=w, daemon=True)

        def batch(ticket, targets, marker, ino):
            blob = nb.archive(nb.entry(f"m{marker}", marker.encode(), ino=ino))
            status, _, data = self._batch(ticket, targets, blob)
            assert status == 201, (ticket, status, data)

        def single(ticket, pkg, marker, ino):
            blob = nb.archive(nb.entry(f"s{marker}", marker.encode(), ino=ino))
            status, _, data = self._post(
                f"/packages/{pkg}/patches?ticket={ticket}", blob)
            assert status == 201, (ticket, status, data)

        downloads = []

        def slow_downloads():
            while not stop.is_set():
                conn = http.client.HTTPConnection(
                    "127.0.0.1", self.server.server_address[1], timeout=30)
                conn.request("GET", f"/packages/{pa}/versions/latest")
                resp = conn.getresponse()
                buf = b""
                while True:
                    chunk = resp.read(17)
                    if not chunk:
                        break
                    buf += chunk
                    time.sleep(0.002)
                conn.close()
                if resp.status == 200:
                    downloads.append(buf)

        threads = [
            run("B1", lambda: batch("CB1", f"{pa},{pb}", "b1", 10)),
            run("B2", lambda: batch("CB2", f"{pb},{pc}", "b2", 11)),
            run("B3", lambda: batch("CB3", f"{pa},{pc}", "b3", 12)),
            run("B4", lambda: batch("CB4", f"{pa},{pb},{pc}", "b4", 13)),
            run("S1", lambda: single("CS1", pa, "s1", 20)),
            run("S2", lambda: single("CS2", pa, "s2", 21)),
            run("S3", lambda: single("CS3", pb, "s3", 22)),
            run("DL", slow_downloads),
        ]
        for t in threads:
            t.start()
        deadline = time.time() + 60
        for t in threads[:-1]:
            t.join(timeout=max(0.1, deadline - time.time()))
        stop.set()
        threads[-1].join(timeout=30)
        self.assertFalse(errors, errors)
        self.assertEqual(sorted(done),
                         sorted(["B1", "B2", "B3", "B4", "S1", "S2", "S3",
                                 "DL"]))
        # pa: baseline + B1/B3/B4 + S1/S2 = 6; pb: baseline + B1/B2/B4 + S3
        # = 5; pc: baseline + B2/B3/B4 = 4.
        self.assertEqual(self.server.store.head_version(pa), 6)
        self.assertEqual(self.server.store.head_version(pb), 5)
        self.assertEqual(self.server.store.head_version(pc), 4)
        # Versions are contiguous per package: no order was lost or mixed.
        for pkg, head in ((pa, 6), (pb, 5), (pc, 4)):
            versions = [r["version"] for r in self.server.store.list_versions(pkg)]
            self.assertEqual(versions, list(range(1, head + 1)))
        # Every in-flight download produced a parseable archive.
        self.assertTrue(downloads)
        for blob in downloads:
            parse_bytes(blob, self.cfg)


class RecoveryTests(unittest.TestCase):
    """Crash leftovers must converge to all-or-nothing across restarts."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="newc-recovery-")
        self.cfg = cfg_for(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)

    def test_orphan_leftovers_swept_and_committed_versions_intact(self):
        store = Store(self.cfg)
        pkg = "pkg"
        baseline = nb.archive(nb.dir_entry("lib", ino=1),
                              nb.entry("lib/a.ko", b"driver-a", ino=2))
        patch = nb.archive(nb.entry("lib/b.ko", b"driver-b", ino=3))
        store._apply(io.BytesIO(baseline), pkg, None, "t0", _sha(baseline),
                     self.cfg)
        store._apply(io.BytesIO(patch), pkg, 1, "t1", _sha(patch), self.cfg)
        self.assertEqual(store.head_version(pkg), 2)
        # Simulate a batch order killed mid-commit:
        #   - a fully renamed manifest that never reached the DB
        shutil.copy(store.manifest_path(pkg, 2), store.manifest_path(pkg, 3))
        #   - a half-written manifest temp file
        self._write(store.manifest_path(pkg, 4) + ".tmp", b'[{"path":')
        #   - an adopted object whose order never committed
        orphan_digest = "f" * 64
        self._write(store.object_path(orphan_digest), b"orphan-body")
        #   - spool/tmp residue
        self._write(store.spool_path("upload-dead.bin"), b"partial")
        self._write(store.tmp_path("body-dead"), b"partial")
        #   - a package directory whose create never committed
        self._write(os.path.join(store.pkg_dir("ghost"), "manifests",
                                 "v1.json"), b"[]")
        store.close()

        # Restart #1: every leftover is swept, committed versions intact.
        store = Store(self.cfg)
        self.assertFalse(os.path.exists(store.manifest_path(pkg, 3)))
        self.assertFalse(os.path.exists(store.manifest_path(pkg, 4) + ".tmp"))
        self.assertFalse(os.path.exists(store.object_path(orphan_digest)))
        self.assertEqual(os.listdir(store.spool_root), [])
        self.assertEqual(os.listdir(store.tmp_root), [])
        self.assertFalse(os.path.exists(store.pkg_dir("ghost")))
        self.assertEqual(store.head_version(pkg), 2)
        for v in (1, 2):
            out = b"".join(writer.stream(
                store.load_manifest(pkg, v),
                lambda b: store.open_object(b), self.cfg.io_chunk))
            parse_bytes(out, self.cfg)
        stats = store.storage_stats()
        self.assertEqual(stats["temp_bytes"], 0)
        store.close()

        # Restart #2: recovery is idempotent, state still consistent.
        store = Store(self.cfg)
        self.assertEqual(store.head_version(pkg), 2)
        out = b"".join(writer.stream(
            store.load_manifest(pkg, 2),
            lambda b: store.open_object(b), self.cfg.io_chunk))
        sink = parse_bytes(out, self.cfg)
        self.assertEqual(sink.bodies["lib/b.ko"], b"driver-b")
        store.close()

    def test_batch_ticket_replay_survives_restart(self):
        store = Store(self.cfg)
        pa, pb = "pa", "pb"
        base_a = nb.archive(nb.entry("a", b"1", ino=1))
        base_b = nb.archive(nb.entry("b", b"2", ino=1))
        store._apply(io.BytesIO(base_a), pa, None, "ta", _sha(base_a), self.cfg)
        store._apply(io.BytesIO(base_b), pb, None, "tb", _sha(base_b), self.cfg)
        patch = nb.archive(nb.entry("n", b"new", ino=5))
        results, replayed = store.submit_batch(
            [(pa, None), (pb, None)], io.BytesIO(patch), "BT-R",
            _sha(patch), self.cfg)
        self.assertFalse(replayed)
        self.assertEqual([r["version"] for r in results], [2, 2])
        store.close()
        # After a restart the same order replays from the recorded ticket.
        store = Store(self.cfg)
        again, replayed = store.submit_batch(
            [(pa, None), (pb, None)], io.BytesIO(patch), "BT-R",
            _sha(patch), self.cfg)
        self.assertTrue(replayed)
        self.assertEqual(again, results)
        self.assertEqual(store.head_version(pa), 2)
        self.assertEqual(store.head_version(pb), 2)
        # Same ticket with changed content conflicts after restart too.
        other = nb.archive(nb.entry("n", b"other", ino=5))
        with self.assertRaises(Exception) as cm:
            store.submit_batch([(pa, None), (pb, None)], io.BytesIO(other),
                               "BT-R", _sha(other), self.cfg)
        self.assertEqual(cm.exception.reason, "ticket_conflict")
        store.close()

    def test_legacy_volume_layout_migrates(self):
        import sqlite3
        store = Store(self.cfg)
        body1, body2 = b"legacy-body-1", b"shared-legacy-body"
        base_a = nb.archive(nb.entry("f1", body1, ino=1),
                            nb.entry("f2", body2, ino=2))
        base_b = nb.archive(nb.entry("g1", body2, ino=1))
        store._apply(io.BytesIO(base_a), "pa", None, "ta", _sha(base_a),
                     self.cfg)
        store._apply(io.BytesIO(base_b), "pb", None, "tb", _sha(base_b),
                     self.cfg)
        dig1, dig2 = _sha(body1), _sha(body2)
        store.close()
        # Hand-convert to the legacy layout: per-package blobs directories
        # (shared body duplicated per package) plus a blobs table, and no
        # global objects directory.
        for pkg, digests in (("pa", (dig1, dig2)), ("pb", (dig2,))):
            old_dir = os.path.join(self.cfg.data_dir, "packages", pkg, "blobs")
            os.makedirs(old_dir, exist_ok=True)
            for d in digests:
                shutil.copy(os.path.join(self.cfg.data_dir, "objects", d),
                            os.path.join(old_dir, d))
        shutil.rmtree(os.path.join(self.cfg.data_dir, "objects"))
        conn = sqlite3.connect(os.path.join(self.cfg.data_dir, "meta.sqlite"))
        conn.execute(
            "CREATE TABLE blobs(pkg_id TEXT NOT NULL, blob_id TEXT NOT NULL,"
            " size INTEGER NOT NULL, refcount INTEGER NOT NULL DEFAULT 0,"
            " PRIMARY KEY(pkg_id, blob_id))")
        conn.executemany(
            "INSERT INTO blobs VALUES(?,?,?,1)",
            [("pa", dig1, len(body1)), ("pa", dig2, len(body2)),
             ("pb", dig2, len(body2))])
        conn.commit()
        conn.close()
        # Reopen: files migrate to the global store, table is dropped.
        store = Store(self.cfg)
        self.assertTrue(os.path.exists(store.object_path(dig1)))
        self.assertTrue(os.path.exists(store.object_path(dig2)))
        self.assertFalse(os.path.exists(
            os.path.join(self.cfg.data_dir, "packages", "pa", "blobs")))
        self.assertFalse(os.path.exists(
            os.path.join(self.cfg.data_dir, "packages", "pb", "blobs")))
        row = store._db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
            " AND name='blobs'").fetchone()
        self.assertIsNone(row)
        # Old versions download intact after migration.
        out = b"".join(writer.stream(
            store.load_manifest("pa", 1),
            lambda b: store.open_object(b), self.cfg.io_chunk))
        sink = parse_bytes(out, self.cfg)
        self.assertEqual(sink.bodies["f1"], body1)
        self.assertEqual(sink.bodies["f2"], body2)
        # Patching works on the migrated volume and keeps sharing the body.
        patch = nb.archive(nb.entry("f3", b"new", ino=9))
        v2 = store._apply(io.BytesIO(patch), "pa", 1, "tp", _sha(patch),
                          self.cfg)
        self.assertEqual(v2, 2)
        # Retiring pa frees its private body but keeps the shared one.
        store.retire("pa")
        self.assertFalse(os.path.exists(store.object_path(dig1)))
        self.assertTrue(os.path.exists(store.object_path(dig2)))
        store.close()


if __name__ == "__main__":
    unittest.main()
