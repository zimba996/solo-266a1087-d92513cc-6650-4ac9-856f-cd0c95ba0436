"""HTTP API implemented on top of the threaded stdlib server."""

import hashlib
import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import writer
from .config import Config
from .errors import ApiError, RejectError
from .store import Store, validate_pkg_id

_SPOOL_LOCK = threading.Lock()
_SPOOL_SEQ = 0


def _next_spool_name():
    global _SPOOL_SEQ
    with _SPOOL_LOCK:
        _SPOOL_SEQ += 1
        return f"upload-{os.getpid()}-{_SPOOL_SEQ}-{uuid.uuid4().hex}.bin"


class Handler(BaseHTTPRequestHandler):
    server_version = "newc-patchd/1.0"
    protocol_version = "HTTP/1.1"

    # Quiet default logging; structured access line is emitted below.
    def log_message(self, fmt, *args):
        pass

    # ---- helpers ---------------------------------------------------------
    @property
    def store(self) -> Store:
        return self.server.store

    @property
    def cfg(self) -> Config:
        return self.server.cfg

    def _json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, err):
        self._json(err.status, err.to_dict())

    def _reject(self, err):
        self._json(422, err.to_dict())

    def _read_spool(self):
        """Stream the request body into a spool file with a hard size cap."""
        length = self.headers.get("Content-Length")
        if length is None:
            raise ApiError(411, "length_required",
                           "Content-Length header is mandatory")
        try:
            length = int(length)
        except ValueError:
            raise ApiError(400, "bad_content_length")
        if length < 0:
            raise ApiError(400, "bad_content_length")
        if length > self.cfg.max_upload_bytes:
            raise ApiError(413, "payload_too_large",
                           f"limit {self.cfg.max_upload_bytes} bytes")
        name = _next_spool_name()
        path = self.store.spool_path(name)
        self.spool_path = path
        digest = hashlib.sha256()
        remaining = length
        with open(path, "wb") as out:
            while remaining:
                chunk = self.rfile.read(min(self.cfg.io_chunk, remaining))
                if not chunk:
                    raise RejectError("truncated_upload", None,
                                      length - remaining,
                                      "client closed before declared length")
                digest.update(chunk)
                out.write(chunk)
                remaining -= len(chunk)
        return path, digest.hexdigest(), length

    def _open_spool(self, path):
        f = open(path, "rb")
        return f

    # ---- routing ---------------------------------------------------------
    def do_HEAD(self):
        try:
            self._route(send_body=False)
        except ApiError as err:
            self._error(err)
        except RejectError as err:
            self._reject(err)
        except Exception:
            self.server.log_exception()
            self._error(ApiError(500, "internal_error"))

    def do_GET(self):
        try:
            self._route(send_body=True)
        except ApiError as err:
            self._error(err)
        except RejectError as err:
            self._reject(err)
        except Exception:
            self.server.log_exception()
            self._error(ApiError(500, "internal_error"))

    def do_POST(self):
        self._mutating()

    def do_DELETE(self):
        self._mutating()

    def _mutating(self):
        self.spool_path = None
        try:
            self._route(send_body=True)
        except ApiError as err:
            self._error(err)
        except RejectError as err:
            self._reject(err)
        except Exception:
            self.server.log_exception()
            self._error(ApiError(500, "internal_error"))
        finally:
            if self.spool_path and os.path.exists(self.spool_path):
                try:
                    os.unlink(self.spool_path)
                except OSError:
                    pass

    def _route(self, send_body, spool_holder=None):
        parsed = urlparse(self.path)
        parts = [p for p in parsed.path.split("/") if p]
        query = {}
        if parsed.query:
            for kv in parsed.query.split("&"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    query[k] = v

        if parts == ["health"]:
            return self._json(200, {"status": "ok"})
        if parts == ["storage"] and self.command == "GET":
            return self._json(200, self.store.storage_stats())
        if parts == ["batch-patches"] and self.command == "POST":
            return self._batch_patch(query)
        if parts == ["packages"] and self.command == "GET":
            return self._json(200, {"packages": self.store.list_packages()})

        if parts == ["packages"] and self.command == "POST":
            return self._create_package(query)
        if len(parts) == 2 and parts[0] == "packages" and self.command == "GET":
            return self._package_info(parts[1])
        if len(parts) == 2 and parts[0] == "packages" and self.command == "DELETE":
            self.store.retire(parts[1])
            return self._json(200, {"package": parts[1], "retired": True})
        if (len(parts) == 3 and parts[0] == "packages"
                and parts[2] == "patches" and self.command == "POST"):
            return self._submit_patch(parts[1], query)
        if (len(parts) == 4 and parts[0] == "packages"
                and parts[2] == "versions" and self.command == "DELETE"):
            version = self._parse_version(parts[3])
            self.store.retire(parts[1], version)
            return self._json(200, {"package": parts[1],
                                    "version": version, "retired": True})
        if (len(parts) == 4 and parts[0] == "packages"
                and parts[2] == "versions" and self.command == "GET"):
            return self._download(parts[1], parts[3], send_body)
        raise ApiError(404, "unknown_route", parsed.path)

    @staticmethod
    def _parse_version(raw):
        if not raw.isdigit():
            raise ApiError(400, "bad_version", raw)
        value = int(raw)
        if value < 1:
            raise ApiError(400, "bad_version", raw)
        return value

    def _ticket(self, query):
        ticket = query.get("ticket") or self.headers.get("Idempotency-Key")
        if ticket is not None and not ticket.strip():
            raise ApiError(400, "bad_ticket")
        return ticket

    def _base_version(self, query):
        raw = query.get("base_version")
        if raw is None:
            return None
        if not raw.isdigit():
            raise ApiError(400, "bad_base_version", raw)
        return int(raw)

    def _targets(self, query):
        """Parse ?targets=pkg[:base][,pkg[:base]...] for batch orders."""
        raw = query.get("targets")
        if raw is None or not raw.strip():
            raise ApiError(
                400, "missing_targets",
                "use ?targets=<pkg>[:<base_version>][,<pkg>[:<base_version>]...]"
            )
        targets = []
        seen = set()
        for item in raw.split(","):
            item = item.strip()
            if not item:
                raise ApiError(400, "empty_target",
                               "targets contains an empty element")
            pkg, sep, base_raw = item.partition(":")
            validate_pkg_id(pkg)
            base = None
            if sep:
                if not base_raw.isdigit() or int(base_raw) < 1:
                    raise ApiError(400, "bad_target",
                                   f"bad base version in {item!r}")
                base = int(base_raw)
            if pkg in seen:
                raise ApiError(400, "duplicate_target", pkg)
            seen.add(pkg)
            targets.append((pkg, base))
        if len(targets) > self.cfg.max_batch_targets:
            raise ApiError(400, "too_many_targets",
                           f"limit {self.cfg.max_batch_targets} targets")
        return targets

    # ---- endpoints -------------------------------------------------------
    def _create_package(self, query):
        validate_pkg_id(query.get("pkg", "")) if "pkg" in query else None
        pkg_id = query.get("pkg")
        if not pkg_id:
            raise ApiError(400, "missing_pkg",
                           "use POST /packages?pkg=<id>")
        spool_path, digest, size = self._read_spool()
        ticket = self._ticket(query)
        with open(spool_path, "rb") as f:
            version, replayed = self.store.create_package(
                pkg_id, f, ticket, digest, self.cfg)
        self._json(201 if not replayed else 200, {
            "package": pkg_id, "version": version,
            "head": version, "replayed": replayed,
            "body_digest": digest, "received_bytes": size,
        })

    def _submit_patch(self, pkg_id, query):
        validate_pkg_id(pkg_id)
        spool_path, digest, size = self._read_spool()
        ticket = self._ticket(query)
        if not ticket:
            raise ApiError(400, "missing_ticket",
                           "patches require ?ticket=<id> or Idempotency-Key")
        base = self._base_version(query)
        with open(spool_path, "rb") as f:
            version, replayed = self.store.submit_patch(
                pkg_id, f, ticket, base, digest, self.cfg)
        self._json(201 if not replayed else 200, {
            "package": pkg_id, "version": version,
            "head": version, "replayed": replayed,
            "body_digest": digest, "received_bytes": size,
        })

    def _batch_patch(self, query):
        targets = self._targets(query)
        ticket = self._ticket(query)
        if not ticket:
            raise ApiError(400, "missing_ticket",
                           "batch orders require ?ticket=<id> or"
                           " Idempotency-Key")
        spool_path, digest, size = self._read_spool()
        with open(spool_path, "rb") as f:
            results, replayed = self.store.submit_batch(
                targets, f, ticket, digest, self.cfg)
        self._json(200 if replayed else 201, {
            "ticket": ticket,
            "replayed": replayed,
            "body_digest": digest,
            "received_bytes": size,
            "results": results,
        })

    def _package_info(self, pkg_id):
        validate_pkg_id(pkg_id)
        head = self.store.head_version(pkg_id)
        return self._json(200, {
            "package": pkg_id, "head": head,
            "versions": self.store.list_versions(pkg_id),
        })

    def _download(self, pkg_id, raw_version, send_body):
        validate_pkg_id(pkg_id)
        if raw_version == "latest":
            version = self.store.head_version(pkg_id)
        else:
            version = self._parse_version(raw_version)

        with self.store.pinned_version(pkg_id, version) as manifest:
            total = writer.measure(
                manifest,
                lambda blob_id: self.store.object_size(blob_id),
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/x-cpio")
            self.send_header("Content-Length", str(total))
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{pkg_id}-v{version}.cpio"')
            self.send_header("X-Package", pkg_id)
            self.send_header("X-Version", str(version))
            self.end_headers()
            if not send_body or self.command == "HEAD":
                return
            produced = 0
            for chunk in writer.stream(
                    manifest,
                    lambda blob_id: self.store.open_object(blob_id),
                    self.cfg.io_chunk):
                self.wfile.write(chunk)
                produced += len(chunk)
            assert produced == total, (produced, total)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cfg: Config):
        super().__init__((cfg.host, cfg.port), Handler)
        self.cfg = cfg
        self.store = Store(cfg)

    def log_exception(self):
        import traceback
        traceback.print_exc()
