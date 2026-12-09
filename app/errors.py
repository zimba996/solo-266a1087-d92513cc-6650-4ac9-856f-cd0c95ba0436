"""Typed errors used across the service."""


class RejectError(Exception):
    """An upload is malformed or violates policy.

    The whole order (baseline or patch) must be refused and the previously
    committed state left untouched.  ``segment`` is 1-based; ``offset`` is the
    byte offset within the segment (logical decompressed offset for gzip
    members, physical file offset for raw segments and outer-level errors).
    """

    def __init__(self, reason, segment=None, offset=None, detail=None):
        self.reason = reason
        self.segment = segment
        self.offset = offset
        self.detail = detail
        super().__init__(reason)

    def to_dict(self):
        d = {"error": self.reason}
        if self.segment is not None:
            d["segment"] = self.segment
        if self.offset is not None:
            d["offset"] = self.offset
        if self.detail is not None:
            d["detail"] = self.detail
        return d


class ApiError(Exception):
    """An HTTP-level error that is not an archive rejection (4xx)."""

    def __init__(self, status, reason, detail=None):
        self.status = status
        self.reason = reason
        self.detail = detail
        super().__init__(reason)

    def to_dict(self):
        d = {"error": self.reason}
        if self.detail is not None:
            d["detail"] = self.detail
        return d


class NotFound(ApiError):
    def __init__(self, reason="not_found", detail=None):
        super().__init__(404, reason, detail)


class Conflict(ApiError):
    def __init__(self, reason="conflict", detail=None):
        super().__init__(409, reason, detail)


class Gone(ApiError):
    def __init__(self, reason="version_retired", detail=None):
        super().__init__(410, reason, detail)


class PayloadTooLarge(ApiError):
    def __init__(self, reason="payload_too_large", detail=None):
        super().__init__(413, reason, detail)
