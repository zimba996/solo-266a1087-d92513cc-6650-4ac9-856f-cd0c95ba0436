"""Runtime configuration, all overridable through environment variables."""

import os


def _env_int(name, default):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    value = int(raw)
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


class Config:
    def __init__(self):
        self.data_dir = os.environ.get("DATA_DIR", "/data")
        self.host = os.environ.get("HOST", "0.0.0.0")
        self.port = _env_int("PORT", 8080)

        # Hard safety ceilings.  Parsing and downloads stay O(buffer) in
        # memory regardless of total archive length; these limits only bound
        # adversarial inputs (gzip bombs, huge names, endless entry counts).
        self.max_upload_bytes = _env_int("MAX_UPLOAD_BYTES", 1 << 30)
        self.max_decompressed_per_segment = _env_int(
            "MAX_DECOMPRESSED_SEGMENT", 256 << 20
        )
        self.max_segments = _env_int("MAX_SEGMENTS", 4096)
        self.max_entries = _env_int("MAX_ENTRIES", 1_000_000)
        self.max_name_bytes = _env_int("MAX_NAME_BYTES", 4096)
        self.max_target_bytes = _env_int("MAX_TARGET_BYTES", 4096)
        self.max_batch_targets = _env_int("MAX_BATCH_TARGETS", 128)
        self.io_chunk = _env_int("IO_CHUNK", 64 * 1024)

    def ensure_dirs(self):
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(os.path.join(self.data_dir, "packages"), exist_ok=True)
        os.makedirs(os.path.join(self.data_dir, "objects"), exist_ok=True)
        os.makedirs(os.path.join(self.data_dir, "spool"), exist_ok=True)
        os.makedirs(os.path.join(self.data_dir, "tmp"), exist_ok=True)
        return self
