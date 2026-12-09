"""Service entrypoint: ``python -m app.main``."""

import signal
import sys

from .config import Config
from .server import Server


def main():
    cfg = Config()
    cfg.ensure_dirs()
    server = Server(cfg)

    def shutdown(signum, frame):
        # ThreadingHTTPServer.shutdown() must not run in the serving thread.
        import threading
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    print(f"newc-patchd listening on {cfg.host}:{cfg.port} "
          f"data_dir={cfg.data_dir}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.store.close()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
