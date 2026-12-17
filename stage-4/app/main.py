import os
import signal
import sys

from .server import make_server
from .service import Service
from .store import Store


def main():
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    store = Store(data_dir)
    service = Service(store)
    server = make_server(service, "0.0.0.0", port)

    def shutdown(_signum, _frame):
        raise SystemExit(0)

    try:
        signal.signal(signal.SIGTERM, shutdown)
    except Exception:
        pass
    try:
        server.serve_forever(poll_interval=0.2)
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.server_close()
        store.close()


if __name__ == "__main__":
    main()
