import json
import socketserver
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .errors import ApiError
from .responses import RawResponse


class ExposureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/1"
    service = None

    def log_message(self, format, *args):
        return

    def _read_body(self):
        length_text = self.headers.get("Content-Length")
        if length_text is None:
            return b""
        try:
            length = int(length_text)
        except ValueError:
            return b""
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _run(self, method):
        parts = urlsplit(self.path)
        path = parts.path
        query = parts.query
        raw_body = self._read_body()
        headers = {}
        for key, value in self.headers.items():
            lk = key.lower()
            if lk not in headers:
                headers[lk] = value
        try:
            status, body = self.service.handle(method, path, headers, query, raw_body)
        except ApiError as exc:
            status, body = exc.status, exc.body()
        except Exception:
            traceback.print_exc(file=sys.stderr)
            status = 500
            body = {"error": {"code": "internal_error", "message": "internal error"}}
        self._send(status, body)

    def _send(self, status, body):
        if body is None:
            payload = b""
            content_type = None
        elif isinstance(body, RawResponse):
            payload = body.body
            content_type = body.content_type
        else:
            payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            content_type = "application/json"
        self.send_response(status)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_GET(self):
        self._run("GET")

    def do_POST(self):
        self._run("POST")

    def do_PUT(self):
        self._run("PUT")

    def do_DELETE(self):
        self._run("DELETE")

    def do_PATCH(self):
        self._run("PATCH")


class ExposureServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def server_bind(self):
        # Skip HTTPServer's reverse-DNS getfqdn(host), which can block startup
        # for many seconds in offline containers/Windows environments.
        socketserver.TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]


def make_server(service, host, port):
    handler = type("BoundExposureHandler", (ExposureHandler,), {"service": service})
    return ExposureServer((host, port), handler)
