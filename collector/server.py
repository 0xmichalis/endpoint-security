"""Authenticated ingestion of deliberately minimized Bumblebee scan records."""
import contextlib
import datetime
import hashlib
import hmac
import json
import os
import re
import signal
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BYTES = 256 * 1024
MAX_FINDINGS = 512
MAX_TEXT = 256
VERIFIERS = Path("/run/endpoint-devices")
DEVICE = re.compile(r"[0-9a-f]{32}")
TOKEN = re.compile(r"ep1\.([0-9a-f]{32})\.([0-9a-f]{64})")
FINDING_KEYS = ("ecosystem", "package_name", "version", "catalog_id", "severity", "confidence")
SLOTS = threading.BoundedSemaphore(16)
LOG_LOCK = threading.Lock()


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate field")
    return fields


def authenticate(headers):
    credentials = headers.get_all("Authorization", [])
    if len(credentials) != 1 or not credentials[0].startswith("Bearer "):
        return None
    token = credentials[0][7:]
    match = TOKEN.fullmatch(token)
    if not match:
        return None
    # Resolve a single fixed-format filename on each request so rotation and
    # revocation take effect as soon as the mounted directory is updated.
    device, secret = match.groups()
    try:
        with (VERIFIERS / device).open("rb") as stream:
            expected = stream.read(66)
    except FileNotFoundError:
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest().encode("ascii") + b"\n"
    if not hmac.compare_digest(digest, expected):
        return None
    return device, secret


def validate(payload, secret=None):
    if not isinstance(payload, dict) or set(payload) != {"device_id", "findings"}:
        raise ValueError("invalid envelope")
    device = payload["device_id"]
    if not isinstance(device, str) or not DEVICE.fullmatch(device):
        raise ValueError("invalid device")
    findings = payload["findings"]
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("invalid findings")
    for item in findings:
        if not isinstance(item, dict) or set(item) != set(FINDING_KEYS):
            raise ValueError("invalid fields")
        if any(not isinstance(value, str) or not 0 < len(value) <= MAX_TEXT
               or not value.isprintable() or "://" in value or TOKEN.search(value)
               or (secret and secret in value)
               for value in item.values()):
            raise ValueError("invalid finding")
    return payload


class Handler(BaseHTTPRequestHandler):
    def handle(self):
        # A per-read socket timeout alone lets a slow upload keep a slot forever.
        deadline = threading.Timer(self.server.request_timeout, self.expire)
        deadline.start()
        try:
            super().handle()
        except ConnectionError:
            pass  # The peer disconnected or the request expired.
        finally:
            deadline.cancel()

    def expire(self):
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)

    def log_message(self, *_):
        pass  # Do not log request headers, paths or client-supplied strings.

    def reply(self, status):
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self.reply(200 if self.path == "/healthz" else 404)

    def do_POST(self):
        if self.path != "/v1/findings":
            return self.reply(404)
        try:
            identity = authenticate(self.headers)
        except OSError:
            return self.reply(503)
        if identity is None:
            return self.reply(401)
        device, secret = identity
        lengths = self.headers.get_all("Content-Length", [])
        if "Transfer-Encoding" in self.headers or len(lengths) > 1:
            return self.reply(400)
        length = lengths[0] if lengths else ""
        if not length.isascii() or not length.isdecimal() or len(length) > 6:
            return self.reply(411)
        size = int(length)
        if not 0 < size <= MAX_BYTES:
            return self.reply(413)
        try:
            body = self.rfile.read(size)
            if len(body) != size:
                return self.reply(400)
            payload = validate(json.loads(body, object_pairs_hook=unique_fields), secret)
        except (ValueError, UnicodeError, TimeoutError, RecursionError):
            return self.reply(400)
        if payload["device_id"] != device:
            return self.reply(403)
        event = {
            "event": "bumblebee_scan",
            "received_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "device_id": device,
            "findings": payload["findings"],
        }
        line = json.dumps(event, separators=(",", ":"))
        with LOG_LOCK:
            print(line, flush=True)
        self.reply(204)


class Server(ThreadingHTTPServer):
    daemon_threads = False  # Close the listener, then drain accepted requests.
    request_queue_size = 16
    request_timeout = 10

    def process_request(self, request, address):
        if not SLOTS.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            SLOTS.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            SLOTS.release()


if __name__ == "__main__":
    if not VERIFIERS.is_dir() or not os.access(VERIFIERS, os.R_OK | os.X_OK):
        raise SystemExit("Device verifier directory unavailable")
    # As container PID 1, Python needs an explicit handler for Docker/Kubernetes stops.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with Server(("0.0.0.0", 8080), Handler) as server, contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
