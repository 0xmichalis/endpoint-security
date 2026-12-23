"""Authenticated ingestion of deliberately minimized Bumblebee scan records."""
import argparse
import contextlib
import datetime
import hashlib
import hmac
import json
import os
import re
import signal
import socket
import sqlite3
import ssl
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from collector import journal

MAX_BYTES = 256 * 1024
MAX_FINDINGS = 512
MAX_TEXT = 256
VERIFIERS = Path("/run/endpoint-devices")
TLS = Path("/run/collector-tls")
DATABASE = Path("/var/lib/endpoint-collector/events.db")
MAX_SKEW = 300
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
        # Kubernetes projections use symlinks. Check the opened file and never
        # wait on a FIFO accidentally mounted in the registry.
        fd = os.open(VERIFIERS / device, os.O_RDONLY | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError("Invalid verifier file")
            if info.st_size != 65:
                return None
            expected = os.read(fd, 65)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest().encode("ascii") + b"\n"
    if not hmac.compare_digest(digest, expected):
        return None
    return device, secret


def validate(payload, secret=None):
    if not isinstance(payload, dict) or set(payload) != {"device_id", "findings", "sent_at", "catalog_sha256"}:
        raise ValueError("invalid envelope")
    device = payload["device_id"]
    if not isinstance(device, str) or not DEVICE.fullmatch(device):
        raise ValueError("invalid device")
    digest = payload["catalog_sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or digest == secret:
        raise ValueError("invalid catalog hash")
    if type(payload["sent_at"]) is not int or abs(int(time.time()) - payload["sent_at"]) > MAX_SKEW:
        raise ValueError("invalid report time")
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
        except (ConnectionError, ssl.SSLError):
            pass  # The peer disconnected or the request expired.
        finally:
            deadline.cancel()

    def expire(self):
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)

    def log_message(self, *_):
        pass  # Do not log request headers, paths or client-supplied strings.

    def reply(self, status):
        if self.server.database and status >= 400:
            # Never include request data in security logs, even on auth failures.
            audit = {"event": "ingest_rejected", "status": status, "at": int(time.time())}
            with contextlib.suppress(OSError):
                os.write(2, (json.dumps(audit) + "\n").encode())
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path != "/healthz":
            return self.reply(404)
        if self.server.database and not journal.ready(self.server.database, int(time.time())):
            return self.reply(503)
        if not VERIFIERS.is_dir() or not os.access(VERIFIERS, os.R_OK | os.X_OK):
            return self.reply(503)
        self.reply(200)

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
        # A verifier may have changed while a slow client uploaded its body.
        try:
            if authenticate(self.headers) is None:
                return self.reply(401)
        except OSError:
            return self.reply(503)
        received = datetime.datetime.now(datetime.timezone.utc)
        event = {
            "event": "bumblebee_scan",
            "received_at": received.isoformat(),
            "device_id": device,
            "findings": payload["findings"],
            "sent_at": payload["sent_at"],
            "catalog_sha256": payload["catalog_sha256"],
        }
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        if len(line.encode()) > MAX_BYTES + 256:
            return self.reply(413)
        if self.server.database:
            try:
                status = journal.store(self.server.database, device, payload["sent_at"], int(received.timestamp()), line)
            except sqlite3.Error:
                return self.reply(503)
            return self.reply(status)
        with LOG_LOCK:
            print(line, flush=True)
        self.reply(204)


class Server(ThreadingHTTPServer):
    tls = None
    database = None
    daemon_threads = False  # Close the listener, then drain accepted requests.
    request_queue_size = 16
    request_timeout = 10

    def get_request(self):
        connection, address = super().get_request()
        if self.tls:
            # Defer the handshake to the bounded worker under its request deadline.
            connection = self.tls.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
        return connection, address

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
    parser = argparse.ArgumentParser()
    parser.add_argument("--pilot", action="store_true", help="local HTTP and stdout only")
    args = parser.parse_args()
    if not VERIFIERS.is_dir() or not os.access(VERIFIERS, os.R_OK | os.X_OK):
        raise SystemExit("Device verifier directory unavailable")
    if not args.pilot:
        os.umask(0o077)
        try:
            Server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            Server.tls.minimum_version = ssl.TLSVersion.TLSv1_2
            Server.tls.load_cert_chain(TLS / "tls.crt", TLS / "tls.key")
            os.set_blocking(2, False)
            journal.initialize(DATABASE)
            Server.database = DATABASE
        except (OSError, sqlite3.Error):
            raise SystemExit("Collector TLS or persistent storage unavailable") from None
    # As container PID 1, Python needs an explicit handler for Docker/Kubernetes stops.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    stop = threading.Event()
    workers = []
    if Server.database:
        for task in (journal.export, journal.expire):
            worker = threading.Thread(target=task, args=(Server.database, stop), daemon=True)
            worker.start()
            workers.append(worker)
    try:
        # Reachable only through the container network and the private service.
        with Server(("0.0.0.0", 8080), Handler) as server, contextlib.suppress(KeyboardInterrupt):  # noqa: S104
            server.serve_forever()
    finally:
        stop.set()
        journal.WAKE.set()
        for worker in workers:
            worker.join(timeout=2)
