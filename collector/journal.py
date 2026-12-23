"""Single-writer receipt journal and recoverable export to the container log."""
import contextlib
import os
import sqlite3
import threading
import time

MIN_INTERVAL = 60
RETENTION = 30 * 86400
MAX_BYTES = 32 * 1024**3
MAX_EXPORT_DELAY = 300
# Leave room for a maximum-sized upload plus its indexes and rollback journal.
HEADROOM = 2 * 1024**2
BATCH = 8  # At most 2 MiB of reports and a small envelope per batch.
WRITER = threading.Lock()
WAKE = threading.Event()


def initialize(path):
    with contextlib.closing(sqlite3.connect(path, timeout=2)) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS reports (
            device TEXT NOT NULL, sent INTEGER NOT NULL, received INTEGER NOT NULL,
            event TEXT NOT NULL, exported INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (device, sent))""")
        db.execute("CREATE INDEX IF NOT EXISTS by_delivery ON reports(exported, received)")


def ready(path, now):
    try:
        disk = os.statvfs(path)
        if (disk.f_flag & os.ST_RDONLY or disk.f_bavail * disk.f_frsize < HEADROOM
                or not os.access(path, os.W_OK) or not os.access(path.parent, os.W_OK | os.X_OK)):
            return False
        with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            pending = db.execute("SELECT MIN(received) FROM reports WHERE exported = 0").fetchone()[0]
            pages = db.execute("PRAGMA page_count").fetchone()[0]
            free = db.execute("PRAGMA freelist_count").fetchone()[0]
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
        if (pages - free) * page_size + HEADROOM > MAX_BYTES:
            return False
        return pending is None or now - pending <= MAX_EXPORT_DELAY
    except (OSError, sqlite3.Error):
        return False


@contextlib.contextmanager
def transaction(path):
    # Queue the bounded worker pool here. Competing SQLite busy retries can
    # starve writers under bursts. Never recreate a lost database on upload.
    if not WRITER.acquire(timeout=2):
        raise sqlite3.OperationalError("Journal busy")
    try:
        with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=2)) as db:
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            db.execute(f"PRAGMA max_page_count = {MAX_BYTES // page_size}")
            db.execute("PRAGMA synchronous = FULL")
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
    finally:
        WRITER.release()


def store(path, device, sent, received, line):
    with transaction(path) as db:
        last = db.execute("SELECT sent, received FROM reports WHERE device = ? ORDER BY sent DESC LIMIT 1",
                          (device,)).fetchone()
        if last:
            if sent <= last[0]:
                return 409
            if received - last[1] < MIN_INTERVAL:
                return 429
        db.execute("INSERT INTO reports(device, sent, received, event) VALUES (?, ?, ?, ?)",
                   (device, sent, received, line))
    WAKE.set()
    return 204


def write_line(line):
    remaining = memoryview((line + "\n").encode())
    while remaining:
        written = os.write(1, remaining)
        if not written:
            raise OSError("Log stream closed")
        remaining = remaining[written:]


def flush(path):
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        rows = db.execute("SELECT rowid, event FROM reports WHERE exported = 0 ORDER BY received LIMIT ?",
                          (BATCH,)).fetchall()
    # Do not hold the database or request workers open on a slow logging driver.
    # A crash before marking this batch can repeat events, keyed by device and time.
    if not rows:
        return False
    for _, line in rows:
        write_line(line)
    with transaction(path) as db:
        db.executemany("UPDATE reports SET exported = 1 WHERE rowid = ?", [(row[0],) for row in rows])
    return len(rows) == BATCH


def purge(path, now):
    with transaction(path) as db:
        return db.execute("""DELETE FROM reports WHERE rowid IN
            (SELECT rowid FROM reports WHERE exported = 1 AND received < ? ORDER BY received LIMIT ?)""",
                          (now - RETENTION, BATCH)).rowcount


def expire(path, stop):
    # A stalled log driver must not extend retention for already delivered events.
    while not stop.is_set():
        try:
            removed = purge(path, int(time.time()))
        except sqlite3.Error:
            removed = 0
        stop.wait(0.05 if removed == BATCH else 60)


def export(path, stop):
    while not stop.is_set():
        WAKE.clear()
        try:
            if flush(path):
                continue
        except (OSError, sqlite3.Error):
            # Leave undelivered receipts pending and avoid a hot retry loop.
            stop.wait(1)
            continue
        WAKE.wait(30)
