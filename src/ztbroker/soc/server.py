"""HTTP side of the SOC dashboard: one static page plus a server-sent-events stream (ADR 0017).

Standard library only (`http.server`), so the dashboard adds no dependency and cannot interfere with the broker:
it is a separate process that only reads the audit log. One poller thread tails the log; each browser holds one
SSE connection fed from a small per-client queue.

    GET /                 the console (static/index.html)
    GET /static/<file>    its CSS and JS
    GET /api/events       SSE: `snapshot` on connect, then `records`, `integrity`, `reset`
    GET /api/record/<seq> one record's full detail (arguments, findings, all policy matches)
    GET /api/verify       full `ztbroker-audit verify` of the log, as JSON
"""

import json
import queue
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ztbroker.audit.verify import verify_log
from ztbroker.soc.feed import LogFeed, lite

STATIC = Path(__file__).parent / "static"
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript"}
POLL_S = 0.25
HEARTBEAT_S = 15.0
SNAPSHOT_LIMIT = 25_000
CSP = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'"


class Hub:
    """Owns the feed and fans updates out to connected browsers."""

    def __init__(self, feed: LogFeed, verify_kwargs: dict[str, Any] | None = None) -> None:
        self.feed = feed
        self.verify_kwargs = verify_kwargs or {}
        self.started = time.time()
        self._lock = threading.Lock()
        self._clients: set[queue.Queue] = set()
        self._stop = threading.Event()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "generation": self.feed.generation,
                "log": str(self.feed.path),
                "records": [lite(r) for r in self.feed.records[-SNAPSHOT_LIMIT:]],
                "total": len(self.feed.records),
                "integrity": self.feed.integrity.as_dict(),
                "server_time": time.time(),
            }

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=256)
        with self._lock:
            self._clients.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._clients.discard(q)

    def _broadcast(self, event: str, data: dict[str, Any]) -> None:
        payload = f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'), default=str)}\n\n".encode()
        for q in list(self._clients):
            try:
                q.put_nowait(payload)
            except queue.Full:  # a stalled browser: drop it; EventSource reconnects and gets a fresh snapshot
                self.unsubscribe(q)
                q.put(None)

    def step(self) -> None:
        with self._lock:
            new, changed, reset = self.feed.poll(time.monotonic())
            generation, integrity = self.feed.generation, self.feed.integrity.as_dict()
        if reset:
            self._broadcast("reset", {"generation": generation})
            with self._lock:
                new = list(self.feed.records)
        new = [lite(r) for r in new]
        if new:
            for i in range(0, len(new), 2000):
                self._broadcast("records", {"generation": generation, "records": new[i : i + 2000]})
        if changed or reset:
            self._broadcast("integrity", integrity)

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                self.step()
            except Exception as exc:  # noqa: BLE001  (keep serving; show the problem instead of dying)
                self._broadcast("error", {"message": f"{type(exc).__name__}: {exc}"})
            self._stop.wait(POLL_S)

    def stop(self) -> None:
        self._stop.set()

    def full_verify(self) -> dict[str, Any]:
        result = verify_log(self.feed.path, **self.verify_kwargs)
        return {"ok": result.ok, "records": result.records, "message": result.message, "key_id": result.key_id,
                "line": result.line}  # fmt: skip


def make_handler(hub: Hub) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "ztbroker-dashboard"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet: the console is the UI
            return

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                return self._file(STATIC / "index.html")
            if path.startswith("/static/"):
                name = path.removeprefix("/static/")
                target = (STATIC / name).resolve()
                if "/" in name or not target.is_relative_to(STATIC.resolve()):
                    return self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")
                return self._file(target)
            if path == "/api/verify":
                body = json.dumps(hub.full_verify()).encode()
                return self._send(HTTPStatus.OK, body, "application/json")
            if path.startswith("/api/record/"):
                with hub._lock:
                    item = hub.feed.find(int(path.rsplit("/", 1)[1])) if path.rsplit("/", 1)[1].isdigit() else None
                if item is None:
                    return self._send(HTTPStatus.NOT_FOUND, b"{}", "application/json")
                return self._send(HTTPStatus.OK, json.dumps(item, default=str).encode(), "application/json")
            if path == "/api/events":
                return self._events()
            return self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")

        def _file(self, target: Path) -> None:
            if not target.is_file():
                return self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")
            self._send(HTTPStatus.OK, target.read_bytes(), TYPES.get(target.suffix, "application/octet-stream"))

        def _events(self) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            q = hub.subscribe()
            try:
                snap = json.dumps(hub.snapshot(), separators=(",", ":"), default=str)
                self.wfile.write(f"retry: 1500\nevent: snapshot\ndata: {snap}\n\n".encode())
                self.wfile.flush()
                while True:
                    try:
                        item = q.get(timeout=HEARTBEAT_S)
                    except queue.Empty:
                        item = b": keep-alive\n\n"
                    if item is None:
                        break
                    self.wfile.write(item)
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass
            finally:
                hub.unsubscribe(q)
                self.close_connection = True

    return Handler


def serve(hub: Hub, host: str, port: int) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), make_handler(hub))
    httpd.daemon_threads = True
    threading.Thread(target=hub.run, name="audit-poller", daemon=True).start()
    return httpd
