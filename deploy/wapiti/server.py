"""Small job API around the wapiti command line. Runs one scan at a time.

Wapiti (GPL-2.0) is only executed as a separate program, never imported.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

# Modules that call third-party servers (ssrf, xxe, log4shell) or guess passwords are left out.
MODULES = "backup,cookieflags,crlf,csp,csrf,exec,file,http_headers,methods,permanentxss,redirect,sql,timesql,xss"
MAX_BODY, MAX_REPORT, MAX_SECONDS = 65_536, 8_000_000, 7200
WAPITI = os.environ.get("WAPITI_BIN", "wapiti")

scans: dict[str, dict] = {}
lock = threading.Lock()


def valid_url(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 2000 or any(c.isspace() or c == "\0" for c in value):
        return False
    parts = urlsplit(value)
    return parts.scheme in ("http", "https") and bool(parts.hostname) and "@" not in parts.netloc


def build_command(url: str, start: list[str], seconds: int, report: str, session: str) -> list[str]:
    command = [
        WAPITI, "--url", url, "--scope", "folder", "--module", MODULES,
        "--format", "json", "--output", report, "--store-session", session, "--store-config", session,
        "--flush-session", "--no-bugreport", "--verbose", "0", "--level", "1",
        "--depth", "5", "--max-links-per-page", "100", "--tasks", "2", "--timeout", "10",
        "--max-scan-time", str(seconds // 3), "--max-attack-time", str(max(10, seconds // 20)),
    ]
    for item in start:
        command += ["--start", item]
    return command


def kill(process: subprocess.Popen) -> None:
    try:
        if hasattr(os, "killpg"):
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except (ProcessLookupError, PermissionError):
        pass


def run_scan(state: dict, url: str, start: list[str], seconds: int) -> None:
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder, "report.json")
        error = None
        try:
            with lock:
                if state["cancelled"]:
                    return
                state["process"] = subprocess.Popen(
                    build_command(url, start, seconds, str(report), folder),
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    env={k: os.environ[k] for k in ("PATH", "HOME", "LANG", "SYSTEMROOT") if k in os.environ},
                    start_new_session=True,
                )
            code = state["process"].wait(timeout=seconds)
            if code != 0:
                error = f"Wapiti exited with code {code}"
        except subprocess.TimeoutExpired:
            error = "Wapiti reached the time limit"
        except OSError:
            error = "Wapiti could not be started"
        finally:
            if state.get("process") is not None:
                kill(state["process"])
                state["process"].wait()
        data = None
        if report.is_file():
            if report.stat().st_size > MAX_REPORT:
                error = "Wapiti report exceeded the size limit"
            else:
                try:
                    data = json.loads(report.read_text(encoding="utf-8"))
                except ValueError:
                    error = "Wapiti report was not valid JSON"
        state.update(report=data, error=error, status="done")


class Handler(BaseHTTPRequestHandler):
    token = ""

    def reply(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self) -> bool:
        given = self.headers.get("Authorization", "").encode()
        if self.token and secrets.compare_digest(given, f"Bearer {self.token}".encode()):
            return True
        self.reply(401, {"error": "unauthorized"})
        return False

    def find(self) -> dict | None:
        state = scans.get(self.path.removeprefix("/scans/"))
        if state is None:
            self.reply(404, {"error": "not found"})
        return state

    def do_POST(self):
        if not self.authorized():
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if self.path != "/scans" or not 0 < length <= MAX_BODY:
                raise ValueError
            body = json.loads(self.rfile.read(length))
            url, start, seconds = body["url"], body.get("start") or [], int(body["seconds"])
            if not valid_url(url) or len(start) > 50 or not all(valid_url(s) for s in start):
                raise ValueError
            if any(urlsplit(s).hostname != urlsplit(url).hostname for s in start):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"error": "invalid request"})
        with lock:
            if any(s["status"] == "running" for s in scans.values()):
                return self.reply(409, {"error": "a scan is already running"})
            scans.clear()  # keep only the newest result in memory
            scan_id = secrets.token_hex(8)
            state = scans[scan_id] = {"status": "running", "report": None, "error": None, "process": None, "cancelled": False}
        threading.Thread(target=run_scan, args=(state, url, start, max(30, min(seconds, MAX_SECONDS))), daemon=True).start()
        self.reply(201, {"id": scan_id})

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, {"status": "ok"})
        if self.authorized() and (state := self.find()) is not None:
            self.reply(200, {k: state[k] for k in ("status", "report", "error")})

    def do_DELETE(self):
        if self.authorized() and (state := self.find()) is not None:
            with lock:
                state["cancelled"] = True
                if state["process"] is not None:
                    kill(state["process"])
                state["status"] = "done"
            self.reply(200, {"status": "cancelled"})

    def log_message(self, *args):
        pass


def main() -> int:
    Handler.token = os.environ.get("WAPITI_API_TOKEN", "")
    if not Handler.token:
        print("WAPITI_API_TOKEN must be set", file=sys.stderr)
        return 1
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8090"))), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
