#!/usr/bin/env python3
"""Tiny stdlib server for the hardening dashboard (loopback by default)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import build

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data" / "snapshots"
HISTORY_DIR = DATA_DIR / "history"
STATE = {"html": None, "snapshot": None, "snapshot_hash": None}
FLEET = {}
AUTH = {"user": "admin", "password": None}
INGEST_TOKEN = None
LOCK = threading.Lock()
FLEET_LOCK = threading.Lock()
REFRESH_LOCK = threading.Lock()
REFRESH_MIN_INTERVAL = int(os.environ.get("HARDENING_REFRESH_MIN_INTERVAL", "30"))


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def safe_name(value):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(value)).strip("._") or "host"


def snapshot_key(snapshot):
    host = snapshot.get("host", {}).get("label") or snapshot.get("host", {}).get("hostname") or "host"
    return safe_name(host)


def fleet_file(snapshot):
    return DATA_DIR / f"{snapshot_key(snapshot)}.json"


def load_fleet():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    with FLEET_LOCK:
        FLEET.clear()
        for path in DATA_DIR.glob("*.json"):
            try:
                snapshot = read_json(path)
                if snapshot.get("schema_version") == "1.0" and isinstance(snapshot.get("results"), dict):
                    FLEET[snapshot_key(snapshot)] = snapshot
            except Exception as exc:
                print(f"Skipping invalid fleet snapshot {path.name}: {exc}", file=sys.stderr, flush=True)


def snapshot_hash(snapshot):
    payload = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


HISTORY_KEEP = int(os.environ.get("HARDENING_HISTORY_KEEP", "200"))


def prune_history(key):
    if HISTORY_KEEP <= 0:
        return
    files = sorted(HISTORY_DIR.glob(f"{key}_*.json"))
    excess = len(files) - HISTORY_KEEP
    for path in files[:max(0, excess)]:
        try:
            path.unlink()
        except OSError:
            pass


def store_snapshot(snapshot, keep_history=True):
    if snapshot.get("schema_version") != "1.0" or not isinstance(snapshot.get("results"), dict):
        raise ValueError("invalid snapshot schema")
    if not isinstance(snapshot.get("host"), dict) or not snapshot.get("generated_at"):
        raise ValueError("snapshot is missing host or generated_at")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    target = fleet_file(snapshot)
    digest = snapshot_hash(snapshot)
    key = snapshot_key(snapshot)
    # Skip disk churn when the same host reports an identical snapshot.
    if target.is_file():
        try:
            existing = read_json(target)
            if snapshot_hash(existing) == digest:
                with FLEET_LOCK:
                    FLEET[key] = existing
                return target
        except Exception:
            pass
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(target)
    if keep_history:
        stamp = safe_name(snapshot["generated_at"].replace(":", "-"))
        history = HISTORY_DIR / f"{key}_{stamp}.json"
        history.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        prune_history(key)
    with FLEET_LOCK:
        FLEET[key] = snapshot
    return target


def refresh(force=False):
    """Re-run the read-only collector and atomically swap in fresh artifacts."""
    with REFRESH_LOCK:
        with LOCK:
            last = STATE.get("last_refresh_at") or 0
            if not force and STATE.get("snapshot") and (time.time() - last) < REFRESH_MIN_INTERVAL:
                return STATE["snapshot"]
        subprocess.run([sys.executable, str(ROOT / "collect.py"), "--quiet"], check=True, timeout=180)
        snapshot = read_json(ROOT / "snapshot.json")
        digest = snapshot_hash(snapshot)
        with LOCK:
            same = digest == STATE.get("snapshot_hash")
            STATE["snapshot"] = snapshot
            STATE["snapshot_hash"] = digest
            STATE["last_refresh_at"] = time.time()
            if not same or not STATE.get("html"):
                catalog = read_json(ROOT / "checklist.json")
                STATE["html"] = build.render(catalog, snapshot)
        try:
            store_snapshot(snapshot)  # the central host is part of the fleet too
        except Exception as exc:
            print(f"Could not store local snapshot in fleet: {exc}", file=sys.stderr, flush=True)
        return snapshot


def load_or_refresh():
    try:
        catalog = read_json(ROOT / "checklist.json")
        snapshot = read_json(ROOT / "snapshot.json")
        with LOCK:
            STATE["snapshot"] = snapshot
            STATE["snapshot_hash"] = snapshot_hash(snapshot)
            STATE["html"] = build.render(catalog, snapshot)
    except Exception as exc:
        print(f"Cache load failed: {exc}", file=sys.stderr)
    # Serve cached state immediately; refresh in the background to avoid slow startup.
    def initial_refresh():
        try:
            snapshot = refresh(force=True)
            print(f"Fresh snapshot: {snapshot['generated_at']}", flush=True)
        except Exception as exc:
            print(f"Initial refresh failed; keeping last good cache: {exc}", file=sys.stderr, flush=True)
    threading.Thread(target=initial_refresh, daemon=True, name="initial-refresh").start()


class Handler(BaseHTTPRequestHandler):
    server_version = "HardeningDashboard/1.0"

    def _etag_for(self, text):
        return '"' + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16] + '"'

    def send_html(self, html):
        body = html.encode("utf-8")
        etag = self._etag_for(html)
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "private, max-age=0, must-revalidate")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "private, max-age=0, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        password = AUTH["password"]
        if not password:
            return True
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            user, supplied = base64.b64decode(header[6:], validate=True).decode("utf-8").split(":", 1)
        except Exception:
            return False
        return (hmac.compare_digest(user, AUTH["user"])
                and hmac.compare_digest(supplied, password))

    def deny(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Hardening Dashboard", charset="UTF-8"')
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def send_payload(self, payload, content_type, status=200):
        body = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.authorized():
            return self.deny()
        path = self.path.split("?", 1)[0]
        with LOCK:
            html, snapshot = STATE["html"], STATE["snapshot"]
        if path in ("/", "/index.html", "/dashboard"):
            if html is None:
                return self.send_payload({"error": "dashboard not built"}, "application/json", 503)
            return self.send_html(html)
        if path == "/api/snapshot":
            if snapshot is None:
                return self.send_payload({"error": "no snapshot"}, "application/json", 503)
            return self.send_payload(snapshot, "application/json; charset=utf-8")
        if path == "/api/checklist":
            try:
                return self.send_payload(read_json(ROOT / "checklist.json"), "application/json; charset=utf-8")
            except Exception as exc:
                return self.send_payload({"error": str(exc)}, "application/json", 500)
        if path == "/api/fleet":
            with FLEET_LOCK:
                entries = sorted(FLEET.values(), key=lambda s: (s.get("host", {}).get("label") or ""))
            return self.send_payload(entries, "application/json; charset=utf-8")
        if path == "/health":
            with FLEET_LOCK:
                fleet_hosts = len(FLEET)
            return self.send_payload({"ok": snapshot is not None,
                                      "generated": snapshot.get("generated_at") if snapshot else None,
                                      "controls": len(snapshot.get("results", {})) if snapshot else 0,
                                      "fleet_hosts": fleet_hosts,
                                      "ingest_enabled": bool(INGEST_TOKEN)},
                                     "application/json; charset=utf-8")
        return self.send_payload({"error": "not found"}, "application/json", 404)

    def ingest(self):
        if not INGEST_TOKEN:
            return self.send_payload({"ok": False, "error": "ingest is disabled; set HARDENING_INGEST_TOKEN on the server"}, "application/json", 403)
        supplied = self.headers.get("X-Ingest-Token", "")
        if not hmac.compare_digest(supplied, INGEST_TOKEN):
            return self.send_payload({"ok": False, "error": "invalid ingest token"}, "application/json", 403)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.send_payload({"ok": False, "error": "invalid Content-Length"}, "application/json", 400)
        if length <= 0 or length > 2_000_000:
            return self.send_payload({"ok": False, "error": "snapshot body too large or empty"}, "application/json", 413)
        try:
            snapshot = json.loads(self.rfile.read(length).decode("utf-8"))
            target = store_snapshot(snapshot)
            return self.send_payload({"ok": True, "host": snapshot_key(snapshot),
                                      "generated": snapshot["generated_at"], "stored": str(target)},
                                     "application/json; charset=utf-8")
        except Exception as exc:
            return self.send_payload({"ok": False, "error": str(exc)}, "application/json", 400)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/ingest":
            return self.ingest()
        if not self.authorized():
            return self.deny()
        if path != "/api/refresh":
            return self.send_payload({"error": "not found"}, "application/json", 404)
        try:
            snapshot = refresh()
            return self.send_payload({"ok": True, "generated": snapshot["generated_at"]}, "application/json; charset=utf-8")
        except Exception as exc:
            return self.send_payload({"ok": False, "error": str(exc)}, "application/json", 500)

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} - {fmt % args}")


def sync_loop(interval):
    while True:
        time.sleep(interval)
        try:
            snapshot = refresh()
            print(f"Synced snapshot: {snapshot['generated_at']}", flush=True)
        except Exception as exc:
            print(f"Sync failed; keeping last good state: {exc}", file=sys.stderr, flush=True)


def main():
    global INGEST_TOKEN
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (loopback by default).")
    parser.add_argument("--port", type=int, default=8791, help="Port; consecutive ports are tried if busy.")
    parser.add_argument("--interval", type=int, default=300, help="Automatic refresh interval in seconds.")
    args = parser.parse_args()

    INGEST_TOKEN = os.environ.get("HARDENING_INGEST_TOKEN")
    if not INGEST_TOKEN:
        print("Ingest disabled: set HARDENING_INGEST_TOKEN to allow remote hosts to publish snapshots.", flush=True)
    load_fleet()
    AUTH["user"] = os.environ.get("HARDENING_DASHBOARD_USER", "admin")
    AUTH["password"] = os.environ.get("HARDENING_DASHBOARD_PASSWORD")
    remote = args.host not in ("127.0.0.1", "localhost", "::1")
    if remote and not AUTH["password"]:
        AUTH["password"] = secrets.token_urlsafe(12)
        print(f"Remote access requires HTTP Basic auth. User: {AUTH['user']} / "
              f"password: {AUTH['password']}", flush=True)
        print("Set HARDENING_DASHBOARD_PASSWORD to choose your own password.", flush=True)

    load_or_refresh()
    if args.interval > 0:
        threading.Thread(target=sync_loop, args=(args.interval,), daemon=True).start()

    for offset in range(20):
        try:
            server = ThreadingHTTPServer((args.host, args.port + offset), Handler)
            break
        except OSError:
            continue
    else:
        raise SystemExit(f"No free port found near {args.port}")
    print(f"Hardening dashboard: http://{args.host}:{server.server_port}/", flush=True)
    protection = "HTTP Basic auth active" if AUTH["password"] else "no authentication (loopback only)"
    print(f"Audit data is sensitive: {protection}; restrict access to a trusted network.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
