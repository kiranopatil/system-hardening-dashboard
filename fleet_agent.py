#!/usr/bin/env python3
"""Central fleet agent for the hardening dashboard.

Reads a JSON config describing remote hosts, runs the read-only collector on
each host over SSH, validates the returned snapshot, saves a local copy and
POSTs it to the dashboard's /api/ingest endpoint. Python standard library only;
nothing is installed or changed on the remote hosts by this agent itself.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AGENT_VERSION = "1.0.0"
DEFAULT_CONFIG = ROOT / "fleet-agent.json"
STATUSES = {"pass", "fail", "warn", "unknown", "manual", "not_applicable", "error"}

DEFAULTS = {
    "dashboard_url": "",
    "ingest_token_env": "HARDENING_INGEST_TOKEN",
    "common_user": "",
    "ssh_key": "",
    "hosts_file": "",
    "ssh_bin": "ssh",
    "ssh_options": ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                    "-o", "StrictHostKeyChecking=accept-new"],
    "python": "python3",
    "collector": "/opt/system-hardening-dashboard/collect.py",
    "checklist": "/opt/system-hardening-dashboard/checklist.json",
    "sudo": False,
    "extra_args": [],
    "timeout": 180,
    "retries": 1,
    "retry_delay": 2,
    "parallel": 4,
    "save_dir": "data/fleet-agent",
}


class ConfigError(ValueError):
    """Raised when the fleet config is malformed."""


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def as_bool(value, field):
    if isinstance(value, bool):
        return value
    raise ConfigError(f"{field} must be true or false")


def as_int(value, field, minimum=1):
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ConfigError(f"{field} must be an integer >= {minimum}")
    return value


def as_args(value, field):
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ConfigError(f"{field} must be a list of strings")
    return list(value)


def read_hosts_file(path, base):
    """Parse plain-text host lines: '[user@]hostname [label]'."""
    target = Path(path).expanduser()
    if not target.is_absolute():
        target = base / target
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ConfigError(f"cannot read hosts_file {target}: {exc}") from exc
    entries = []
    for number, line in enumerate(lines, 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) > 2:
            raise ConfigError(f"{target}:{number}: expected '[user@]hostname [label]'")
        ssh = parts[0]
        label = parts[1] if len(parts) == 2 else ssh.rsplit("@", 1)[-1]
        entries.append({"name": label, "ssh": ssh, "label": label})
    if not entries:
        raise ConfigError(f"hosts_file {target} has no host entries")
    return entries


def merge(defaults, host):
    """Merge one host entry onto the global defaults without mutating inputs."""
    merged = dict(defaults)
    for key, value in host.items():
        merged[key] = value
    merged["ssh_options"] = as_args(merged.get("ssh_options"), "ssh_options")
    merged["extra_args"] = as_args(merged.get("extra_args"), "extra_args")
    merged["sudo"] = as_bool(merged.get("sudo", False), "sudo")
    merged["timeout"] = as_int(merged.get("timeout", DEFAULTS["timeout"]), "timeout")
    merged["retries"] = as_int(merged.get("retries", DEFAULTS["retries"]), "retries", 0)
    merged["retry_delay"] = as_int(merged.get("retry_delay", DEFAULTS["retry_delay"]),
                                   "retry_delay", 0)
    for key in ("python", "collector", "checklist", "ssh_bin", "label", "save_dir"):
        if key in merged and not isinstance(merged[key], str):
            raise ConfigError(f"{key} must be a string")
    return merged


def load_config(path):
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a JSON object")

    defaults = dict(DEFAULTS)
    for key in DEFAULTS:
        if key in raw:
            defaults[key] = raw[key]
    for key in ("dashboard_url", "ingest_token_env", "common_user", "ssh_key",
                "hosts_file", "ssh_bin", "python", "collector", "checklist", "save_dir"):
        if not isinstance(defaults[key], str):
            raise ConfigError(f"{key} must be a string")
    defaults["ssh_options"] = as_args(defaults["ssh_options"], "ssh_options")
    if defaults["ssh_key"]:
        defaults["ssh_options"] = ["-i", defaults["ssh_key"]] + defaults["ssh_options"]
    defaults["extra_args"] = as_args(defaults["extra_args"], "extra_args")
    defaults["sudo"] = as_bool(defaults.get("sudo", False), "sudo")
    defaults["timeout"] = as_int(defaults["timeout"], "timeout")
    defaults["retries"] = as_int(defaults["retries"], "retries", 0)
    defaults["retry_delay"] = as_int(defaults["retry_delay"], "retry_delay", 0)
    defaults["parallel"] = as_int(defaults["parallel"], "parallel")
    if any(char.isspace() for char in defaults["common_user"]):
        raise ConfigError("common_user must not contain whitespace")

    base = Path(path).resolve().parent
    entries = read_hosts_file(defaults["hosts_file"], base) if defaults["hosts_file"] else []
    explicit = raw.get("hosts", [])
    if explicit is None:
        explicit = []
    if not isinstance(explicit, list):
        raise ConfigError("'hosts' must be a list")
    positions = {entry["name"]: index for index, entry in enumerate(entries)}
    for index, item in enumerate(explicit):
        if not isinstance(item, dict):
            raise ConfigError(f"hosts[{index}] must be an object")
        name = str(item.get("name") or "").strip()
        if not name:
            raise ConfigError(f"hosts[{index}] is missing 'name'")
        if name in positions:
            entries[positions[name]].update(item)  # explicit host overrides list entry
        else:
            positions[name] = len(entries)
            entries.append(dict(item))
    if not entries:
        raise ConfigError("no hosts defined: set 'hosts_file' and/or 'hosts'")

    prepared, seen = [], set()
    for entry in entries:
        name = str(entry.get("name") or "").strip()
        target = str(entry.get("ssh") or "").strip()
        if not name:
            raise ConfigError("a host entry is missing 'name'")
        if not target:
            raise ConfigError(f"host {name} is missing 'ssh' (user@host or SSH alias)")
        if name in seen:
            raise ConfigError(f"duplicate host name: {name}")
        seen.add(name)
        host = merge(defaults, entry)
        host["name"] = name
        host["ssh"] = target
        host["label"] = str(entry.get("label") or name)
        if entry.get("user"):
            user = str(entry["user"])
            host["ssh"] = target if "@" in target else f"{user}@{target}"
        elif defaults["common_user"] and "@" not in target:
            host["ssh"] = f"{defaults['common_user']}@{target}"
        host["enabled"] = as_bool(entry.get("enabled", True), f"hosts.{name}.enabled")
        prepared.append(host)
    return defaults, prepared


def dashboard_url(config):
    return (config["dashboard_url"]
            or os.environ.get("HARDENING_CENTRAL_URL")
            or os.environ.get("HARDENING_DASHBOARD_URL")
            or "http://127.0.0.1:8791").rstrip("/")


def remote_command(host):
    command = [host["python"], host["collector"], "--checklist", host["checklist"],
               "--quiet", "--compact", "--stdout", "--host-label", host["label"]]
    command.extend(host["extra_args"])
    if host["sudo"]:
        command = ["sudo", "-n"] + command
    return shlex.join(command)


def ssh_command(host, command):
    options = list(host["ssh_options"])
    for key, value in (("BatchMode", "yes"), ("ConnectTimeout", "8")):
        if not any(item == key or item.startswith(key + "=") for item in options):
            options.extend(["-o", f"{key}={value}"])
    args = [host["ssh_bin"], "-T"]
    args.extend(options)
    args.extend(["--", host["ssh"], command])
    return args


def parse_snapshot(text):
    """Pull the JSON object out of SSH output (banners go to stderr normally)."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in collector output")
    snapshot = json.loads(text[start:end + 1])
    if not isinstance(snapshot, dict) or snapshot.get("schema_version") != "1.0":
        raise ValueError("unsupported snapshot schema_version (expected 1.0)")
    if not isinstance(snapshot.get("results"), dict):
        raise ValueError("snapshot is missing a results object")
    if not isinstance(snapshot.get("host"), dict) or not snapshot.get("generated_at"):
        raise ValueError("snapshot is missing host or generated_at")
    for control_id, result in snapshot["results"].items():
        if not isinstance(result, dict) or result.get("status") not in STATUSES:
            raise ValueError(f"invalid result for control {control_id}")
    return snapshot


def run_ssh(host, command):
    args = ssh_command(host, command)
    try:
        proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, errors="replace", timeout=host["timeout"], check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"SSH timed out after {host['timeout']}s") from exc
    except OSError as exc:
        raise RuntimeError(f"cannot launch {host['ssh_bin']}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        tail = detail[-1] if detail else f"exit status {proc.returncode}"
        raise RuntimeError(f"SSH exited {proc.returncode}: {tail[:300]}")
    return proc.stdout


def save_snapshot(snapshot, save_dir, name):
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "host"
    path = Path(save_dir)
    if not path.is_absolute():
        path = ROOT / path
    path.mkdir(parents=True, exist_ok=True)
    target = path / f"{safe}.json"
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(target)
    return target


def publish_snapshot(url, snapshot, token, timeout=30):
    if not re.match(r"^https?://", url):
        raise RuntimeError(f"dashboard URL must be http:// or https:// (got {url})")
    request = urllib.request.Request(
        url + "/api/ingest",
        data=json.dumps(snapshot, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Ingest-Token": token},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace").strip()
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"HTTP {exc.code} from ingest: {body[:200]}") from exc
    except Exception as exc:
        raise RuntimeError(f"ingest request failed: {exc}") from exc
    if not body or not json.loads(body).get("ok"):
        raise RuntimeError(f"ingest rejected snapshot: {body[:200]}")
    return body


def collect_host(host, options):
    started = time.monotonic()
    result = {"name": host["name"], "ok": False, "error": None, "score": None,
              "gaps": None, "generated": None, "path": None, "attempts": 0}
    if not host["enabled"]:
        result["error"] = "disabled in config"
        return result
    if options["dry_run"]:
        print(f"[dry-run] {host['name']}: "
              f"{shlex.join(ssh_command(host, remote_command(host)))}")
        result["ok"] = True
        return result

    command = remote_command(host)
    snapshot = None
    for attempt in range(host["retries"] + 1):
        result["attempts"] = attempt + 1
        try:
            snapshot = parse_snapshot(run_ssh(host, command))
            break
        except (RuntimeError, ValueError) as exc:
            result["error"] = str(exc)
            if attempt < host["retries"]:
                delay = min(host["retry_delay"] * (2 ** attempt), 60)
                if delay:
                    time.sleep(delay)
    if snapshot is None:
        return result

    snapshot["host"]["label"] = host["label"]
    snapshot["fleet_agent"] = {
        "version": AGENT_VERSION,
        "ssh_target": host["ssh"],
        "collected_at": now_iso(),
        "duration_ms": round((time.monotonic() - started) * 1000),
    }
    result["generated"] = snapshot["generated_at"]
    result["score"] = snapshot.get("summary", {}).get("score")
    result["gaps"] = snapshot.get("summary", {}).get("gaps")

    try:
        if options["save"]:
            result["path"] = str(save_snapshot(snapshot, host["save_dir"], host["name"]))
        if options["publish"]:
            publish_snapshot(options["url"], snapshot, options["token"])
    except (OSError, RuntimeError, ValueError) as exc:
        result["error"] = str(exc)
        return result
    result["ok"] = True
    return result


def print_results(results, options):
    print(f"{'HOST':<24} {'RESULT':<8} {'SCORE':>6} {'GAPS':>5}  DETAIL")
    for item in results:
        state = "ok" if item["ok"] else "FAILED"
        score = "-" if item["score"] is None else f"{item['score']}%"
        gaps = "-" if item["gaps"] is None else str(item["gaps"])
        detail = item["error"] or item["generated"] or ""
        if options["dry_run"] and item["ok"]:
            detail = "command printed"
        if options["verbose"] and item["error"]:
            detail = f"{detail} (attempts={item['attempts']})"
        print(f"{item['name']:<24} {state:<8} {score:>6} {gaps:>5}  {detail[:120]}")
    ok = sum(1 for item in results if item["ok"])
    target = options["url"] if options["publish"] else "dry-run" if options["dry_run"] else "publish disabled"
    action = "checked" if options["dry_run"] else "published"
    print(f"\n{ok}/{len(results)} hosts {action}; dashboard: {target}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default=str(DEFAULT_CONFIG), help="Fleet config JSON (default: ./fleet-agent.json).")
    parser.add_argument("--hosts", help="Comma-separated host names to poll (default: all enabled hosts).")
    parser.add_argument("--interval", type=int, default=0, metavar="SECONDS",
                        help="Repeat continuously every SECONDS (default: one run).")
    parser.add_argument("--parallel", type=int, help="Concurrent SSH connections (default: from config).")
    parser.add_argument("--url", help="Override the dashboard URL from the config.")
    parser.add_argument("--no-publish", action="store_true", help="Only save snapshots locally; do not POST to the dashboard.")
    parser.add_argument("--no-save", action="store_true", help="Do not save local copies under save_dir.")
    parser.add_argument("--dry-run", action="store_true", help="Print the SSH commands without connecting.")
    parser.add_argument("--list", action="store_true", help="List configured hosts and exit.")
    parser.add_argument("--check", action="store_true", help="Validate config and exit without polling.")
    parser.add_argument("--verbose", action="store_true", help="Include retry counts in the result summary.")
    args = parser.parse_args(argv)

    try:
        config, hosts = load_config(args.config)
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 2

    if args.list:
        for host in hosts:
            print(f"{host['name']:<24} {host['ssh']:<32} label={host['label']:<20} "
                  f"enabled={str(host['enabled']).lower()}")
        return 0

    if args.check:
        token = os.environ.get(config["ingest_token_env"], "")
        print(f"Config OK: {len(hosts)} hosts, dashboard {dashboard_url(config)}, "
              f"ingest token {'set' if token else 'MISSING'}")
        print(f"SSH: common_user={config['common_user'] or '-'}, "
              f"key={config['ssh_key'] or 'agent/default'}, "
              f"hosts_file={config['hosts_file'] or '-'}")
        print(f"SSH collector: {config['collector']} (checklist: {config['checklist']})")
        return 0

    if args.hosts:
        wanted = {name.strip() for name in args.hosts.split(",") if name.strip()}
        unknown = wanted - {host["name"] for host in hosts}
        if unknown:
            print(f"Unknown host(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        hosts = [host for host in hosts if host["name"] in wanted]
    hosts = [host for host in hosts if host["enabled"]]
    if not hosts:
        print("No enabled hosts to poll.", file=sys.stderr)
        return 1

    parallel = args.parallel or config["parallel"]
    if parallel < 1:
        print("--parallel must be >= 1", file=sys.stderr)
        return 2
    if args.interval < 0:
        print("--interval must be >= 0", file=sys.stderr)
        return 2
    if args.no_publish and args.no_save and not args.dry_run:
        print("--no-publish and --no-save together would discard every snapshot.", file=sys.stderr)
        return 2

    publish = not args.no_publish and not args.dry_run
    token = os.environ.get(config["ingest_token_env"], "") if publish else ""
    if publish and not token:
        print(f"Ingest token missing: set {config['ingest_token_env']} to publish snapshots.",
              file=sys.stderr)
        return 2
    options = {
        "url": (args.url or dashboard_url(config)).rstrip("/"),
        "publish": publish,
        "save": not args.no_save and not args.dry_run,
        "dry_run": args.dry_run,
        "token": token,
        "verbose": args.verbose,
    }

    def run_once():
        if not options["dry_run"]:
            print(f"Polling {len(hosts)} host(s) with {parallel} worker(s)...", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
            results = list(pool.map(lambda host: collect_host(host, options), hosts))
        print_results(results, options)
        return 0 if all(item["ok"] for item in results) else 1

    if args.interval:
        try:
            while True:
                run_once()
                print(f"Next poll in {args.interval}s (Ctrl-C to stop).", flush=True)
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\nStopped.", file=sys.stderr)
            return 0
    return run_once()


if __name__ == "__main__":
    sys.exit(main())
