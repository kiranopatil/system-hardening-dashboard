#!/usr/bin/env python3
"""Read-only, portable host evidence collector for the universal hardening checklist.

The control catalog lives in checklist.json. Each automated control has a check
key; collect.py maps that key to an adapter. Unknown keys are reported as
'unknown' instead of breaking the run, so the catalog can be extended on any
host without changing this file. No system configuration is modified.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import os
import platform
import re
import shutil
import socket
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from functools import wraps
from pathlib import Path
import concurrent.futures

ROOT = Path(__file__).resolve().parent
CATALOG_VERSION = "1.0.0"
COLLECTOR_VERSION = "1.0.0"

# Populated by collect() before any adapter runs.
HOST_TAGS = set()
CATALOG = {}


def is_macos():
    return bool(HOST_TAGS & {"darwin", "macos"})


def is_debian():
    return "debian" in HOST_TAGS


def is_rhel():
    return "rhel" in HOST_TAGS


def distro_family(system=None, os_id=None):
    system = (system or platform.system()).lower()
    if system == "darwin":
        return "macos"
    if system != "linux":
        return system
    os_id = (os_id or parse_os_release().get("ID") or "").lower()
    if os_id in ("debian", "raspbian", "ubuntu", "linuxmint", "pop", "elementary", "kali",
                 "mx", "devuan", "neon", "zorin", "parrot", "backbox"):
        return "debian"
    if os_id in ("rhel", "centos", "rocky", "almalinux", "fedora", "ol", "oraclelinux",
                 "scientific", "amzn", "clear", "photon", "eurolinux"):
        return "rhel"
    return os_id or "linux"


def platform_tags(system=None, os_id=None):
    system = (system or platform.system()).lower()
    family = distro_family(system, os_id)
    tags = {system, family}
    if system == "darwin":
        tags.add("macos")
    return sorted(tags)


PLATFORM_PROFILES = {
    "debian": ("Debian-family Linux", "apt, PAM, systemd, sysctl, ufw/nftables, AppArmor"),
    "rhel": ("RHEL-family Linux", "dnf/yum, firewalld, SELinux, PAM faillock, systemd timers"),
    "macos": ("macOS", "softwareupdate, fdesetup, pwpolicy, csrutil, socketfilterfw/pf, launchctl, tmutil"),
}


def platform_profile(family):
    name, adapters = PLATFORM_PROFILES.get(family, (family or "unknown", "generic read-only checks"))
    return {"family": family, "name": name, "adapters": adapters}


def make_result(status, detail="", evidence="", metrics=None):
    return {
        "status": status,
        "detail": detail,
        "evidence": str(evidence)[:1200],
        "metrics": metrics or {},
    }


def guarded(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except subprocess.TimeoutExpired:
            return make_result("unknown", "Check timed out")
        except Exception as exc:  # keep a bad adapter from losing the whole run
            return make_result("error", f"{type(exc).__name__}: {exc}")
    return wrapper


_WHICH_CACHE = {}
_RUN_CACHE = {}


def run(argv, timeout=8, cache=False):
    key = (tuple(argv), int(timeout), bool(cache))
    if cache and key in _RUN_CACHE:
        return _RUN_CACHE[key]
    proc = subprocess.run(
        list(argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if cache:
        _RUN_CACHE[key] = proc
    return proc


def combined(proc):
    text = (proc.stdout or "").strip()
    if not text:
        text = (proc.stderr or "").strip()
    return text


def read_text(path, default=""):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return default


_SERVICE_ACTIVE = {}
_SERVICE_ENABLED = {}


def which(name):
    if name not in _WHICH_CACHE:
        _WHICH_CACHE[name] = shutil.which(name)
    return _WHICH_CACHE[name]


def is_active(unit, timeout=6):
    if unit in _SERVICE_ACTIVE:
        return _SERVICE_ACTIVE[unit]
    exe = which("systemctl")
    if not exe:
        _SERVICE_ACTIVE[unit] = None
        return None
    proc = run([exe, "is-active", unit], timeout=timeout, cache=True)
    value = (proc.stdout or "").strip()
    result = value if value in ("active", "inactive", "failed", "unknown") else None
    _SERVICE_ACTIVE[unit] = result
    return result


def is_enabled(unit, timeout=6):
    if unit in _SERVICE_ENABLED:
        return _SERVICE_ENABLED[unit]
    exe = which("systemctl")
    if not exe:
        _SERVICE_ENABLED[unit] = None
        return None
    proc = run([exe, "is-enabled", unit], timeout=timeout, cache=True)
    result = (proc.stdout or "").strip() or None
    _SERVICE_ENABLED[unit] = result
    return result


def sysctl_value(key, timeout=6):
    exe = which("sysctl")
    if exe:
        proc = run([exe, "-n", key], timeout=timeout, cache=True)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    proc_path = Path("/proc/sys") / key.replace(".", "/")
    if proc_path.is_file():
        return read_text(proc_path).strip()
    return None


def sysctl_int(key, timeout=6):
    value = sysctl_value(key, timeout)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def pwpolicy_value(key, timeout=10):
    """Read an integer value from macOS pwpolicy -getglobalpolicy output."""
    exe = which("pwpolicy")
    if not exe:
        return None
    proc = run([exe, "-getglobalpolicy"], timeout=timeout)
    if proc.returncode != 0:
        return None
    match = re.search(r'"?%s"?\s*[:=]\s*"?(\d+)"?' % re.escape(key), proc.stdout)
    return int(match.group(1)) if match else None


def mac_launchd_running(label, timeout=8):
    launchctl = which("launchctl")
    if not launchctl:
        return False
    proc = run([launchctl, "list"], timeout=timeout)
    return label in proc.stdout


def ssh_setting(key, default=None, timeout=8):
    sshd = which("sshd") or "/usr/sbin/sshd"
    if Path(sshd).exists():
        proc = run([sshd, "-T"], timeout=timeout)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[0].lower() == key.lower():
                    return parts[1].strip()
    pattern = re.compile(r"^\s*" + re.escape(key) + r"\s+(\S+)", re.IGNORECASE)
    paths = [Path("/etc/ssh/sshd_config")]
    paths.extend(sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf")))
    for path in paths:
        for line in read_text(path).splitlines():
            if line.lstrip().startswith("#"):
                continue
            match = pattern.match(line)
            if match:
                return match.group(1)
    return default


def ssh_config_unreadable():
    """Drop-in files included at the top of sshd_config can override the main file."""
    return [str(path) for path in Path("/etc/ssh/sshd_config.d").glob("*.conf")
            if not os.access(path, os.R_OK)]


def parse_os_release():
    data = {}
    for line in read_text("/etc/os-release").splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            data[key] = value.strip().strip('"')
    return data


def tcp_listeners(timeout=10):
    cache_key = ("__tcp_listeners__", timeout)
    if cache_key in _RUN_CACHE:
        return _RUN_CACHE[cache_key]
    parsed = []
    ss = which("ss")
    if ss:
        proc = run([ss, "-lntH"], timeout=timeout, cache=True)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                cols = line.split()
                if len(cols) < 4:
                    continue
                local = cols[3]
                if ":" in local:
                    address, port = local.rsplit(":", 1)
                elif "." in local:
                    address, port = local.rsplit(".", 1)
                else:
                    continue
                parsed.append({"address": address, "port": port, "line": line.strip()})
            _RUN_CACHE[cache_key] = parsed
            return parsed
    lsof = which("lsof")
    if lsof:
        proc = run([lsof, "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=timeout, cache=True)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines()[1:]:
                cols = line.split()
                if len(cols) < 9:
                    continue
                local = cols[8]
                if ":" in local:
                    address, port = local.rsplit(":", 1)
                elif "." in local:
                    address, port = local.rsplit(".", 1)
                else:
                    continue
                parsed.append({"address": address, "port": port, "line": line.strip()})
            _RUN_CACHE[cache_key] = parsed
            return parsed
    netstat = which("netstat")
    if netstat:
        proc = run([netstat, "-an"], timeout=timeout, cache=True)
        for line in proc.stdout.splitlines():
            if "LISTEN" not in line.upper():
                continue
            cols = line.split()
            if len(cols) >= 4 and cols[-1].upper() == "LISTEN":
                address = cols[3]
                port = address.rsplit(".", 1)[-1]
                if port.isdigit():
                    parsed.append({"address": address, "port": port, "line": line.strip()})
    _RUN_CACHE[cache_key] = parsed
    return parsed


def pam_has(files, pattern):
    rx = re.compile(pattern, re.IGNORECASE)
    for path in files:
        for line in read_text(path).splitlines():
            if not line.lstrip().startswith("#") and rx.search(line):
                return True
    return False


# ---------------------------------------------------------------------------
# Access control
# ---------------------------------------------------------------------------

@guarded
def check_ssh_root_login():
    value = (ssh_setting("permitrootlogin", "prohibit-password") or "").lower()
    evidence = f"PermitRootLogin {value}"
    unreadable = ssh_config_unreadable()
    if unreadable:
        return make_result("unknown", "SSH drop-in configuration is not readable; effective settings cannot be confirmed.", evidence + "\nUnreadable: " + ", ".join(unreadable))
    if value == "no":
        return make_result("pass", "Direct root SSH login is disabled.", evidence)
    if value in ("prohibit-password", "without-password"):
        return make_result("warn", "Root login is allowed with a key; direct root access remains possible.", evidence)
    return make_result("fail", f"Unexpected PermitRootLogin value: {value or 'unknown'}.", evidence)


@guarded
def check_ssh_password_auth():
    password = (ssh_setting("passwordauthentication", "yes") or "").lower()
    kbd = (ssh_setting("kbdinteractiveauthentication", "yes") or "").lower()
    evidence = f"PasswordAuthentication {password}; KbdInteractiveAuthentication {kbd}"
    unreadable = ssh_config_unreadable()
    if unreadable:
        return make_result("unknown", "SSH drop-in configuration is not readable; effective settings cannot be confirmed.", evidence + "\nUnreadable: " + ", ".join(unreadable))
    if password == "no" and kbd == "no":
        return make_result("pass", "SSH password and keyboard-interactive authentication are disabled.", evidence)
    if password == "no":
        return make_result("warn", "Password auth is off, but keyboard-interactive auth may still accept passwords.", evidence)
    return make_result("fail", "SSH password authentication is enabled.", evidence)


@guarded
def check_empty_passwords():
    if is_macos():
        exe = which("dscl")
        if not exe:
            return make_result("unknown", "dscl is unavailable; local account passwords cannot be inspected.")
        proc = run([exe, ".", "-list", "/Users"], timeout=12)
        if proc.returncode != 0:
            return make_result("unknown", "dscl could not list local users.", combined(proc)[:300])
        users = [line.strip() for line in proc.stdout.splitlines() if line.strip() and not line.startswith("_")]
        empty = []
        for user in users:
            found = run([exe, ".", "-read", f"/Users/{user}", "Password"], timeout=8)
            value = combined(found)
            if value and not re.search(r"Password:\s*(\*|\s*$)", value):
                continue
            if found.returncode == 0 and re.search(r"Password:\s*$", found.stdout):
                empty.append(user)
        if empty:
            return make_result("fail", f"Accounts with empty passwords: {', '.join(empty)}.", f"{len(empty)} empty-password account(s)")
        return make_result("pass", "No empty local passwords were reported by Open Directory.", f"Inspected {len(users)} local accounts")
    shadow = Path("/etc/shadow")
    try:
        lines = shadow.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return make_result("unknown", f"/etc/shadow is not readable ({exc.strerror}); run the collector as root for this check.")
    empty = []
    for line in lines:
        fields = line.split(":")
        if len(fields) > 1 and fields[1] == "":
            empty.append(fields[0])
    if empty:
        return make_result("fail", f"Accounts with empty passwords: {', '.join(empty)}.", f"{len(empty)} empty-password account(s)", {"empty_password_accounts": len(empty)})
    return make_result("pass", "No local account has an empty password.", f"Inspected {len(lines)} shadow entries.")


@guarded
def check_password_max_age():
    if is_macos():
        minutes = pwpolicy_value("minutesUntilPasswordExpires")
        if minutes is None:
            return make_result("unknown", "macOS password expiry policy could not be read with pwpolicy.")
        days = round(minutes / 1440)
        evidence = f"minutesUntilPasswordExpires={minutes} ({days} day(s))"
        if days == 0:
            return make_result("fail", "macOS passwords never expire.", evidence, {"pass_max_days": 0})
        return make_result("pass" if days <= 365 else "fail", f"macOS password maximum age is {days} day(s).", evidence, {"pass_max_days": days})
    text = read_text("/etc/login.defs")
    match = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", text, re.MULTILINE)
    if not match:
        return make_result("unknown", "PASS_MAX_DAYS was not found in /etc/login.defs.")
    days = int(match.group(1))
    result = make_result("pass" if days <= 365 else "fail", f"PASS_MAX_DAYS is {days} day(s).", match.group(0), {"pass_max_days": days})
    return result


@guarded
def check_password_complexity():
    if is_macos():
        minlen = pwpolicy_value("minLength")
        alpha = pwpolicy_value("requiresAlpha")
        numeric = pwpolicy_value("requiresNumeric")
        if minlen is None:
            return make_result("unknown", "macOS password policy could not be read with pwpolicy.")
        evidence = f"minLength={minlen}; requiresAlpha={alpha}; requiresNumeric={numeric}"
        if minlen >= 12 and alpha and numeric:
            return make_result("pass", "macOS password complexity policy is enforced.", evidence, {"minlen": minlen})
        return make_result("fail", "macOS password complexity policy is too weak.", evidence, {"minlen": minlen})
    files = ["/etc/pam.d/common-password", "/etc/pam.d/system-password", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"]
    found = False
    minlen = None
    evidence_lines = []
    rx_pwquality = re.compile(r"pam_(pwquality|cracklib)\.so", re.IGNORECASE)
    for path in files:
        for line in read_text(path).splitlines():
            if line.lstrip().startswith("#"):
                continue
            if rx_pwquality.search(line):
                found = True
                evidence_lines.append(f"{Path(path).name}: {line.strip()}")
                length = re.search(r"minlen=(\d+)", line)
                if length:
                    minlen = int(length.group(1))
    if not found:
        return make_result("fail", "No password complexity module was found in the PAM stack.", "No pam_pwquality/pam_cracklib entry")
    if minlen is not None and minlen < 12:
        return make_result("warn", f"Complexity module is present but minlen={minlen} is below 12.", "\n".join(evidence_lines), {"minlen": minlen})
    return make_result("pass", "Password complexity module is present.", "\n".join(evidence_lines), {"minlen": minlen})


@guarded
def check_login_lockout():
    if is_macos():
        attempts = pwpolicy_value("maxFailedAttempts")
        reset = pwpolicy_value("minutesUntilFailedLoginReset")
        if attempts is None:
            return make_result("unknown", "macOS lockout policy could not be read with pwpolicy.")
        evidence = f"maxFailedAttempts={attempts}; minutesUntilFailedLoginReset={reset}"
        if attempts > 0:
            return make_result("pass", "macOS failed-login lockout is configured.", evidence, {"max_failed_attempts": attempts})
        return make_result("fail", "macOS failed-login lockout is not configured.", evidence, {"max_failed_attempts": attempts})
    auth_files = ["/etc/pam.d/common-auth", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"]
    account_files = ["/etc/pam.d/common-account", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"]
    pattern = r"pam_(faillock|tally2)\.so"
    in_auth = pam_has(auth_files, pattern)
    in_account = pam_has(account_files, pattern)
    evidence = f"auth stack: {'yes' if in_auth else 'no'}; account stack: {'yes' if in_account else 'no'}"
    if in_auth and in_account:
        return make_result("pass", "Failed-login lockout is configured in the PAM stacks.", evidence)
    if in_auth or in_account:
        return make_result("warn", "Lockout module is only partially configured.", evidence)
    return make_result("fail", "No failed-login lockout module was found.", evidence)


@guarded
def check_single_uid0():
    uid0 = []
    for line in read_text("/etc/passwd").splitlines():
        fields = line.split(":")
        if len(fields) > 2 and fields[2] == "0":
            uid0.append(fields[0])
    if uid0 == ["root"]:
        return make_result("pass", "Only the root account has UID 0.", "UID 0: root")
    if not uid0:
        return make_result("warn", "No UID 0 account was found; inspect /etc/passwd.", "UID 0: none")
    return make_result("fail", f"Unexpected UID 0 accounts: {', '.join(uid0)}.", f"UID 0: {', '.join(uid0)}", {"uid0_accounts": len(uid0)})


@guarded
def check_mfa_remote():
    return make_result("manual", "Verify MFA on every administrative remote path (VPN, bastion, console, identity provider).")


# ---------------------------------------------------------------------------
# Network and perimeter
# ---------------------------------------------------------------------------

@guarded
def check_firewall_enabled():
    if is_macos():
        evidence = []
        socketfilter = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        if Path(socketfilter).exists():
            proc = run([socketfilter, "--getglobalstate"], timeout=8)
            text = proc.stdout.strip()
            if "enabled" in text.lower():
                return make_result("pass", "macOS Application Firewall is enabled.", text, {"firewall": "application firewall"})
            evidence.append(text or "application firewall: off")
        pfctl = which("pfctl")
        if pfctl:
            proc = run([pfctl, "-s", "info"], timeout=8)
            text = proc.stdout.strip()
            if "Status: Enabled" in text:
                return make_result("pass", "macOS packet filter (pf) is enabled.", text[:400], {"firewall": "pf"})
            evidence.append("pf: disabled")
        return make_result("fail", "No macOS firewall is enabled.", "\n".join(evidence))
    evidence = []
    ufw = which("ufw")
    if ufw:
        proc = run([ufw, "status"], timeout=8)
        if proc.returncode == 0 and "Status: active" in proc.stdout:
            return make_result("pass", "ufw is active.", proc.stdout.strip()[:400], {"firewall": "ufw"})
        evidence.append("ufw: inactive or unavailable")
    nft = which("nft")
    if nft:
        proc = run([nft, "list", "ruleset"], timeout=8)
        if proc.returncode == 0 and proc.stdout.strip():
            return make_result("pass", "nftables ruleset is loaded.", "nftables ruleset present", {"firewall": "nftables"})
        evidence.append("nft: no ruleset loaded")
    iptables = which("iptables")
    if iptables:
        proc = run([iptables, "-S"], timeout=8)
        if proc.returncode == 0 and len([line for line in proc.stdout.splitlines() if line.strip()]) > 3:
            return make_result("pass", "iptables rules are present.", "iptables rules present", {"firewall": "iptables"})
        evidence.append("iptables: no custom rules detected")
    firewalld = which("firewall-cmd")
    if firewalld:
        proc = run([firewalld, "--state"], timeout=8)
        if "running" in proc.stdout.lower():
            return make_result("pass", "firewalld is running.", proc.stdout.strip(), {"firewall": "firewalld"})
        evidence.append("firewalld: not running")
    return make_result("fail", "No active host firewall was detected.", "\n".join(evidence))


@guarded
def check_firewall_default_deny():
    if is_macos():
        socketfilter = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        blockall = ""
        if Path(socketfilter).exists():
            proc = run([socketfilter, "--getblockall"], timeout=8)
            blockall = proc.stdout.strip()
            if "enabled" in blockall.lower():
                return make_result("pass", "macOS firewall is in block-all mode.", blockall)
        pfctl = which("pfctl")
        if pfctl:
            proc = run([pfctl, "-s", "rules"], timeout=8)
            rules = proc.stdout.strip()
            if re.search(r"^block", rules, re.MULTILINE) and not re.search(r"^pass\s+in\s+all", rules, re.MULTILINE | re.IGNORECASE):
                return make_result("pass", "pf default rules block unsolicited inbound traffic.", rules[:400])
        return make_result("warn", "macOS firewall is not in block-all mode; review allowed apps and pf rules.", blockall or "no block-all policy detected")
    ufw = which("ufw")
    if ufw:
        proc = run([ufw, "status", "verbose"], timeout=8)
        if proc.returncode == 0:
            match = re.search(r"Default:\s*(\w+)\s*\(incoming\)", proc.stdout)
            if match:
                value = match.group(1).lower()
                return make_result("pass" if value == "deny" else "fail", f"ufw default incoming policy is {value}.", match.group(0))
    nft = which("nft")
    if nft:
        proc = run([nft, "list", "ruleset"], timeout=8)
        if proc.returncode == 0:
            policies = re.findall(r"policy\s+(accept|drop|reject);", proc.stdout)
            if policies:
                clean = all(item != "accept" for item in policies)
                return make_result("pass" if clean else "fail", f"nftables chain policies: {', '.join(sorted(set(policies)))}.", "\n".join(policies[:8]))
            if not proc.stdout.strip():
                return make_result("fail", "nftables is installed but no ruleset is loaded.", "empty ruleset")
    iptables = which("iptables")
    if iptables:
        proc = run([iptables, "-P", "INPUT"], timeout=8)
        if proc.returncode == 0:
            value = (proc.stdout or "").strip()
            return make_result("pass" if "DROP" in value.upper() else "fail", f"iptables INPUT policy: {value}.", value)
    if which("ufw") or which("nft") or which("iptables") or which("firewall-cmd"):
        return make_result("unknown", "A firewall tool is present but its default policy could not be read.")
    return make_result("fail", "No host firewall policy source was found.", "no firewall tooling detected")


@guarded
def check_rpcbind():
    if is_macos():
        listeners = [item for item in tcp_listeners() if item["port"] == "111"]
        if listeners:
            return make_result("fail", "A portmap/RPC listener is present on TCP port 111.", "\n".join(item["line"] for item in listeners))
        return make_result("pass", "No RPC portmap listener was found.", "port 111: no listener")
    for unit in ("rpcbind", "portmap"):
        state = is_active(unit)
        if state == "active":
            return make_result("fail", f"{unit} is running and exposes RPC endpoint mapping.", f"systemctl is-active {unit}: active", {"unit": unit})
    listeners = [item for item in tcp_listeners() if item["port"] == "111"]
    if listeners:
        return make_result("fail", "A listener is present on TCP port 111 (portmap).", "\n".join(item["line"] for item in listeners))
    return make_result("pass", "No RPC portmap service or listener was found.", "port 111: no listener")


@guarded
def check_remote_desktop_exposure():
    ports = {"3389", "5900", "5901", "5902", "5903"}
    exposed = []
    loopback_only = []
    for item in tcp_listeners():
        if item["port"] in ports:
            address = item["address"]
            if re.match(r"^(127\.|::1|\[::1\])", address):
                loopback_only.append(item["line"])
            else:
                exposed.append(item["line"])
    if exposed:
        return make_result("fail", "Remote desktop is listening on a non-loopback address.", "\n".join(exposed), {"exposed_listeners": len(exposed)})
    if loopback_only:
        return make_result("pass", "Remote desktop is restricted to loopback.", "\n".join(loopback_only))
    return make_result("pass", "No VNC/RDP listener was found.", "no remote desktop listeners")


@guarded
def check_discovery_services():
    if is_macos():
        return make_result("not_applicable", "mDNSResponder is built into macOS; assess discovery exposure through network policy rather than disabling it.", "macOS mDNSResponder")
    state = is_active("avahi-daemon")
    if state == "active":
        return make_result("warn", "mDNS/DNS-SD discovery is running; disable it on server hosts if not required.", "avahi-daemon: active", {"unit": "avahi-daemon"})
    return make_result("pass", "No mDNS/DNS-SD discovery daemon is active.", f"avahi-daemon: {state or 'not found'}")


@guarded
def check_rp_filter():
    if is_macos():
        return make_result("not_applicable", "Linux reverse-path filtering has no direct macOS equivalent.", "macOS network stack")
    values = {
        "all": sysctl_int("net.ipv4.conf.all.rp_filter"),
        "default": sysctl_int("net.ipv4.conf.default.rp_filter"),
    }
    evidence = "\n".join(f"{key}: {value}" for key, value in values.items())
    enabled = [value for value in values.values() if value is not None and value >= 1]
    if len(enabled) == 2:
        return make_result("pass", "Reverse path filtering is enabled.", evidence, values)
    if enabled:
        return make_result("warn", "Reverse path filtering is only partially enabled.", evidence, values)
    return make_result("fail", "Reverse path filtering is disabled or unreadable.", evidence, values)


@guarded
def check_icmp_redirects():
    if is_macos():
        return make_result("not_applicable", "Linux ICMP redirect sysctls do not apply to macOS.", "macOS network stack")
    keys = [
        "net.ipv4.conf.all.accept_redirects",
        "net.ipv4.conf.default.accept_redirects",
        "net.ipv4.conf.all.send_redirects",
        "net.ipv4.conf.default.send_redirects",
    ]
    values = {key: sysctl_int(key) for key in keys}
    evidence = "\n".join(f"{key} = {value}" for key, value in values.items())
    accepting = [key for key, value in values.items() if "accept_redirects" in key and value == 1]
    sending = [key for key, value in values.items() if "send_redirects" in key and value == 1]
    if accepting:
        return make_result("fail", f"ICMP redirects are accepted ({', '.join(accepting)}).", evidence, values)
    if sending:
        return make_result("warn", f"ICMP redirects may still be sent ({', '.join(sending)}).", evidence, values)
    return make_result("pass", "ICMP redirects are neither accepted nor sent.", evidence, values)


@guarded
def check_tcp_syncookies():
    if is_macos():
        return make_result("not_applicable", "Linux SYN-cookie sysctl does not apply to macOS.", "macOS TCP stack")
    value = sysctl_int("net.ipv4.tcp_syncookies")
    if value == 1:
        return make_result("pass", "TCP SYN cookies are enabled.", f"net.ipv4.tcp_syncookies = {value}", {"tcp_syncookies": value})
    return make_result("fail", "TCP SYN cookies are not enabled.", f"net.ipv4.tcp_syncookies = {value}", {"tcp_syncookies": value})


# ---------------------------------------------------------------------------
# Patch and platform
# ---------------------------------------------------------------------------

@guarded
def check_os_supported():
    floors = CATALOG.get("catalog", {}).get("support_floors", {})
    if is_macos():
        sw_vers = which("sw_vers")
        version = run([sw_vers, "-productVersion"], timeout=8).stdout.strip() if sw_vers else ""
        major_match = re.match(r"(\d+)", version)
        major = int(major_match.group(1)) if major_match else None
        floor = floors.get("macos", 14)
        evidence = f"macOS {version} (support floor configured: {floor})"
        if major is None:
            return make_result("unknown", "macOS version could not be determined.", evidence)
        if major >= floor:
            return make_result("pass", "macOS release is within the configured support window.", evidence, {"os_id": "macos", "major": major})
        return make_result("fail", f"macOS {version} is below the configured support floor {floor}.", evidence, {"os_id": "macos", "major": major})
    info = parse_os_release()
    os_id = (info.get("ID") or platform.system()).lower()
    version = info.get("VERSION_ID") or ""
    major_match = re.match(r"(\d+)", version)
    major = int(major_match.group(1)) if major_match else None
    evidence = f"{info.get('PRETTY_NAME', platform.platform())} (ID={os_id}, VERSION_ID={version})"
    if os_id in floors:
        floor = floors[os_id]
        if floor == 0 or (major is not None and major >= floor):
            return make_result("pass", "The OS release is within the configured support window.", evidence, {"os_id": os_id, "major": major})
        return make_result("fail", f"{os_id} {version} is below the configured support floor {floor}.", evidence, {"os_id": os_id, "major": major})
    return make_result("unknown", f"No lifecycle rule for OS id '{os_id}'; verify support with the vendor.", evidence)


@guarded
def check_security_updates():
    if is_macos():
        softwareupdate = which("softwareupdate")
        if not softwareupdate:
            return make_result("unknown", "softwareupdate is unavailable; macOS patch status cannot be read.")
        proc = run([softwareupdate, "--list"], timeout=120)
        if proc.returncode != 0:
            return make_result("unknown", "softwareupdate could not list available updates.", combined(proc)[:400])
        text = proc.stdout
        if "No new software available" in text:
            return make_result("pass", "No macOS software updates are pending.", text.strip()[:400])
        labels = [line.split(":", 1)[1].strip() for line in text.splitlines() if line.strip().startswith("Label:")]
        return make_result("warn", f"{len(labels)} macOS update(s) are available; confirm which contain security fixes.", "\n".join(labels[:10]), {"available_updates": len(labels)})
    if is_rhel():
        dnf = which("dnf") or which("yum")
        if not dnf:
            return make_result("unknown", "Neither dnf nor yum is available for security update checks.")
        proc = run([dnf, "-q", "check-update", "--security"], timeout=120)
        output = (proc.stdout or "").strip()
        if proc.returncode == 0:
            return make_result("pass", "No RHEL-family security updates are pending.", output[:400] or "no security updates", {"security_patches": 0})
        if proc.returncode == 100:
            packages = [line.split()[0] for line in output.splitlines() if line.strip() and not line.startswith("Last metadata")]
            return make_result("fail", f"{len(packages)} security update(s) are pending.", "\n".join(packages[:10]), {"security_patches": len(packages)})
        return make_result("unknown", "Security update query failed.", combined(proc)[:400])
    apt_get = which("apt-get")
    if not apt_get:
        return make_result("unknown", "APT is not available; no package-manager adapter for this host.")
    env = dict(os.environ, LC_ALL="C", LANG="C", DEBIAN_FRONTEND="noninteractive")
    proc = subprocess.run(
        [apt_get, "-s", "-o", "APT::Get::Show-Versions=1", "upgrade"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        errors="replace", timeout=40, check=False, env=env,
    )
    if proc.returncode != 0:
        return make_result("unknown", "APT upgrade simulation failed.", combined(proc)[:400])
    security, other = [], []
    pattern = re.compile(r"^Inst\s+(\S+).*?\((\S+)\s+([^)]*)\)", re.MULTILINE)
    for match in pattern.finditer(proc.stdout):
        name, _, origin = match.groups()
        entry = f"{name} [{origin.strip()}]"
        if "security" in origin.lower():
            security.append(entry)
        else:
            other.append(entry)
    metrics = {"security_patches": len(security), "other_updates": len(other)}
    if security:
        return make_result("fail", f"{len(security)} security update(s) are pending.", "\n".join(security[:10]), metrics)
    return make_result("pass", "No security updates are pending.", f"Security: 0; other updates: {len(other)}", metrics)


@guarded
def check_auto_updates():
    if is_macos():
        softwareupdate = which("softwareupdate")
        if not softwareupdate:
            return make_result("unknown", "softwareupdate is unavailable; automatic update state cannot be read.")
        proc = run([softwareupdate, "--schedule"], timeout=20)
        text = proc.stdout.strip()
        if "on" in text.lower():
            return make_result("pass", "macOS automatic update checking is enabled.", text)
        return make_result("fail", "macOS automatic update checking is disabled.", text or "no schedule output")
    if is_rhel():
        enabled = is_enabled("dnf-automatic.timer") or is_enabled("yum-cron")
        if enabled == "enabled":
            return make_result("pass", "RHEL-family automatic updates are enabled.", f"unit={enabled}", {"unit": enabled})
        return make_result("fail", "No dnf-automatic or yum-cron service is enabled.", f"dnf-automatic.timer={is_enabled('dnf-automatic.timer')}; yum-cron={is_enabled('yum-cron')}")
    config_paths = [Path("/etc/apt/apt.conf.d/20auto-upgrades"), Path("/etc/apt/apt.conf.d/20unattended-upgrades")]
    text = "\n".join(read_text(path) for path in config_paths)
    unattended = re.search(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', text)
    timer = is_enabled("apt-daily-upgrade.timer")
    dnf_timer = is_enabled("dnf-automatic.timer") or is_enabled("yum-cron")
    if unattended and unattended.group(1) == "1" and timer == "enabled":
        return make_result("pass", "Unattended security upgrades are configured and the timer is enabled.", f"Unattended-Upgrade=1; timer={timer}")
    if timer == "enabled" or dnf_timer == "enabled":
        return make_result("warn", "An update timer is enabled but an explicit unattended-upgrades policy was not confirmed.", f"apt timer={timer}; dnf/yum timer={dnf_timer}")
    if which("apt-get"):
        return make_result("fail", "No automatic security update mechanism was detected.", f"apt timer={timer}; config={'missing' if not text else 'present'}")
    return make_result("unknown", "No supported package-manager automation adapter for this host.")


@guarded
def check_pending_reboot():
    if is_macos():
        softwareupdate = which("softwareupdate")
        if softwareupdate:
            proc = run([softwareupdate, "--list"], timeout=120)
            if "restart" in proc.stdout.lower():
                return make_result("warn", "An available macOS update requires a restart.", proc.stdout.strip()[:400])
        return make_result("pass", "No macOS restart-required indicator was found.", "softwareupdate restart flag: absent")
    markers = [Path("/var/run/reboot-required"), Path("/run/reboot-required")]
    found = [str(path) for path in markers if path.exists()]
    if found:
        return make_result("warn", "A reboot is pending; running services may still use old code.", "\n".join(found))
    return make_result("pass", "No reboot-required marker is present.", "no reboot marker")


@guarded
def check_kernel_hardening():
    if is_macos():
        return make_result("not_applicable", "Linux kernel hardening sysctls do not apply; macOS uses SIP and sandboxing instead.", "macOS platform")
    values = {
        "kernel.randomize_va_space": sysctl_int("kernel.randomize_va_space"),
        "fs.protected_symlinks": sysctl_int("fs.protected_symlinks"),
        "fs.protected_hardlinks": sysctl_int("fs.protected_hardlinks"),
    }
    evidence = "\n".join(f"{key} = {value}" for key, value in values.items())
    expected = {"kernel.randomize_va_space": 2, "fs.protected_symlinks": 1, "fs.protected_hardlinks": 1}
    gaps = [key for key, value in expected.items() if values[key] != value]
    if not gaps:
        return make_result("pass", "Core kernel hardening sysctls are enabled.", evidence, values)
    if values["kernel.randomize_va_space"] != 2:
        return make_result("fail", f"ASLR is not at full strength ({values['kernel.randomize_va_space']}).", evidence, values)
    return make_result("warn", f"Filesystem protections need review: {', '.join(gaps)}.", evidence, values)


@guarded
def check_disk_encryption():
    if is_macos():
        fdesetup = which("fdesetup")
        if not fdesetup:
            return make_result("unknown", "fdesetup is unavailable; FileVault state cannot be read.")
        proc = run([fdesetup, "status"], timeout=20)
        text = proc.stdout.strip()
        if "FileVault is On" in text:
            return make_result("pass", "FileVault is enabled.", text, {"encryption": "FileVault"})
        if "FileVault is Off" in text:
            return make_result("fail", "FileVault is disabled.", text, {"encryption": "FileVault"})
        return make_result("unknown", "FileVault status could not be determined.", text or combined(proc)[:300])
    evidence_lines = []
    lsblk = which("lsblk")
    encrypted = False
    if lsblk:
        proc = run([lsblk, "-no", "TYPE,MOUNTPOINT"], timeout=10)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                fields = line.split()
                if len(fields) >= 2 and fields[0] == "crypt" and fields[1] in ("/", "/home"):
                    encrypted = True
                evidence_lines.append(line.strip())
    dmsetup = which("dmsetup")
    if dmsetup:
        proc = run([dmsetup, "ls", "--target", "crypt"], timeout=8)
        if proc.returncode == 0 and proc.stdout.strip():
            encrypted = True
            evidence_lines.append("dmsetup crypt targets: " + proc.stdout.strip().replace("\n", ", "))
    if encrypted:
        return make_result("pass", "An encrypted block device was detected.", "\n".join(evidence_lines[:12]))
    cmdline = read_text("/proc/cmdline")
    if "crypt" in cmdline.lower():
        return make_result("pass", "Kernel command line indicates an encrypted root.", cmdline.strip()[:400])
    return make_result("warn", "No encrypted mounted volume was detected; confirm whether a risk-accepted exception applies.", "\n".join(evidence_lines[:12]) or "no crypt devices found")


# ---------------------------------------------------------------------------
# Logging and detection
# ---------------------------------------------------------------------------

@guarded
def check_audit_logging():
    if is_macos():
        if mac_launchd_running("com.apple.auditd") or Path("/var/audit").is_dir():
            return make_result("pass", "macOS audit/unified logging facilities are present.", "launchd auditd job or /var/audit found", {"logging": "unified/audit"})
        return make_result("warn", "macOS legacy audit service is not visible; verify unified log forwarding.", "no auditd job or /var/audit")
    auditd = which("auditd")
    state = is_active("auditd")
    if auditd and state == "active":
        return make_result("pass", "auditd is active.", "auditd: active")
    if auditd:
        return make_result("fail", "auditd is installed but not active.", f"auditd: {state}")
    return make_result("fail", "No audit subsystem was detected.", "auditd executable: not found")


@guarded
def check_log_retention():
    if is_macos():
        store = Path("/var/db/diagnostics")
        if store.is_dir():
            return make_result("pass", "macOS unified logging store is present.", f"{store} exists")
        return make_result("warn", "Unified logging store was not found; verify log retention and forwarding.", "no /var/db/diagnostics")
    paths = [Path("/etc/systemd/journald.conf")]
    paths.extend(sorted(Path("/etc/systemd/journald.conf.d").glob("*.conf")))
    storage = None
    for path in paths:
        match = re.search(r"^\s*Storage\s*=\s*(\w+)", read_text(path), re.MULTILINE)
        if match:
            storage = match.group(1)
    journal_dir = Path("/var/log/journal")
    if storage == "persistent" or (storage == "auto" and journal_dir.is_dir()):
        return make_result("pass", "Journal storage is persistent.", f"Storage={storage}; /var/log/journal={journal_dir.is_dir()}")
    return make_result("fail", "Journal storage is volatile; logs may be lost on reboot.", f"Storage={storage or 'default (auto)'}; /var/log/journal={journal_dir.is_dir()}")


@guarded
def check_time_sync():
    if is_macos():
        systemsetup = which("systemsetup")
        if not systemsetup:
            return make_result("unknown", "systemsetup is unavailable; network time state cannot be read.")
        proc = run([systemsetup, "-getusingnetworktime"], timeout=15)
        text = proc.stdout.strip()
        if "on" in text.lower():
            return make_result("pass", "macOS network time synchronization is enabled.", text)
        return make_result("fail", "macOS network time synchronization is disabled.", text or "no output")
    for unit in ("systemd-timesyncd", "chrony", "chronyd", "ntpd"):
        if is_active(unit) == "active":
            return make_result("pass", f"Time synchronization is active via {unit}.", f"{unit}: active", {"source": unit})
    timedatectl = which("timedatectl")
    if timedatectl:
        proc = run([timedatectl, "show", "-p", "NTPSynchronized"], timeout=8)
        if "yes" in proc.stdout.lower():
            return make_result("pass", "NTP synchronisation is reported as active.", proc.stdout.strip())
    return make_result("fail", "No active time synchronization service was detected.")


@guarded
def check_auth_logging():
    if is_macos():
        if Path("/var/db/diagnostics").is_dir() or which("log"):
            return make_result("pass", "macOS unified logging records authentication events.", "unified logging available")
        return make_result("warn", "No macOS log store was detected.", "unified logging not found")
    if is_active("systemd-journald") == "active":
        return make_result("pass", "systemd-journald is recording authentication events.", "systemd-journald: active")
    for path in ("/var/log/auth.log", "/var/log/secure"):
        candidate = Path(path)
        if candidate.is_file() and candidate.stat().st_size > 0:
            return make_result("pass", f"Authentication log is present at {path}.", path)
    return make_result("fail", "No authentication log sink was detected.")


@guarded
def check_integrity_monitoring():
    for name in ("aide", "tripwire", "samhain"):
        if which(name):
            return make_result("pass", f"{name} is installed; verify baseline and alerting.", f"{name}: installed", {"tool": name})
    return make_result("fail", "No file integrity monitoring tool was detected.")


# ---------------------------------------------------------------------------
# Filesystem and process
# ---------------------------------------------------------------------------

@guarded
def check_critical_file_perms():
    problems, evidence = [], []
    if is_macos():
        expectations = [
            ("/etc/sudoers", lambda m: not (m & 0o022)),
            ("/etc/passwd", lambda m: not (m & 0o022)),
            ("/var/root", lambda m: not (m & 0o077)),
        ]
        for path, predicate in expectations:
            candidate = Path(path)
            if not candidate.exists():
                evidence.append(f"{path}: not present")
                continue
            mode = stat.S_IMODE(candidate.stat().st_mode)
            evidence.append(f"{path}: {oct(mode)}")
            if not predicate(mode):
                problems.append(f"{path} mode {oct(mode)}")
        if problems:
            return make_result("fail", f"Unsafe permissions: {', '.join(problems)}.", "\n".join(evidence))
        return make_result("pass", "Critical macOS files have restrictive permissions.", "\n".join(evidence))
    expectations = [
        # Shadow may be group-readable by the shadow group, but never world-readable or group-writable.
        ("/etc/shadow", lambda m: not (m & 0o027)),
        ("/etc/sudoers", lambda m: not (m & 0o022)),
        ("/root", lambda m: not (m & 0o077)),
    ]
    for path, predicate in expectations:
        candidate = Path(path)
        if not candidate.exists():
            evidence.append(f"{path}: not present")
            continue
        mode = stat.S_IMODE(candidate.stat().st_mode)
        evidence.append(f"{path}: {oct(mode)}")
        if not predicate(mode):
            problems.append(f"{path} mode {oct(mode)}")
    if problems:
        return make_result("fail", f"Unsafe permissions: {', '.join(problems)}.", "\n".join(evidence))
    return make_result("pass", "Critical files have restrictive permissions.", "\n".join(evidence))


@guarded
def check_world_writable_dirs():
    find = which("find")
    if not find:
        return make_result("unknown", "find is unavailable; cannot scan world-writable directories.")
    proc = run([find, "/", "-xdev", "-type", "d", "-perm", "-002", "!", "-perm", "-1000", "-print"], timeout=25)
    if proc.returncode != 0 and not proc.stdout.strip() and "Permission denied" not in proc.stderr:
        return make_result("unknown", "Directory scan failed.", combined(proc)[:300])
    entries = [line for line in proc.stdout.splitlines() if line.strip()]
    if entries:
        return make_result("fail", f"{len(entries)} world-writable directory(ies) without a sticky bit.", "\n".join(entries[:10]), {"count": len(entries)})
    denied = [line for line in proc.stderr.splitlines() if "Permission denied" in line]
    if denied:
        return make_result("warn", f"No findings in readable paths; {len(denied)} path(s) could not be inspected.", "\n".join(denied[:5]), {"unreadable_paths": len(denied)})
    if proc.returncode != 0:
        return make_result("unknown", "Directory scan did not complete.", combined(proc)[:300])
    return make_result("pass", "No world-writable directory lacks a sticky bit.", "scan completed with no findings")


@guarded
def check_mandatory_access_control():
    if is_macos():
        csrutil = which("csrutil")
        if not csrutil:
            return make_result("unknown", "csrutil is unavailable; System Integrity Protection state cannot be read.")
        proc = run([csrutil, "status"], timeout=15)
        text = proc.stdout.strip()
        if "enabled" in text.lower():
            return make_result("pass", "System Integrity Protection is enabled.", text, {"mac": "SIP"})
        return make_result("fail", "System Integrity Protection is disabled.", text, {"mac": "SIP"})
    aa_status = which("aa-status")
    if aa_status:
        proc = run([aa_status, "--enabled"], timeout=8)
        if proc.returncode == 0:
            return make_result("pass", "AppArmor is enabled.", "aa-status --enabled: success", {"mac": "apparmor"})
    getenforce = which("getenforce")
    if getenforce:
        proc = run([getenforce], timeout=8)
        value = proc.stdout.strip()
        if value.lower() == "enforcing":
            return make_result("pass", "SELinux is in enforcing mode.", value, {"mac": "selinux"})
        return make_result("fail", f"SELinux is not enforcing ({value or 'unknown'}).", value)
    return make_result("fail", "Neither AppArmor nor SELinux is active.", "no MAC subsystem detected")


@guarded
def check_setuid_inventory():
    find = which("find")
    if not find:
        return make_result("unknown", "find is unavailable; cannot enumerate setuid binaries.")
    proc = run([find, "/", "-xdev", "-type", "f", "-perm", "-4000", "-print"], timeout=25)
    entries = [line for line in proc.stdout.splitlines() if line.strip()]
    baseline = Path("/etc/hardening/setuid.baseline")
    if baseline.is_file():
        expected = set(read_text(baseline).splitlines())
        extra = sorted(set(entries) - expected)
        if not extra:
            return make_result("pass", "Setuid inventory matches the recorded baseline.", f"{len(entries)} setuid binaries; baseline matches")
        return make_result("fail", f"{len(extra)} setuid binary(ies) are not in the baseline.", "\n".join(extra[:10]), {"count": len(entries), "unexpected": len(extra)})
    return make_result("warn", f"Found {len(entries)} setuid binaries but no baseline exists for comparison.", "\n".join(entries[:10]), {"count": len(entries)})


@guarded
def check_secure_boot():
    if is_macos():
        csrutil = which("csrutil")
        if not csrutil:
            return make_result("unknown", "csrutil is unavailable; authenticated boot state cannot be read.")
        proc = run([csrutil, "authenticated-root", "status"], timeout=15)
        text = proc.stdout.strip()
        if "enabled" in text.lower():
            return make_result("pass", "macOS authenticated root is enabled.", text, {"boot": "authenticated-root"})
        sip = run([csrutil, "status"], timeout=15).stdout.strip()
        if "enabled" in sip.lower():
            return make_result("warn", "Authenticated root is not enabled; System Integrity Protection is active.", f"{text}\n{sip}")
        return make_result("fail", "macOS boot protections are disabled.", f"{text}\n{sip}")
    if not Path("/sys/firmware/efi").is_dir():
        return make_result("not_applicable", "Host has no UEFI firmware interface; verified boot is platform-specific.", "/sys/firmware/efi: absent")
    mokutil = which("mokutil")
    if mokutil:
        proc = run([mokutil, "--sb-state"], timeout=8)
        text = proc.stdout.strip()
        if "enabled" in text.lower():
            return make_result("pass", "Secure Boot is enabled.", text)
        if "disabled" in text.lower():
            return make_result("fail", "Secure Boot is available but disabled.", text)
    for candidate in (Path("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),):
        if candidate.exists():
            payload = candidate.read_bytes()
            if payload and payload[-1] == 1:
                return make_result("pass", "Secure Boot variable is set.", str(candidate))
            return make_result("fail", "Secure Boot variable is not set.", str(candidate))
    return make_result("unknown", "UEFI is present but Secure Boot state could not be read.", "/sys/firmware/efi: present")


# ---------------------------------------------------------------------------
# Services and applications
# ---------------------------------------------------------------------------

@guarded
def check_service_minimization():
    if is_macos():
        optional = ["com.apple.smbd", "com.apple.AppleFileServer", "com.apple.nfsd", "org.apache.httpd", "com.openssh.sshd"]
        running = [label for label in optional if mac_launchd_running(label)]
        if running:
            return make_result("warn", f"{len(running)} optional macOS service(s) are loaded; confirm each is required.", "\n".join(running), {"optional_running": len(running)})
        return make_result("pass", "No optional macOS file/web/remote-login services are loaded.", "launchd job list checked")
    optional = ["avahi-daemon", "bluetooth", "colord", "rpcbind", "nfs-server", "packagekit", "cups", "xrdp", "wayvnc", "telnet.socket", "vsftpd", "snapd"]
    running = [unit for unit in optional if is_active(unit) == "active"]
    if running:
        return make_result("warn", f"{len(running)} optional service(s) are running; confirm each is required.", "\n".join(running), {"optional_running": len(running)})
    return make_result("pass", "No common optional services are running.", "optional service list checked")


@guarded
def check_legacy_protocols():
    if is_macos():
        hits = [item["line"] for item in tcp_listeners() if item["port"] in {"21", "23"}]
        for label in ("com.apple.ftpd", "com.apple.telnetd"):
            if mac_launchd_running(label):
                hits.append(f"{label}: loaded")
        if hits:
            return make_result("fail", "A cleartext legacy protocol service is available.", "\n".join(hits))
        return make_result("pass", "No telnet or FTP listener was found.", "ports 21/23: no listener")
    ports = {"21", "23"}
    hits = [item["line"] for item in tcp_listeners() if item["port"] in ports]
    for unit in ("telnet.socket", "vsftpd", "pure-ftpd"):
        if is_active(unit) == "active":
            hits.append(f"{unit}: active")
    if hits:
        return make_result("fail", "A cleartext legacy protocol service is available.", "\n".join(hits))
    return make_result("pass", "No telnet or FTP listener was found.", "ports 21/23: no listener")


@guarded
def check_management_binding():
    ports = {"3000", "5000", "6379", "8000", "8080", "8765", "11434", "49374", "9200"}
    exposed, loopback = [], []
    for item in tcp_listeners():
        if item["port"] not in ports:
            continue
        if re.match(r"^(127\.|::1|\[::1\])", item["address"]):
            loopback.append(item["line"])
        else:
            exposed.append(item["line"])
    if exposed:
        return make_result("fail", "A management/admin port is bound to a non-loopback address.", "\n".join(exposed), {"exposed": len(exposed)})
    if loopback:
        return make_result("pass", "Detected management ports are bound to loopback.", "\n".join(loopback))
    return make_result("pass", "No known management ports are exposed.", "no management listeners found")


@guarded
def check_stale_accounts():
    if is_macos():
        dscl = which("dscl")
        if not dscl:
            return make_result("unknown", "dscl is unavailable; account recency cannot be checked.")
        proc = run([dscl, ".", "-list", "/Users"], timeout=12)
        users = [line.strip() for line in proc.stdout.splitlines() if line.strip() and not line.startswith("_")]
        return make_result("manual", f"Review {len(users)} local accounts with dscl/last and remove stale ones.", "\n".join(users[:20]))
    lastlog = Path("/var/log/lastlog")
    if not lastlog.is_file():
        return make_result("unknown", "lastlog database is not present.")
    lastlog_bin = which("lastlog")
    if not lastlog_bin:
        return make_result("unknown", "The lastlog utility is not installed; account recency cannot be checked.")
    proc = run([lastlog_bin, "-b", "-90"], timeout=12)
    if proc.returncode != 0:
        return make_result("unknown", "lastlog could not be queried; elevated privileges may be required.", combined(proc)[:300])
    return make_result("manual", "Review accounts with no login in the last 90 days and remove or disable stale ones.", proc.stdout.strip()[:400])


# ---------------------------------------------------------------------------
# Resilience and recovery
# ---------------------------------------------------------------------------

@guarded
def check_backup_configuration():
    if is_macos():
        hits = []
        tmutil = which("tmutil")
        if tmutil:
            proc = run([tmutil, "destinationinfo"], timeout=15)
            if proc.returncode == 0 and proc.stdout.strip():
                hits.append("Time Machine destinations: " + proc.stdout.strip().replace("\n", " "))
        defaults = which("defaults")
        if defaults:
            proc = run([defaults, "read", "/Library/Preferences/com.apple.TimeMachine", "AutoBackup"], timeout=10)
            if proc.stdout.strip() == "1":
                hits.append("Time Machine AutoBackup=1")
        if hits:
            return make_result("pass", "Time Machine is configured; verify coverage and retention.", "\n".join(hits))
        return make_result("fail", "No Time Machine destination or automatic backup was detected.", "no backup markers found")
    hits = []
    for executable in ("restic", "borg", "duplicity", "timeshift", "rclone", "bum"):
        if which(executable):
            hits.append(f"executable: {executable}")
    for path in (
        Path("/etc/restic"), Path("/etc/borgmatic"), Path("/etc/timeshift"),
        Path("/etc/cron.d/backup"), Path("/etc/cron.daily/backup"),
        Path.home() / ".config/rclone/rclone.conf",
    ):
        if path.exists():
            hits.append(f"path: {path}")
    systemctl = which("systemctl")
    if systemctl:
        proc = run([systemctl, "list-unit-files", "--state=enabled", "--no-pager"], timeout=12)
        for line in proc.stdout.splitlines():
            if re.search(r"backup|borg|restic|duplicati|timeshift", line, re.IGNORECASE):
                unit_name = line.split()[0]
                # Package-database and log maintenance timers are not system backups.
                if re.search(r"dpkg-db-backup|logrotate|fstrim|e2scrub|apt-", unit_name, re.IGNORECASE):
                    continue
                hits.append(f"unit: {unit_name}")
    if hits:
        return make_result("pass", "A backup tool or schedule was detected; verify coverage and retention.", "\n".join(hits[:12]))
    return make_result("fail", "No backup client or schedule was detected on this host.", "no backup markers found")


@guarded
def check_manual_attestation(title):
    return make_result("manual", f"Verify: {title}")


CHECKS = {
    "ssh_root_login": check_ssh_root_login,
    "ssh_password_auth": check_ssh_password_auth,
    "empty_passwords": check_empty_passwords,
    "password_max_age": check_password_max_age,
    "password_complexity": check_password_complexity,
    "login_lockout": check_login_lockout,
    "single_uid0": check_single_uid0,
    "mfa_remote": check_mfa_remote,
    "firewall_enabled": check_firewall_enabled,
    "firewall_default_deny": check_firewall_default_deny,
    "rpcbind_running": check_rpcbind,
    "remote_desktop_exposure": check_remote_desktop_exposure,
    "discovery_services": check_discovery_services,
    "rp_filter": check_rp_filter,
    "icmp_redirects": check_icmp_redirects,
    "tcp_syncookies": check_tcp_syncookies,
    "os_supported": check_os_supported,
    "security_updates": check_security_updates,
    "auto_updates": check_auto_updates,
    "pending_reboot": check_pending_reboot,
    "kernel_hardening": check_kernel_hardening,
    "disk_encryption": check_disk_encryption,
    "audit_logging": check_audit_logging,
    "log_retention": check_log_retention,
    "time_sync": check_time_sync,
    "auth_logging": check_auth_logging,
    "integrity_monitoring": check_integrity_monitoring,
    "critical_file_perms": check_critical_file_perms,
    "world_writable_dirs": check_world_writable_dirs,
    "mandatory_access_control": check_mandatory_access_control,
    "setuid_inventory": check_setuid_inventory,
    "secure_boot": check_secure_boot,
    "service_minimization": check_service_minimization,
    "legacy_protocols": check_legacy_protocols,
    "management_binding": check_management_binding,
    "stale_accounts": check_stale_accounts,
    "backup_configuration": check_backup_configuration,
}


def host_facts(args):
    os_info = parse_os_release()
    system = platform.system().lower()
    if system == "darwin":
        sw_vers = which("sw_vers")
        mac_version = run([sw_vers, "-productVersion"], timeout=6).stdout.strip() if sw_vers else ""
        os_name = f"macOS {mac_version}" if mac_version else platform.platform()
        os_id, os_version = "macos", mac_version
    else:
        os_name = os_info.get("PRETTY_NAME") or platform.platform()
        os_id = os_info.get("ID") or system
        os_version = os_info.get("VERSION_ID") or ""
    family = distro_family(system, os_id)
    return {
        "hostname": socket.gethostname(),
        "fqdn": socket.getfqdn(),
        "label": args.host_label or socket.gethostname(),
        "os_name": os_name,
        "os_id": os_id,
        "os_version": os_version,
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "user": os.environ.get("USER") or "unknown",
        "euid": os.geteuid(),
        "os_family": system,
        "distro_family": family,
        "platform_tags": platform_tags(system, os_id),
        "platform_profile": platform_profile(family),
        "timezone": dt.datetime.now().astimezone().tzname(),
    }


def capabilities():
    tools = ["ss", "lsof", "netstat", "nft", "ufw", "iptables", "firewall-cmd", "sshd",
             "systemctl", "sysctl", "auditd", "aa-status", "getenforce", "aide", "find",
             "lsblk", "dmsetup", "timedatectl", "lastlog", "apt-get", "dnf", "yum",
             "restic", "borg", "softwareupdate", "fdesetup", "csrutil", "tmutil",
             "pfctl", "socketfilterfw", "sw_vers", "dscl", "pwpolicy", "systemsetup", "launchctl"]
    result = {name: bool(which(name)) for name in tools}
    result["socketfilterfw"] = Path("/usr/libexec/ApplicationFirewall/socketfilterfw").exists()
    return result


def summarize(catalog, results):
    weights = catalog["catalog"].get("severity_weights", {})
    by_control = {control["id"]: control for control in catalog["controls"]}
    status_counts = {key: 0 for key in ("pass", "fail", "warn", "unknown", "manual", "not_applicable", "error")}
    weighted_earned = weighted_total = 0.0
    high_gaps = 0
    gaps = 0
    for control_id, result in results.items():
        status = result["status"]
        status_counts[status] = status_counts.get(status, 0) + 1
        if status in ("fail", "warn"):
            gaps += 1
            if by_control.get(control_id, {}).get("severity") in ("critical", "high"):
                high_gaps += 1
        if status in ("pass", "fail", "warn"):
            weight = float(weights.get(by_control.get(control_id, {}).get("severity", "info"), 0))
            value = {"pass": 1.0, "warn": 0.5, "fail": 0.0}[status]
            weighted_earned += weight * value
            weighted_total += weight
    total = len(catalog["controls"])
    assessed = status_counts["pass"] + status_counts["fail"] + status_counts["warn"]
    score = round(100 * weighted_earned / weighted_total, 1) if weighted_total else None
    return {
        "total": total,
        "assessed": assessed,
        "coverage": round(100 * assessed / total, 1) if total else 0,
        "score": score,
        "gaps": gaps,
        "high_gaps": high_gaps,
        "status_counts": status_counts,
        "overall": "action_required" if high_gaps else ("review" if gaps else "complete"),
    }


def category_summary(catalog, results):
    output = []
    meta = {item["id"]: item for item in catalog["categories"]}
    for category in sorted(catalog["categories"], key=lambda item: item.get("order", 0)):
        controls = [control for control in catalog["controls"] if control["category"] == category["id"]]
        counts = {key: 0 for key in ("pass", "fail", "warn", "unknown", "manual", "not_applicable", "error")}
        scored = earned = 0.0
        weights = catalog["catalog"].get("severity_weights", {})
        for control in controls:
            status = results.get(control["id"], {}).get("status", "unknown")
            counts[status] = counts.get(status, 0) + 1
            if status in ("pass", "fail", "warn"):
                weight = float(weights.get(control.get("severity"), 0))
                scored += weight
                earned += weight * {"pass": 1.0, "warn": 0.5, "fail": 0.0}[status]
        entry = dict(meta[category["id"]])
        entry.update({
            "total": len(controls),
            "counts": counts,
            "score": round(100 * earned / scored, 1) if scored else None,
        })
        output.append(entry)
    return output


def collect(catalog, args):
    global HOST_TAGS, CATALOG
    CATALOG = catalog
    results = {}
    facts = host_facts(args)
    HOST_TAGS = set(facts["platform_tags"])
    workers = max(1, min(int(getattr(args, "jobs", 4) or 1), 8))

    def run_one(control):
        check_key = control.get("check")
        platforms = control.get("platforms") or ["*"]
        if "*" not in platforms and not HOST_TAGS.intersection(platforms):
            return make_result(
                "not_applicable",
                f"Control applies to {', '.join(platforms)}; this host provides {', '.join(sorted(HOST_TAGS))}.")
        if not control.get("automated") or not check_key:
            return make_result("manual", "Requires operator attestation; no automated check is defined.")
        adapter = CHECKS.get(check_key)
        if not adapter:
            return make_result("unknown", f"No collector adapter is registered for check '{check_key}'.")
        started = dt.datetime.now(dt.timezone.utc)
        result = adapter()
        finished = dt.datetime.now(dt.timezone.utc)
        result["checked_at"] = finished.isoformat(timespec="seconds")
        result["duration_ms"] = round((finished - started).total_seconds() * 1000)
        return result

    controls = list(catalog["controls"])
    if workers == 1:
        for control in controls:
            results[control["id"]] = run_one(control)
        return results

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="hardening") as pool:
        future_map = {pool.submit(run_one, control): control["id"] for control in controls}
        for future in concurrent.futures.as_completed(future_map):
            control_id = future_map[future]
            try:
                results[control_id] = future.result()
            except Exception as exc:
                results[control_id] = make_result("error", f"{type(exc).__name__}: {exc}")
    # preserve deterministic ordering by rebuilding in catalog order
    return {control["id"]: results.get(control["id"], make_result("error", "missing result")) for control in controls}


def main():
    parser = argparse.ArgumentParser(description="Collect read-only hardening evidence for this host.")
    parser.add_argument("--checklist", default=str(ROOT / "checklist.json"), help="Path to the control catalog.")
    parser.add_argument("--output", default=str(ROOT / "snapshot.json"), help="Path for the generated snapshot JSON.")
    parser.add_argument("--host-label", help="Override the host label shown in the dashboard.")
    parser.add_argument("--compact", action="store_true", help="Write compact JSON instead of indented JSON.")
    parser.add_argument("--fail-on-gaps", action="store_true", help="Exit with status 1 when fail/warn controls exist.")
    parser.add_argument("--quiet", action="store_true", help="Suppress the console summary.")
    parser.add_argument("--stdout", action="store_true", help="Write the snapshot JSON to stdout instead of --output (for SSH-based fleet agents).")
    parser.add_argument("--jobs", type=int, default=int(os.environ.get("HARDENING_JOBS", "4")),
                        help="Parallel check workers (default: 4, use 1 to disable).")
    parser.add_argument("--publish", metavar="URL", help="POST the snapshot to a central dashboard, e.g. http://192.168.0.8:8791.")
    parser.add_argument("--ingest-token", default=os.environ.get("HARDENING_INGEST_TOKEN"),
                        help="Ingest token (default: HARDENING_INGEST_TOKEN environment variable).")
    args = parser.parse_args()

    catalog = json.loads(Path(args.checklist).read_text(encoding="utf-8"))
    results = collect(catalog, args)
    facts = host_facts(args)
    snapshot = {
        "schema_version": "1.0",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "generator": {
            "name": "universal-hardening-collector",
            "version": COLLECTOR_VERSION,
            "catalog_version": catalog["catalog"].get("version", "unknown"),
            "read_only": True,
        },
        "host": facts,
        "capabilities": capabilities(),
        "summary": summarize(catalog, results),
        "categories": category_summary(catalog, results),
        "results": results,
    }
    payload = json.dumps(snapshot, indent=None if args.compact else 2, ensure_ascii=False, sort_keys=False)
    if args.stdout:
        sys.stdout.write(payload + "\n")
        sys.stdout.flush()
    else:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(payload + "\n", encoding="utf-8")
    if args.publish:
        endpoint = args.publish.rstrip("/") + "/api/ingest"
        request = urllib.request.Request(
            endpoint,
            data=payload.encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Ingest-Token": args.ingest_token or ""},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                acknowledgement = response.read().decode("utf-8", errors="replace")[:200]
            if not args.quiet:
                print(f"Published to {endpoint}: {acknowledgement}")
        except Exception as exc:
            print(f"Publish failed ({endpoint}): {exc}", file=sys.stderr)
            return 1
    if not args.quiet and not args.stdout:
        counts = snapshot["summary"]["status_counts"]
        profile = facts["platform_profile"]
        print(f"Catalog: {catalog['catalog']['name']} v{catalog['catalog'].get('version')}")
        print(f"Host: {facts['label']} ({facts['os_name']}, {facts['architecture']})")
        print(f"Platform: {profile['name']} (auto-detected: {', '.join(facts['platform_tags'])})")
        print(f"Adapters: {profile['adapters']}")
        print(f"Score: {snapshot['summary']['score']}%  coverage: {snapshot['summary']['coverage']}%")
        print("  ".join(f"{key}={value}" for key, value in counts.items()))
        print(f"Snapshot written to {output}")
    if args.fail_on_gaps and snapshot["summary"]["gaps"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
