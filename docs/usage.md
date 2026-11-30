# Usage guide

This is the operator handbook for the **Universal System Hardening Dashboard**. It covers local audits, the live dashboard, remote collection, the central fleet agent, scheduling, the HTTP API, and troubleshooting.

For a focused SSH fleet walkthrough, see [`fleet-agent.md`](fleet-agent.md).

![Dashboard with per-host tabs](images/dashboard-desktop.png)

## Contents

1. [What it does](#1-what-it-does)
2. [Requirements](#2-requirements)
3. [Quick start: audit this machine](#3-quick-start-audit-this-machine)
4. [Open the dashboard](#4-open-the-dashboard)
5. [Dashboard guide](#5-dashboard-guide)
6. [Choose a collection model](#6-choose-a-collection-model)
7. [Push model: publish from each host](#7-push-model-publish-from-each-host)
8. [Pull model: central fleet agent](#8-pull-model-central-fleet-agent)
9. [Scheduling](#9-scheduling)
10. [Command reference](#10-command-reference)
11. [Configuration reference](#11-configuration-reference)
12. [HTTP API](#12-http-api)
13. [Scores, statuses, and coverage](#13-scores-statuses-and-coverage)
14. [Security notes](#14-security-notes)
15. [Troubleshooting](#15-troubleshooting)
16. [FAQ](#16-faq)
17. [Repository layout](#17-repository-layout)

---

## 1. What it does

The project has three parts:

| Part | What it does |
|---|---|
| `checklist.json` | The control catalog: 44 controls in 8 categories with severity, rationale, remediation, and references. |
| `collect.py` | A **read-only** collector. It gathers evidence on the host where it runs and writes `snapshot.json`. |
| `template.html` + `build.py` | Render a self-contained `dashboard.html` with the snapshot and catalog embedded. |
| `serve.py` | Optional HTTP server that refreshes the local audit, stores published snapshots, and exposes the fleet API. |
| `fleet_agent.py` | Optional central agent that SSHes into remote hosts and publishes their snapshots. |

Nothing in this project changes system configuration. `collect.py` only reads files, runs query commands, and writes its own snapshot file. `apt-get -s upgrade` is a simulation.

The dashboard computes scores in the browser, so it can compare snapshots from different hosts and platforms without a backend.

## 2. Requirements

- **Python 3.8+** on the dashboard host and on any host that runs `collect.py`.
- **No third-party Python packages** and **no JavaScript build step**.
- **Linux** (Debian-family or RHEL-family) or **macOS** for native checks. Other platforms collect what they can and mark unsupported controls `not_applicable` or `unknown`.
- **SSH key auth** if you use the central fleet agent.
- A modern browser for the dashboard.

Useful but optional tools are detected automatically: `systemctl`, `ss`, `nft`, `ufw`, `firewall-cmd`, `getenforce`, `auditctl`, `sysctl`, `sshd`, `lsof`, `netstat`, `softwareupdate`, `fdesetup`, `pwpolicy`, `socketfilterfw`, and `tmutil`.

## 3. Quick start: audit this machine

From the project directory:

```sh
./refresh.sh
```

That runs `collect.py` and then `build.py`. It writes:

- `snapshot.json` — this host's evidence.
- `dashboard.html` — a standalone dashboard with the snapshot embedded.

Then open `dashboard.html` in a browser.

Equivalent manual commands:

```sh
python3 collect.py
python3 build.py
```

Useful collector variants:

```sh
python3 collect.py --host-label web01          # friendly name in the dashboard
python3 collect.py --compact                   # smaller JSON
python3 collect.py --output /tmp/web01.json    # custom output path
python3 collect.py --fail-on-gaps              # exit 1 if fail/warn exist
python3 collect.py --quiet                     # suppress console summary
```

> `snapshot.json` and `dashboard.html` are **generated files** and are gitignored. Regenerate them on each machine rather than committing one host's report.

## 4. Open the dashboard

### Option A: standalone file

Open `dashboard.html` directly. The embedded snapshot works without a server, but fleet sync and remote publishing are unavailable.

```sh
xdg-open dashboard.html      # Linux desktop
open dashboard.html          # macOS
```

### Option B: live server

```sh
./serve.sh start
./serve.sh status
./serve.sh stop
```

Default URL: `http://127.0.0.1:8791/`.

The server:

- Serves the built dashboard and the current local snapshot.
- Re-runs `collect.py` every 5 minutes by default (`--interval 300`).
- Accepts published snapshots at `POST /api/ingest`.
- Exposes the fleet at `GET /api/fleet`.

To expose it on the LAN:

```sh
HARDENING_DASHBOARD_HOST=0.0.0.0 \
HARDENING_DASHBOARD_PASSWORD='choose-a-strong-password' \
HARDENING_INGEST_TOKEN='choose-a-different-shared-secret' \
./serve.sh start
```

When the bind address is not loopback and no password is supplied, the server generates an HTTP Basic-auth password and prints it in the log (`/tmp/system-hardening-dashboard/dashboard.log`). User defaults to `admin`.

To require auth even on loopback:

```sh
HARDENING_DASHBOARD_PASSWORD='local-password' ./serve.sh start
```

## 5. Dashboard guide

![Dashboard on a phone](images/dashboard-mobile.png)

### Header and sync status

- **Live · synced HH:MM · next M:SS** — the browser polls `/api/fleet` every 2 minutes and shows a countdown.
- **Sync fleet** — fetch published snapshots immediately.
- **Offline · embedded snapshot** — you opened `dashboard.html` via `file://` (or the server is unavailable); only the embedded snapshot is shown.

### Host tabs

Every known host gets a tab showing:

- A status dot (pass / review / fail).
- The host label.
- Weighted score and gap count.
- A `REMOTE` or `IMPORTED` badge.
- A `stale` badge if the last snapshot is more than 10 minutes old.

Click a tab to switch the entire page to that host. Keyboard: `←` / `→`, `Home`, `End`. The active host is stored in the URL as `#host=<label>`, so reloading or sharing the link reopens the same host.

### Summary cards

| Card | Meaning |
|---|---|
| Weighted score | Severity-weighted pass rate, excluding unverified controls. |
| Assessed controls | Controls that produced `pass`, `fail`, or `warn`, out of the total. |
| Gaps | `fail` + `warn`. |
| High-severity gaps | `fail` + `warn` for critical/high controls. |
| Unverified | `unknown` + `manual` + `not_applicable` + `error`. |

### Host profile

Shows hostname, OS, kernel, architecture, tags, collector, and generation time. This is what makes a snapshot self-describing.

### Category breakdown

Each category card shows its control count and weighted score. Click a category to filter the control table. Click it again to clear the filter.

### Controls table

- **Search** matches control ID, title, category, finding, evidence, tags, and remediation.
- **Status chips** filter by `pass`, `fail`, `review`, `unknown`, `manual`, `N/A`, `error`.
- **Severity** and **sort** selectors narrow and order the table.
- **Gaps only** hides passing and unverified controls.
- Click a row to open objective, rationale, evidence, and remediation details.

### Host comparison

Lists every loaded snapshot with OS, generation time, score, gaps, and high-severity gaps. Click a row to switch to that host. The local/embedded host cannot be removed; imported/remote hosts can.

### Buttons

| Button | Action |
|---|---|
| **Sync fleet** | Fetch `/api/fleet` and merge newer snapshots. |
| **Add host snapshot** | Load one or more `snapshot.json` files manually (works over `file://`). |
| **Export JSON** | Download the current host's snapshot. |
| **Copy summary** | Copy a short text summary for a ticket or chat. |
| **Print / PDF** | Print the current view; the host tab bar and actions are hidden in print mode. |

## 6. Choose a collection model

| Model | Best for | How it works |
|---|---|---|
| **Push** | Remote hosts can reach the dashboard and you want a timer on each host. | Each host runs `collect.py --publish URL` on a schedule. |
| **Pull (central fleet agent)** | You want one scheduler, one place to manage hosts, and no files written on remotes. | The dashboard host SSHes into each host, runs the collector with `--stdout`, and publishes the JSON. |

You can use both at once: the dashboard stores the latest snapshot per host label.

## 7. Push model: publish from each host

### On the dashboard host

```sh
HARDENING_DASHBOARD_HOST=0.0.0.0 \
HARDENING_DASHBOARD_PASSWORD='browser-password' \
HARDENING_INGEST_TOKEN='shared-ingest-secret' \
./serve.sh start
```

### On each remote host

Copy `collect.py` and `checklist.json` to the remote host, then run:

```sh
export HARDENING_INGEST_TOKEN='shared-ingest-secret'
python3 collect.py --publish http://DASHBOARD_IP:8791
```

Or pass the token explicitly:

```sh
python3 collect.py --publish http://DASHBOARD_IP:8791 --ingest-token 'shared-ingest-secret'
```

`collect.py --publish` uploads the snapshot, but still writes the local `snapshot.json` unless you use a temporary output path.

### Install a timer on each host

`deploy/install.sh` copies the collector to `/opt/system-hardening-dashboard`, creates `/etc/hardening-dashboard.env`, and enables an hourly systemd timer:

```sh
sudo ./deploy/install.sh
sudo nano /etc/hardening-dashboard.env    # set URL and token
sudo systemctl status hardening-publish.timer
```

Without systemd, use cron:

```cron
0 * * * * HARDENING_INGEST_TOKEN=shared-ingest-secret /usr/bin/python3 /opt/system-hardening-dashboard/collect.py --quiet --publish http://DASHBOARD_IP:8791
```

## 8. Pull model: central fleet agent

The agent runs on the **dashboard host**. It uses SSH, so the remote hosts do not need to reach the dashboard, and nothing is written on them.

```text
remote host A (SSH) ─┐
remote host B (SSH) ─┼─> fleet_agent.py ─> data/fleet-agent/<host>.json
remote host C (SSH) ─┘                  └─> POST /api/ingest ─> /api/fleet ─> dashboard
```

### 8.1 Prepare SSH

Use one common SSH user for all hosts (for example `hardening`, or `vagrant` in a lab):

```sh
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_hardening -N ""
ssh-copy-id -i ~/.ssh/id_ed25519_hardening.pub hardening@HOST
```

Verify non-interactive login:

```sh
ssh -o BatchMode=yes hardening@HOST 'hostname'
```

`BatchMode=yes` is important: the agent must never hang waiting for a password.

### 8.2 Install the collector on each remote host

The agent only needs `collect.py` and `checklist.json` on the remote host. The default paths are:

```text
/opt/system-hardening-dashboard/collect.py
/opt/system-hardening-dashboard/checklist.json
```

Install them with:

```sh
sudo install -d -m 0755 /opt/system-hardening-dashboard
sudo install -m 0644 collect.py checklist.json /opt/system-hardening-dashboard/
```

If you cannot use `sudo`, put them under the login user's home and point `collector` / `checklist` at that path:

```sh
mkdir -p ~/system-hardening-dashboard
cp collect.py checklist.json ~/system-hardening-dashboard/
```

Then set in `fleet-agent.json`:

```json
"collector": "/home/hardening/system-hardening-dashboard/collect.py",
"checklist": "/home/hardening/system-hardening-dashboard/checklist.json"
```

If privileged checks (for example `/etc/shadow`) should run, configure passwordless sudo for that one command and set `"sudo": true`.

### 8.3 Create the host list

```sh
cp hostlist.example.txt hostlist.txt
```

Edit `hostlist.txt`:

```text
# [user@]hostname [optional-label]
web01.example.internal web01
web02.example.internal web02
db01.example.internal db01
special@legacy.example.internal legacy
```

Rules:

- One host per line.
- Blank lines and everything after `#` are ignored.
- Without `user@`, `common_user` is prepended.
- The optional second column becomes the dashboard label.
- The file is resolved relative to `fleet-agent.json` unless the path is absolute.

### 8.4 Create the agent config

```sh
cp fleet-agent.example.json fleet-agent.json
```

Minimal example:

```json
{
  "dashboard_url": "http://127.0.0.1:8791",
  "ingest_token_env": "HARDENING_INGEST_TOKEN",
  "common_user": "hardening",
  "ssh_key": "/home/hardening/.ssh/id_ed25519_hardening",
  "hosts_file": "hostlist.txt",
  "ssh_options": [
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=15",
    "-o", "StrictHostKeyChecking=accept-new"
  ],
  "python": "python3",
  "collector": "/opt/system-hardening-dashboard/collect.py",
  "checklist": "/opt/system-hardening-dashboard/checklist.json",
  "sudo": false,
  "timeout": 300,
  "retries": 2,
  "retry_delay": 5,
  "parallel": 3,
  "save_dir": "data/fleet-agent"
}
```

`fleet-agent.json`, `hostlist.txt`, and `.fleet-agent.env` are gitignored because they contain local paths, hostnames, and secrets.

### 8.5 Set the ingest token

The token must match `HARDENING_INGEST_TOKEN` on the dashboard server.

For a one-off run:

```sh
export HARDENING_INGEST_TOKEN='shared-ingest-secret'
```

For scheduled runs, use a mode-`0600` file. `deploy/install-fleet-agent.sh` creates `/etc/hardening-fleet-agent.env`; the bundled `fleet-agent.sh` reads `.fleet-agent.env` in the project:

```sh
printf 'HARDENING_INGEST_TOKEN=%s\n' 'shared-ingest-secret' > .fleet-agent.env
chmod 600 .fleet-agent.env
```

Never put the token in `fleet-agent.json`.

### 8.6 Validate and run

```sh
python3 fleet_agent.py --check      # config, token, paths
python3 fleet_agent.py --list       # resolved SSH targets and labels
python3 fleet_agent.py --dry-run    # print SSH commands, connect to nothing
python3 fleet_agent.py --verbose    # poll every host once with retry details
```

Example output:

```text
Polling 3 host(s) with 3 worker(s)...
HOST                     RESULT    SCORE  GAPS  DETAIL
web01                    ok        63.2%     8  2026-11-30T14:10:02+00:00
db01                     FAILED        -     -  SSH exited 255: Connection refused
legacy                   ok        47.9%    19  2026-11-30T14:10:05+00:00

2/3 hosts published; dashboard: http://127.0.0.1:8791
```

A failed host makes the command exit `1`, so cron/systemd can alert. Successful snapshots are saved under `save_dir` and POSTed to `/api/ingest`.

Useful variants:

```sh
python3 fleet_agent.py --hosts web01,db01       # subset
python3 fleet_agent.py --no-publish             # local copies only
python3 fleet_agent.py --no-save                # publish only
python3 fleet_agent.py --url http://host:8791   # override dashboard URL
python3 fleet_agent.py --parallel 8             # more concurrent SSH sessions
```

### 8.7 Schedule the agent

See [Scheduling](#9-scheduling).

### 8.8 Add or remove hosts

Edit `hostlist.txt`; the next run picks it up. To disable a host without deleting it, add an override:

```json
"hosts": [
  { "name": "legacy", "enabled": false },
  { "name": "192.168.0.9", "timeout": 600, "retries": 2 }
]
```

Explicit `hosts` entries override entries with the same name from the hosts file. This is useful for per-host timeouts, sudo, or extra collector arguments.

## 9. Scheduling

### systemd timer (recommended with root access)

```sh
sudo ./deploy/install-fleet-agent.sh
systemctl status hardening-fleet-agent.timer
systemctl list-timers hardening-fleet-agent.timer
```

The timer runs every 3 minutes **after the previous run finishes** (`OnUnitInactiveSec=3min`), so a slow host does not overlap the next run. It reads the token from `/etc/hardening-fleet-agent.env`.

Logs:

```sh
journalctl -u hardening-fleet-agent.service -n 100 --no-pager
```

### Process manager (no sudo)

```sh
./fleet-agent.sh start
./fleet-agent.sh status
./fleet-agent.sh stop
./fleet-agent.sh restart
tail -f /tmp/system-hardening-dashboard/fleet-agent.log
```

Defaults: 180-second interval, token from `.fleet-agent.env`, PID/log files in `/tmp/system-hardening-dashboard`.

Override with environment variables:

```sh
HARDENING_FLEET_INTERVAL=300 ./fleet-agent.sh start
HARDENING_FLEET_ENV=/etc/hardening-fleet-agent.env ./fleet-agent.sh start
```

> This is a regular background process. It survives terminal logout but **not a reboot**. Install the systemd timer for permanent scheduling.

### Foreground loop

```sh
python3 fleet_agent.py --interval 180
```

### cron

```cron
*/3 * * * * set -a; . /etc/hardening-fleet-agent.env; set +a; /usr/bin/python3 /home/admin/system-hardening-dashboard/fleet_agent.py --config /home/admin/system-hardening-dashboard/fleet-agent.json
```

## 10. Command reference

### `collect.py`

| Flag | Purpose |
|---|---|
| `--checklist PATH` | Control catalog (default `./checklist.json`). |
| `--output PATH` | Snapshot path (default `./snapshot.json`). |
| `--host-label LABEL` | Override the host label shown in the dashboard. |
| `--compact` | Write compact JSON. |
| `--stdout` | Write the snapshot to stdout instead of a file (used by the fleet agent). |
| `--publish URL` | POST the snapshot to a dashboard. |
| `--ingest-token TOKEN` | Ingest token; defaults to `HARDENING_INGEST_TOKEN`. |
| `--fail-on-gaps` | Exit `1` when `fail` or `warn` controls exist. |
| `--quiet` | Suppress the console summary. |

### `fleet_agent.py`

| Flag | Purpose |
|---|---|
| `--config PATH` | Config JSON (default `./fleet-agent.json`). |
| `--hosts a,b` | Poll a subset by name/label. |
| `--interval SECONDS` | Run forever, sleeping between runs. |
| `--parallel N` | Concurrent SSH connections. |
| `--url URL` | Override `dashboard_url`. |
| `--no-publish` | Save locally only. |
| `--no-save` | Publish only. |
| `--dry-run` | Print SSH commands without connecting. |
| `--list` | List resolved hosts and exit. |
| `--check` | Validate config and exit. |
| `--verbose` | Include retry counts in results. |

### `serve.py` / `serve.sh`

| Option | Purpose |
|---|---|
| `--host ADDR` | Bind address (default `127.0.0.1`). |
| `--port PORT` | Port (default `8791`; nearby ports are tried if busy). |
| `--interval SECONDS` | Local audit refresh interval (default `300`; `0` disables). |
| `serve.sh start\|stop\|restart\|status` | Process manager for the server. |

### Other scripts

| Script | Purpose |
|---|---|
| `refresh.sh` | `collect.py` + `build.py` one-shot. |
| `build.py` | Render `dashboard.html` from `snapshot.json` + `checklist.json`. |
| `fleet-agent.sh` | Start/stop/status the 3-minute fleet loop. |
| `deploy/install.sh` | Install collector + hourly publisher on a remote host (push model). |
| `deploy/install-fleet-agent.sh` | Install the central fleet agent timer (pull model). |

## 11. Configuration reference

### `fleet-agent.json`

| Key | Meaning |
|---|---|
| `dashboard_url` | Dashboard base URL. Falls back to `HARDENING_CENTRAL_URL`, `HARDENING_DASHBOARD_URL`, then `http://127.0.0.1:8791`. |
| `ingest_token_env` | Name of the env var holding the ingest token (default `HARDENING_INGEST_TOKEN`). |
| `common_user` | Prepended to plain hostnames that lack `user@`. |
| `ssh_key` | Private key path; adds `-i`. Empty uses `ssh-agent` / default keys. |
| `hosts_file` | Text host list, resolved relative to the config file. |
| `ssh_bin` | SSH executable (default `ssh`). |
| `ssh_options` | Extra SSH options as a list of strings. |
| `python` | Remote Python interpreter (default `python3`). |
| `collector` | Remote path to `collect.py`. |
| `checklist` | Remote path to `checklist.json`. |
| `sudo` | Run the remote collector with `sudo -n`. |
| `extra_args` | Extra `collect.py` arguments. |
| `timeout` | Per-host SSH/collection timeout in seconds. |
| `retries` | Retries after the first failure. |
| `retry_delay` | Base delay; doubles per retry, capped at 60 seconds. |
| `parallel` | Concurrent SSH sessions. |
| `save_dir` | Local copy directory (default `data/fleet-agent`). |
| `hosts` | Explicit host objects that override hosts-file entries. |

Each host needs `name` and `ssh` (`user@host` or an SSH alias). Optional per-host keys: `label`, `user`, `enabled`, and any global key above.

### Environment variables

| Variable | Used by | Purpose |
|---|---|---|
| `HARDENING_INGEST_TOKEN` | server, collector, fleet agent | Shared secret for `POST /api/ingest`. |
| `HARDENING_DASHBOARD_HOST` | `serve.sh` | Bind address (default `127.0.0.1`). |
| `HARDENING_DASHBOARD_PORT` | `serve.sh` | Port (default `8791`). |
| `HARDENING_DASHBOARD_USER` | `serve.py` | Basic-auth user (default `admin`). |
| `HARDENING_DASHBOARD_PASSWORD` | `serve.py` | Basic-auth password. |
| `HARDENING_CENTRAL_URL` / `HARDENING_DASHBOARD_URL` | collector, fleet agent | Fallback dashboard URL. |
| `HARDENING_FLEET_INTERVAL` | `fleet-agent.sh` | Poll interval in seconds (default `180`). |
| `HARDENING_FLEET_ENV` | `fleet-agent.sh` | Token file (default `./.fleet-agent.env`). |
| `HARDENING_FLEET_RUNTIME` | `fleet-agent.sh` | PID/log directory. |

## 12. HTTP API

The server is read-only except for refresh and ingest.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/` | Browser auth if configured | Dashboard HTML. |
| `GET` | `/api/snapshot` | Browser auth if configured | Current local snapshot. |
| `GET` | `/api/checklist` | Browser auth if configured | Control catalog. |
| `GET` | `/api/fleet` | Browser auth if configured | Latest snapshot per published host. |
| `GET` | `/health` | Browser auth if configured | Liveness, snapshot time, fleet count, ingest status. |
| `POST` | `/api/refresh` | Browser auth if configured | Re-run the local collector. |
| `POST` | `/api/ingest` | `X-Ingest-Token` header | Publish a snapshot. |

Publish manually:

```sh
curl -sS -X POST http://127.0.0.1:8791/api/ingest \
  -H "X-Ingest-Token: $HARDENING_INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @snapshot.json
```

`/api/ingest` does **not** use browser Basic auth. It is guarded by the separate token and a 2 MB body limit.

## 13. Scores, statuses, and coverage

| Status | Meaning |
|---|---|
| `pass` | Verified on this host. |
| `fail` | Control is not satisfied. |
| `warn` | Partially satisfied or requires review. |
| `unknown` | Could not verify (missing tool, unreadable file, unsupported platform, no adapter). |
| `manual` | Requires operator attestation (MFA, restore tests, IR plan, inventory). |
| `not_applicable` | Does not apply to this platform. |
| `error` | An adapter failed unexpectedly. |

Weighted score:

- `pass` = 1, `warn` = 0.5, `fail` = 0.
- Weights come from severity: critical 4, high 3, medium 2, low 1.
- `unknown`, `manual`, `not_applicable`, and `error` are excluded from the denominator and shown as **Unverified**.
- **Coverage** is the share of all controls that were actually assessed.

A low score with low coverage means "not enough evidence", not necessarily "insecure".

## 14. Security notes

- A snapshot reveals host weaknesses. Treat it as sensitive.
- The server binds to `127.0.0.1` by default. Use a strong password, a trusted network/VPN, and TLS before exposing it.
- Keep `HARDENING_INGEST_TOKEN` out of source control. It is separate from the browser password.
- The collector does not print secrets. The shadow-file check reports only whether empty passwords exist; hashes are never stored.
- Privileged checks return `unknown` when run without the needed permissions. Run with controlled sudo if you need them, and protect the resulting snapshot.
- Restrict the fleet SSH key on each remote host. An `authorized_keys` `command=` restriction is recommended.
- Snapshots and the ingest token cross the SSH/HTTP connection. Use a trusted network, VPN, or HTTPS.
- `BatchMode=yes` prevents the agent from hanging on a password prompt.

## 15. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `python3: command not found` | Install Python 3, or set `python` to the interpreter path in the agent config. |
| `Permission denied (publickey)` | The dashboard host's public key is not in the remote user's `authorized_keys`, or `ssh_key` is wrong. |
| `Host key verification failed` | First connection. Keep `StrictHostKeyChecking=accept-new` or pre-populate `known_hosts` with `ssh-keyscan HOST >> ~/.ssh/known_hosts`. |
| `SSH exited 255` / connection refused | Host down, wrong port, or firewall. Add `Port=...` to `ssh_options`. |
| `Connection timed out during banner exchange` | Remote `sshd` is overloaded or unhealthy. Check `systemctl status ssh` and `/var/log/auth.log` on that host. |
| `python3: can't open file '.../collect.py'` | The collector is not installed at the configured remote path. Copy it or update `collector`. |
| `sudo: a password is required` | Configure passwordless sudo, or set `"sudo": false` and accept `unknown` for privileged checks. |
| `HTTP 403 from ingest` | Token mismatch or ingest disabled on the server. |
| `HTTP 413` | Snapshot body exceeds 2 MB. Use `--compact`. |
| Host in agent output but not in the dashboard | Check `/api/fleet`; the browser only syncs over HTTP(S). Click **Sync fleet** or reload. |
| Dashboard says `Offline · embedded snapshot` | You opened `dashboard.html` via `file://`, or the server is down. Start the server and use its URL. |
| Tab shows `stale` | The last snapshot is older than 10 minutes. Check the agent timer/logs. |
| Some controls show `unknown` | Missing tool or insufficient privileges. See status semantics above. |
| One host makes every run slow | Give that host a larger `timeout` with a `hosts` override, or disable it. |
| Port 8791 already in use | `serve.py` tries nearby ports. Check the startup log for the chosen URL. |

Diagnostics:

```sh
python3 collect.py --quiet --compact | head -c 300
python3 fleet_agent.py --check
python3 fleet_agent.py --list
python3 fleet_agent.py --dry-run
curl -s http://127.0.0.1:8791/health
tail -n 50 /tmp/system-hardening-dashboard/dashboard.log
tail -n 50 /tmp/system-hardening-dashboard/fleet-agent.log
```

## 16. FAQ

**Does this change my system?**
No. The collector is read-only. It only writes its own `snapshot.json` / stdout, and the installers only add files and systemd units.

**Do I need a database?**
No. The server stores one JSON file per host under `data/snapshots/` and timestamped copies under `data/snapshots/history/`.

**Can I use it without a server?**
Yes. Run `./refresh.sh`, open `dashboard.html`, and use **Add host snapshot** to load snapshots copied from other machines.

**Can it monitor Windows?**
The catalog has platform tags, but the current native adapters cover Debian-family Linux, RHEL-family Linux, and macOS. Unsupported controls are `not_applicable` or `unknown`.

**How often does it update?**
- Browser fleet poll: every 2 minutes.
- Local server audit refresh: every 5 minutes (`serve.py --interval`).
- Fleet agent: every 3 minutes when scheduled (systemd timer or `fleet-agent.sh`).

**Where do published snapshots go?**
`data/snapshots/<host>.json`, with history in `data/snapshots/history/`. Fleet-agent local copies go to `data/fleet-agent/`.

**How do I remove a host?**
Remove it from `hostlist.txt` (pull model) and delete `data/snapshots/<host>.json`. In the dashboard, use **Remove** in the host comparison table for imported/remote hosts.

**How do I reset the dashboard?**
Stop the server, delete `data/snapshots/` and `data/fleet-agent/`, then start it again. It will re-audit the local host.

## 17. Repository layout

```text
.
├── README.md                     Project overview
├── LICENSE                       MIT license
├── checklist.json                44-control catalog
├── collect.py                    Read-only collector
├── template.html                 Dashboard markup/CSS/JS
├── build.py                      Render standalone dashboard.html
├── serve.py                      HTTP server + fleet ingest
├── serve.sh                      Server process manager
├── refresh.sh                    collect + build
├── fleet_agent.py                Central SSH fleet agent
├── fleet-agent.sh                Fleet agent process manager
├── fleet-agent.example.json      Example agent config
├── hostlist.example.txt          Example host list
├── docs/
│   ├── usage.md                  This guide
│   ├── fleet-agent.md            Focused fleet walkthrough
│   └── images/                   Dashboard screenshots
└── deploy/
    ├── install.sh                Remote push-model installer
    ├── install-fleet-agent.sh    Central pull-model installer
    ├── hardening-publish.service/timer
    └── hardening-fleet-agent.service/timer
```

Generated locally and gitignored: `snapshot.json`, `dashboard.html`, `data/`, `fleet-agent.json`, `hostlist.txt`, `.fleet-agent.env`, `__pycache__/`.
