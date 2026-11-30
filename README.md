# Universal System Hardening Checklist + Dashboard

A portable, read-only hardening audit and dashboard. The **catalog** is platform-neutral; the **collector** adapts to the host it runs on; the **dashboard** is a single self-contained HTML file that also compares snapshots from multiple hosts.

Nothing in this project changes system configuration. It only reads files, queries local tools, and writes `snapshot.json` / `dashboard.html`.

![Dashboard with per-host tabs](docs/images/dashboard-desktop.png)

## Documentation

- **[Full usage guide](docs/usage.md)** — local audit, dashboard tour, push/pull collection, scheduling, command/config/API reference, security, troubleshooting, and FAQ.
- **[Central fleet agent guide](docs/fleet-agent.md)** — focused SSH fleet walkthrough.
- **[Documentation index](docs/README.md)** — all guides and screenshots.

## What is here

| File | Purpose |
|---|---|
| `checklist.json` | Universal catalog: 44 controls in 8 categories, with severity, objective, rationale, remediation, and references. |
| `collect.py` | Read-only evidence collector. Maps check keys to adapters, degrades to `unknown`/`manual` when it cannot verify something. Stdlib only. |
| `template.html` | Dashboard markup, CSS, and vanilla JavaScript with `__SNAPSHOT__` / `__CHECKLIST__` placeholders. |
| `build.py` | Injects the JSON into the template and writes standalone `dashboard.html` (works over `file://`). |
| `serve.py` | Optional stdlib HTTP server with live refresh; binds to loopback by default. |
| `refresh.sh`, `serve.sh` | Convenience wrappers. |
| `fleet_agent.py` | Central agent: polls remote hosts over SSH, validates their snapshots, saves copies and publishes them to the dashboard. Stdlib only. |
| `fleet-agent.sh` | Process manager for the central agent (`start`, `stop`, `restart`, `status`) with a 3-minute polling loop. |
| `fleet-agent.example.json`, `hostlist.example.txt`, `.fleet-agent.env.example` | Example config, hostname list, and token file for the central fleet agent. |
| `fleet-agent.json`, `hostlist.txt`, `.fleet-agent.env` | Local config, host list, and ingest token (gitignored). |
| `docs/usage.md` | Complete operator handbook and help guide. |
| `docs/fleet-agent.md` | Step-by-step guide to the central fleet agent (common SSH user, passwordless auth, host list, troubleshooting). |
| `docs/images/` | Desktop and mobile dashboard screenshots. |
| `deploy/` | systemd units + installers for per-host publishing and for the central fleet agent. |
| `snapshot.json`, `dashboard.html` | Generated locally by `./refresh.sh` (gitignored). |

## Quick start

```sh
git clone https://github.com/kiranopatil/system-hardening-dashboard.git
cd system-hardening-dashboard
./refresh.sh                       # audit this host, then rebuild dashboard.html
xdg-open dashboard.html            # or open the file in a browser
```

Optional live server:

```sh
./serve.sh start                   # http://127.0.0.1:8791/ (local only)
./serve.sh status
./serve.sh stop
```

### Collecting from remote machines and publishing

The collector runs on the machine where it is executed and writes that host's `snapshot.json`. To publish it to a central dashboard:

**On the central dashboard host:**

```sh
HARDENING_DASHBOARD_HOST=0.0.0.0 \
HARDENING_DASHBOARD_PASSWORD=admin \
HARDENING_INGEST_TOKEN='a-shared-secret' \
./serve.sh start
```

**On each remote host:**

```sh
python3 collect.py --publish http://192.168.0.8:8791 --ingest-token 'a-shared-secret'
```

Or set `HARDENING_INGEST_TOKEN` in the environment and omit `--ingest-token`.

The server validates the token, stores the latest snapshot per host in `data/snapshots/<host>.json`, keeps timestamped copies in `data/snapshots/history/`, and exposes them at `GET /api/fleet`. The dashboard polls that endpoint every 2 minutes, shows a live countdown to the next sync, and has a **Sync fleet** button. Each host gets its own tab with score and gap badges; snapshots older than 10 minutes are marked **stale**. The active tab is kept in the URL (`#host=...`) and the host comparison table switches tabs when a row is clicked. Click **Add host snapshot** to load snapshots manually when using `file://`.

For recurring collection, see `deploy/install.sh`, `deploy/hardening-publish.service`, and `deploy/hardening-publish.timer` (hourly systemd timer with an `EnvironmentFile` for the URL and token).

> Ingest uses a separate shared token from the browser password. Keep it out of source control and restrict it to trusted hosts. There is no per-host identity beyond the snapshot's host label.

#### Central fleet agent (dashboard host pulls from remote machines)

Instead of scheduling the collector on every remote host, one agent on the dashboard host can SSH into them, run the read-only collector with `--stdout`, and publish the results. No files are written on the remote hosts. See [`docs/fleet-agent.md`](docs/fleet-agent.md) for a full walkthrough using a common SSH user, passwordless auth, and a plain hostname list.

Prerequisites:

- Key-based SSH access from the dashboard host to each remote host (a dedicated `hardening` user is recommended).
- `collect.py` and `checklist.json` on each remote host, e.g. copied to `/opt/system-hardening-dashboard/` by `deploy/install.sh`. If you do not want systemd units on the remote hosts, copy just those two files and point the config at them.
- The dashboard server running with `HARDENING_INGEST_TOKEN` set (as above).

Setup:

```sh
cp fleet-agent.example.json fleet-agent.json
# edit fleet-agent.json: dashboard_url, hosts[], collector/checklist paths
export HARDENING_INGEST_TOKEN='a-shared-secret'   # must match the server
python3 fleet_agent.py --check                   # validate config
python3 fleet_agent.py --dry-run                 # show the SSH commands
python3 fleet_agent.py                           # poll all enabled hosts once
```

The agent saves each successful snapshot to `data/fleet-agent/<host>.json` (usable with **Add host snapshot** under `file://`) and POSTs it to `/api/ingest`. Each snapshot gains a `fleet_agent` provenance block with the SSH target, collection time, and duration. The dashboard picks up new hosts on the next 2-minute poll or via **Sync fleet**. A host that fails is reported in the summary and makes the command exit non-zero, so scheduling can alert on it.

`fleet-agent.json` supports these top-level settings: `dashboard_url` (falls back to `HARDENING_CENTRAL_URL` / `HARDENING_DASHBOARD_URL`, then `http://127.0.0.1:8791`), `ingest_token_env` (name of the env var holding the shared token), `common_user` (prepended to plain hostnames), `ssh_key` (adds `-i`), `hosts_file` (text file of `[user@]hostname [label]` lines), `ssh_bin`, `ssh_options`, `python`, `collector`, `checklist`, `sudo`, `extra_args`, `timeout` (seconds), `retries`, `retry_delay`, `parallel`, `save_dir`, and `hosts`. Each host requires `name` and `ssh` (`user@host` or an `~/.ssh/config` alias); it can override `label`, `user`, `enabled`, and any of the global defaults. Useful flags: `--hosts web01,db01`, `--interval 3600`, `--no-publish`, `--no-save`, `--verbose`, `--list`, `--check`, `--dry-run`.

For automatic polling every 3 minutes on the dashboard host:

```sh
sudo ./deploy/install-fleet-agent.sh
# edit fleet-agent.json, hostlist.txt, and /etc/hardening-fleet-agent.env (token, mode 0600)
systemctl status hardening-fleet-agent.timer
```

The timer runs the agent every 3 minutes as the project owner. Failed hosts are retried with exponential backoff (`retries`, `retry_delay`) before the next scheduled run. Without sudo, use the bundled process manager:

```sh
./fleet-agent.sh start      # detached 3-minute loop; token from .fleet-agent.env
./fleet-agent.sh status
./fleet-agent.sh stop
```

Other options: `python3 fleet_agent.py --interval 180` (foreground loop), or a cron entry with `HARDENING_INGEST_TOKEN` in the environment.

> The agent uses `BatchMode=yes`, so it will not prompt for passwords. Restrict the SSH key on each remote host to the collector command where possible, and keep the ingest token in `HARDENING_INGEST_TOKEN` (never in the JSON config). Use HTTPS or a trusted network: both the snapshots and the ingest token cross that connection.

### Platform support

| Platform | Native adapters | Notes |
|---|---|---|
| Debian / Raspberry Pi OS / Ubuntu | Yes | `apt-get -s`, PAM, `systemctl`, `sysctl`, AppArmor, ufw/nftables/iptables. |
| RHEL / Rocky / AlmaLinux / Fedora / CentOS | Yes | `dnf`/`yum check-update --security`, `firewalld`, SELinux, PAM `faillock`, systemd timers. |
| macOS | Yes | `softwareupdate`, `fdesetup`, `pwpolicy`, `csrutil`, `socketfilterfw`/`pf`, `launchctl`, `tmutil`, unified logging. |

No flags are needed: `collect.py` detects the OS family from `platform.system()` and `/etc/os-release`, selects the matching adapters automatically, and marks non-applicable controls as `not_applicable`. The detected profile and adapter family are printed in the console and shown in the dashboard's Host profile panel.

Use the same commands on each platform:

```sh
python3 collect.py
python3 build.py
```

Linux kernel-only controls (rp_filter, SYN cookies, kernel sysctls) are reported as `not_applicable` on macOS. Controls that need a tool that is not installed are `unknown`, never `pass`. Copy each host's `snapshot.json` into the dashboard with **Add host snapshot** to compare all three platforms in one view.

### Remote / LAN access

The default bind address is loopback, so `http://127.0.0.1:8791/` will not work from another device. To expose it on the LAN:

```sh
HARDENING_DASHBOARD_HOST=0.0.0.0 ./serve.sh start
```

The server prints the assigned URL and, because it is no longer on loopback, generates an HTTP Basic-auth password (user `admin`) in `/tmp/system-hardening-dashboard/dashboard.log`. Choose your own password instead:

```sh
HARDENING_DASHBOARD_HOST=0.0.0.0 \
HARDENING_DASHBOARD_PASSWORD='a-strong-password' \
./serve.sh start
```

Then open `http://<this-host-ip>:8791/` (for example `http://192.168.0.8:8791/`) and sign in with that user/password. Set `HARDENING_DASHBOARD_PORT` to change the port.

> Exposing a hardening report is itself a security decision. Use a strong password, restrict access to a trusted network/VPN, and do not port-forward it to the internet without TLS and additional access controls.

The server also exposes:

- `GET /api/snapshot` — current audit snapshot (the dashboard polls this every 2 minutes)
- `GET /api/checklist` — control catalog
- `GET /api/fleet` — latest published snapshot per remote host
- `GET /health` — liveness, snapshot timestamp, fleet host count, ingest status
- `POST /api/refresh` — re-run the collector immediately (browser auth)
- `POST /api/ingest` — publish a host snapshot (ingest token, no browser auth)

## What "universal" means

1. **Catalog is not tied to one machine or distro.** `checklist.json` uses stable control IDs, applies controls by platform tag (`linux`, `debian`, `rhel`, `darwin`, `macos`, `windows`, or `*`), and marks governance/process items as manual rather than pretending they can be scripted. The collector currently has native adapters for **Debian-family**, **RHEL-family**, and **macOS**.
2. **Adapters are replaceable.** A control references a `check` key; `collect.py` looks it up in `CHECKS`. A catalog with a new key produces `unknown` instead of crashing, and a host without a required tool reports `unknown` rather than `pass`.
3. **Evidence is host-specific, interpretation is shared.** Every result carries a status, a short finding, raw evidence, measurement time, and duration. The same dashboard renders any host's snapshot.
4. **Fleet comparison.** Click **Add host snapshot** and load `snapshot.json` files copied from other machines. Scores, gaps, and high-severity gaps are computed in the browser from the same catalog.

## Status semantics

| Status | Meaning |
|---|---|
| `pass` | Verified on this host. |
| `fail` | Control is not satisfied. |
| `warn` | Partially satisfied or requires risk review. |
| `unknown` | Could not verify (missing tool, unreadable file, unsupported platform, or no adapter). |
| `manual` | Requires operator attestation (MFA, restore tests, IR plan, inventory, etc.). |
| `not_applicable` | Does not apply to this platform (for example Secure Boot on a non-UEFI board). |
| `error` | An adapter failed unexpectedly. |

The weighted score counts `pass` as 1, `warn` as 0.5, and `fail` as 0, with severity weights from `checklist.json` (critical 4 → low 1). Controls that are `unknown`, `manual`, `not_applicable`, or `error` are excluded from the score denominator and shown separately as **Unverified**. Coverage is the share of all controls that were actually assessed.

## Extending it

Add a control to `checklist.json`:

```json
{
  "id": "NET-009",
  "category": "network",
  "title": "Example control",
  "severity": "medium",
  "automated": true,
  "platforms": ["linux"],
  "check": "my_check_key",
  "objective": "...",
  "rationale": "...",
  "remediation": "...",
  "references": [],
  "tags": ["example"]
}
```

Then add a matching `@guarded` function and register it in `CHECKS` inside `collect.py`:

```python
@guarded
def check_my_check():
    return make_result("pass", "Short finding.", "optional raw evidence")

CHECKS["my_check_key"] = check_my_check
```

Run `./refresh.sh` to regenerate. If you add the catalog entry but not the adapter, the control is reported as `unknown` with a clear message.

Manual controls need no adapter: set `"automated": false` and `"check": null`.

## Security notes

- The server binds to `127.0.0.1` by default because audit snapshots reveal host weaknesses. Do not expose it to the LAN without authentication and TLS.
- The collector does **not** read or print secrets. Shadow-file checks report only whether empty passwords exist; password hashes are never stored in evidence.
- Checks that need elevated privileges (for example `/etc/shadow` and SSH drop-ins) return `unknown` when running as a normal user. Run the collector as root or via a controlled sudo wrapper if you want those checks assessed; keep the resulting snapshot protected.
- `apt-get -s upgrade` is a simulation and installs nothing.

## Typical workflow

1. `./refresh.sh` on each host → copy its `snapshot.json` to one machine.
2. Open the dashboard and use **Add host snapshot** to load them all.
3. Filter to **Fail** / **Review** and export a per-host JSON report for the change ticket.
4. Re-run after remediation and compare the score trend.

No third-party Python packages or JavaScript libraries are required.

## License

MIT — see [`LICENSE`](LICENSE).
