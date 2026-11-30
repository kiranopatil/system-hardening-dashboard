# Central fleet agent — usage guide

> For the complete operator handbook (local audits, dashboard tour, push/pull models, API, troubleshooting), see [`usage.md`](usage.md).

The fleet agent runs **on the dashboard host**. It SSHes into each remote machine, runs the existing read-only `collect.py` there with `--stdout`, validates the returned snapshot, saves a local copy, and POSTs it to the dashboard's `/api/ingest` endpoint. No files are written on the remote machines.

```
remote host A (SSH) ─┐
remote host B (SSH) ─┼─> fleet_agent.py ─> data/fleet-agent/<host>.json
remote host C (SSH) ─┘                  └─> POST /api/ingest ─> /api/fleet ─> dashboard
```

## What you need

Before starting, decide:

1. **Common SSH username** for all hosts (for example `hardening`).
2. **Hostname list** — one hostname per line; add a second column for a short dashboard label if you want one.
3. **SSH key details** — where the private key lives on the dashboard host, or confirm that `ssh-agent` already holds it. If passwordless SSH already works, you only need to confirm it.
4. **Dashboard URL** — host/IP and port (default `http://127.0.0.1:8791`).
5. **Remote collector paths** — defaults are `/opt/system-hardening-dashboard/collect.py` and `checklist.json`.
6. **Privileges** — whether the collector must run with `sudo -n` on the remote hosts (needed for some checks such as `/etc/shadow`).

Set the ingest token locally as described below; never paste it into a shell history or commit it to the repository.

## 1. Prepare the remote hosts

Skip key generation if passwordless SSH is already in place.

```sh
# On the dashboard host, if a dedicated key is needed:
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_hardening -N ""

# For every hostname in your list:
ssh-copy-id -i ~/.ssh/id_ed25519_hardening.pub hardening@HOSTNAME
```

Install the collector files on each remote host. `deploy/install.sh` does this and also sets up per-host publishing; if you only want the central agent, copy the two files manually:

```sh
sudo install -d -m 0755 /opt/system-hardening-dashboard
sudo install -m 0644 collect.py checklist.json /opt/system-hardening-dashboard/
```

Verify from the dashboard host (replace the hostname):

```sh
ssh -i ~/.ssh/id_ed25519_hardening hardening@HOSTNAME \
  'python3 /opt/system-hardening-dashboard/collect.py --help'
```

If checks need elevated privileges, allow passwordless `sudo` for that one command on the remote host and set `"sudo": true` in the agent config.

## 2. Configure the agent

On the dashboard host:

```sh
cd /home/admin/system-hardening-dashboard
cp fleet-agent.example.json fleet-agent.json
cp hostlist.example.txt hostlist.txt
```

Edit `fleet-agent.json`:

```json
{
  "dashboard_url": "http://192.168.0.8:8791",
  "ingest_token_env": "HARDENING_INGEST_TOKEN",
  "common_user": "hardening",
  "ssh_key": "/home/admin/.ssh/id_ed25519_hardening",
  "hosts_file": "/home/admin/system-hardening-dashboard/hostlist.txt",
  "ssh_options": ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                  "-o", "StrictHostKeyChecking=accept-new"],
  "collector": "/opt/system-hardening-dashboard/collect.py",
  "checklist": "/opt/system-hardening-dashboard/checklist.json",
  "sudo": false,
  "timeout": 180,
  "retries": 1,
  "parallel": 4,
  "save_dir": "data/fleet-agent"
}
```

- `common_user` is prepended to every host that does not already include `user@`.
- `ssh_key` adds `-i <path>` to every SSH call. Leave it empty to use `ssh-agent` or the default key.
- `hosts_file` paths are resolved relative to the config file unless absolute.

Fill `hostlist.txt` with your list:

```
web01.example.internal web01
web02.example.internal web02
db01.example.internal db01
special@legacy.example.internal legacy
```

Format: `[user@]hostname [label]`. Blank lines and `#` comments are ignored. The label controls the host shown in the dashboard; without it, the hostname is used. Explicit entries in the JSON `hosts` array override entries with the same name from the hosts file, which is handy for one-off per-host settings (`sudo`, `timeout`, `extra_args`, `enabled: false`).

Set the ingest token to match the dashboard server:

```sh
export HARDENING_INGEST_TOKEN='a-shared-secret'
```

For scheduled runs, put it in `/etc/hardening-fleet-agent.env` with mode `0600` instead (the installer creates that file).

## 3. Validate and run

```sh
python3 fleet_agent.py --check          # config, hosts, token, paths
python3 fleet_agent.py --list           # resolved SSH targets and labels
python3 fleet_agent.py --dry-run        # print SSH commands, connect to nothing
python3 fleet_agent.py                  # poll every host once
```

Example output:

```
Polling 3 host(s) with 4 worker(s)...
HOST                     RESULT    SCORE  GAPS  DETAIL
web01                    ok        63.2%     8  2026-11-30T14:10:02+00:00
db01                     FAILED        -     -  SSH exited 255: Connection refused
legacy                   ok        47.9%    19  2026-11-30T14:10:05+00:00

2/3 hosts published; dashboard: http://192.168.0.8:8791
```

A failed host makes the process exit with status 1, so cron/systemd can alert on it. Each host is retried with exponential backoff (`retries` × `retry_delay`, capped at 60 seconds). `--hosts web01,db01` polls a subset; `--verbose` adds retry counts.

## 4. Schedule it

```sh
sudo ./deploy/install-fleet-agent.sh
# edit fleet-agent.json, hostlist.txt, and /etc/hardening-fleet-agent.env
systemctl status hardening-fleet-agent.timer
```

The timer runs every 3 minutes as the project owner. Without systemd, use cron:

```cron
*/3 * * * * set -a; . /etc/hardening-fleet-agent.env; set +a; /usr/bin/python3 /home/admin/system-hardening-dashboard/fleet_agent.py --config /home/admin/system-hardening-dashboard/fleet-agent.json
```

Without sudo, use the bundled process manager (reads `.fleet-agent.env`, defaults to 3 minutes):

```sh
./fleet-agent.sh start
./fleet-agent.sh status
./fleet-agent.sh stop
```

Or run the agent itself as a foreground loop: `python3 fleet_agent.py --interval 180`. The dashboard refreshes every 2 minutes and marks snapshots older than 10 minutes as **stale**.

## 5. See the results

Open the dashboard URL and click **Sync fleet** (or wait for the 2-minute auto-poll). Each host appears as its own tab with its score and gap count, and in the **Host comparison** table. Select a tab or click a table row to inspect that host's controls; the active host is reflected in the URL (`#host=...`). Local copies in `data/fleet-agent/` can also be loaded with **Add host snapshot** when using `file://`.

## 6. Add or remove hosts

Edit `hostlist.txt` and save — the next scheduled run uses the new list automatically. To disable a host without deleting it, add an override in the JSON config:

```json
"hosts": [{ "name": "legacy", "enabled": false }]
```

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `Permission denied (publickey)` | The dashboard host's public key is not in the remote user's `~/.ssh/authorized_keys`, or `ssh_key` points to the wrong private key. |
| `Host key verification failed` | First connection to that host. Pre-populate `~/.ssh/known_hosts` with `ssh-keyscan HOST >> ~/.ssh/known_hosts`, or keep `StrictHostKeyChecking=accept-new`. |
| `SSH exited 255` / connection refused | Host down, wrong port, or firewall. Add `-o`, `Port=...` to `ssh_options` if SSH uses a non-standard port. |
| `python3: command not found` | Set `python` to the interpreter path on that host, or set `collector` to the actual installed path. |
| `sudo: a password is required` | Configure passwordless sudo for the collector, or set `"sudo": false` and accept `unknown` for privileged checks. |
| `HTTP 403 from ingest` | The token in `HARDENING_INGEST_TOKEN` does not match `HARDENING_INGEST_TOKEN` on the dashboard server, or ingest is disabled there. |
| Host visible in agent output but not in dashboard | Check `/api/fleet`; the browser only polls over HTTP(S), so use **Sync fleet** or reload. |
| Some controls show `unknown` | Expected for missing tools or insufficient privileges; see the status semantics in `README.md`. |
| One host makes every run slow | Raise that host's `timeout` with an explicit `hosts` override (for example `{ "name": "192.168.0.9", "timeout": 600 }`). The loop starts its 3-minute countdown after the run finishes, so slow hosts don't overlap. |

## Security notes

- `BatchMode=yes` prevents interactive password prompts; a failed host is reported instead of hanging the run.
- Keep the ingest token out of the JSON config and out of source control. It is separate from the browser's Basic-auth password.
- Restrict the SSH key on each remote host to the collector command where possible (an `authorized_keys` `command=` restriction).
- Snapshots contain host weakness details and the ingest token crosses the same connection; use a trusted network/VPN or HTTPS.
- The agent never changes system configuration on the remote hosts, and `collect.py` uses `apt-get -s`/read-only queries only.
