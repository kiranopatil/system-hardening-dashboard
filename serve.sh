#!/bin/sh
# Process manager for the hardening dashboard server: start|stop|restart|status
# Environment:
#   HARDENING_DASHBOARD_HOST    bind address (default 127.0.0.1; use 0.0.0.0 for LAN)
#   HARDENING_DASHBOARD_PORT    port (default 8791)
#   HARDENING_DASHBOARD_PASSWORD  password for remote access (auto-generated if unset)
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RUNTIME=${HARDENING_DASHBOARD_RUNTIME:-/tmp/system-hardening-dashboard}
PIDFILE="$RUNTIME/dashboard.pid"
LOGFILE="$RUNTIME/dashboard.log"
HOST=${HARDENING_DASHBOARD_HOST:-127.0.0.1}
PORT=${HARDENING_DASHBOARD_PORT:-8791}
mkdir -p "$RUNTIME"

ACTION=${1:-}
[ "$#" -eq 0 ] || shift

running() {
  [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

start() {
  if running; then echo "Already running (PID $(cat "$PIDFILE"))"; return; fi
  setsid nohup python3 "$DIR/serve.py" --host "$HOST" --port "$PORT" "$@" >>"$LOGFILE" 2>&1 &
  echo $! >"$PIDFILE"
  echo "Started (PID $(cat "$PIDFILE")); bind $HOST:$PORT; log: $LOGFILE"
  # The first startup refresh runs the collector before the listener binds.
  i=0
  while [ "$i" -lt 30 ]; do
    if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.4); sys.exit(s.connect_ex(('127.0.0.1',int(sys.argv[1]))))" "$PORT"; then
      break
    fi
    i=$((i+1))
    sleep 1
  done
  status
}

stop() {
  if running; then
    kill "$(cat "$PIDFILE")"
    rm -f "$PIDFILE"
    echo "Stopped."
  else
    echo "Not running."
    rm -f "$PIDFILE"
  fi
}

status() {
  if running; then
    echo "Running (PID $(cat "$PIDFILE"))"
    PASSWORD=${HARDENING_DASHBOARD_PASSWORD:-}
    if [ -z "$PASSWORD" ] && [ -f "$LOGFILE" ]; then
      PASSWORD=$(sed -n 's/.*password: //p' "$LOGFILE" | tail -n 1)
    fi
    python3 - "$PORT" "$PASSWORD" <<'PY'
import base64, json, sys, urllib.request
port, password = sys.argv[1], sys.argv[2]
request = urllib.request.Request(f"http://127.0.0.1:{port}/health")
if password:
    token = base64.b64encode(("admin:" + password).encode()).decode()
    request.add_header("Authorization", "Basic " + token)
try:
    with urllib.request.urlopen(request, timeout=3) as r:
        print("Health:", json.load(r))
except Exception as exc:
    print("Health: unavailable (" + str(exc) + ")")
PY
    echo "Recent log:"
    tail -n 8 "$LOGFILE" 2>/dev/null || true
  else
    echo "Not running."
  fi
}

case "$ACTION" in
  start) start "$@" ;;
  stop) stop ;;
  restart) stop; start "$@" ;;
  status) status ;;
  *) echo "Usage: $0 {start|stop|restart|status} [-- extra serve.py args]" >&2; exit 2 ;;
esac
