#!/bin/sh
# Process manager for the central fleet agent: start|stop|restart|status
# Environment:
#   HARDENING_FLEET_INTERVAL  seconds between polls (default 180)
#   HARDENING_FLEET_ENV       token file (default ./.fleet-agent.env)
#   HARDENING_FLEET_RUNTIME   pid/log directory (default /tmp/system-hardening-dashboard)
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RUNTIME=${HARDENING_FLEET_RUNTIME:-/tmp/system-hardening-dashboard}
PIDFILE="$RUNTIME/fleet-agent.pid"
LOGFILE="$RUNTIME/fleet-agent.log"
INTERVAL=${HARDENING_FLEET_INTERVAL:-180}
ENVFILE=${HARDENING_FLEET_ENV:-$DIR/.fleet-agent.env}
mkdir -p "$RUNTIME"

ACTION=${1:-}
[ "$#" -eq 0 ] || shift

running() {
  [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
}

start() {
  if running; then echo "Already running (PID $(cat "$PIDFILE"))"; return; fi
  if [ -f "$ENVFILE" ]; then
    set -a
    . "$ENVFILE"
    set +a
  fi
  setsid nohup python3 "$DIR/fleet_agent.py" --config "$DIR/fleet-agent.json" \
    --interval "$INTERVAL" "$@" >>"$LOGFILE" 2>&1 &
  echo $! >"$PIDFILE"
  echo "Started (PID $(cat "$PIDFILE")); interval ${INTERVAL}s; log: $LOGFILE"
  sleep 1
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
    echo "Running (PID $(cat "$PIDFILE")); interval ${INTERVAL}s"
    echo "Recent activity:"
    tail -n 12 "$LOGFILE" 2>/dev/null || true
  else
    echo "Not running."
  fi
}

case "$ACTION" in
  start) start "$@" ;;
  stop) stop ;;
  restart) stop; start "$@" ;;
  status) status ;;
  *) echo "Usage: $0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
