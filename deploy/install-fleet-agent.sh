#!/bin/sh
# Install the central fleet agent on the dashboard host and poll every 3 minutes.
# Edit fleet-agent.json and hostlist.txt in the project, or /etc/hardening-fleet-agent.env for the token.
set -eu
SRC=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CONFIG="$SRC/fleet-agent.json"
HOSTLIST="$SRC/hostlist.txt"
ENVFILE=/etc/hardening-fleet-agent.env
AGENT_USER=${SUDO_USER:-$(id -un)}
if [ "$AGENT_USER" = "root" ]; then
  AGENT_USER=$(stat -c %U "$SRC")
fi
AGENT_HOME=$(getent passwd "$AGENT_USER" | cut -d: -f6)
[ -n "$AGENT_HOME" ] || AGENT_HOME=$(eval echo "~$AGENT_USER")

if [ ! -f "$CONFIG" ]; then
  sudo install -o "$AGENT_USER" -g "$AGENT_USER" -m 0644 "$SRC/fleet-agent.example.json" "$CONFIG"
  echo "Created $CONFIG - edit the hosts list and dashboard URL."
fi
if [ ! -f "$HOSTLIST" ]; then
  sudo install -o "$AGENT_USER" -g "$AGENT_USER" -m 0644 "$SRC/hostlist.example.txt" "$HOSTLIST"
  echo "Created $HOSTLIST - paste your hostnames there."
fi

if [ ! -f "$ENVFILE" ]; then
  sudo sh -c 'umask 077; cat > "$1" <<EOF
HARDENING_INGEST_TOKEN=CHANGE_ME
EOF
' sh "$ENVFILE"
  echo "Created $ENVFILE - set the ingest token to match the dashboard server."
fi
sudo chown "$AGENT_USER:$AGENT_USER" "$ENVFILE"
sudo chmod 0600 "$ENVFILE"

if command -v systemctl >/dev/null 2>&1; then
  sudo sh -c '
    sed -e "s|@PROJECT_DIR@|$2|g" -e "s|@AGENT_USER@|$3|g" -e "s|@AGENT_HOME@|$4|g" "$1/deploy/hardening-fleet-agent.service" > /etc/systemd/system/hardening-fleet-agent.service
    sed -e "s|@PROJECT_DIR@|$2|g" -e "s|@AGENT_USER@|$3|g" -e "s|@AGENT_HOME@|$4|g" "$1/deploy/hardening-fleet-agent.timer" > /etc/systemd/system/hardening-fleet-agent.timer
    chmod 0644 /etc/systemd/system/hardening-fleet-agent.service /etc/systemd/system/hardening-fleet-agent.timer
  ' sh "$SRC" "$SRC" "$AGENT_USER" "$AGENT_HOME"
  sudo systemctl daemon-reload
  sudo systemctl enable --now hardening-fleet-agent.timer
  sudo systemctl restart hardening-fleet-agent.timer
  echo "Enabled polling every 3 minutes as $AGENT_USER."
  echo "Status: systemctl status hardening-fleet-agent.timer"
else
  echo "systemd not found; add a cron job instead:"
  echo "*/3 * * * * set -a; . $ENVFILE; set +a; /usr/bin/python3 $SRC/fleet_agent.py --config $CONFIG"
fi

echo "Validate: python3 $SRC/fleet_agent.py --config $CONFIG --check"
