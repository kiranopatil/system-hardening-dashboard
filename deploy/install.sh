#!/bin/sh
# Install the read-only collector + publisher on a remote Debian/RHEL/macOS host.
# Edit /etc/hardening-dashboard.env after installation to set the central URL and token.
set -eu
SRC=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST=/opt/system-hardening-dashboard
ENVFILE=/etc/hardening-dashboard.env

sudo install -d -m 0755 "$DEST"
for item in checklist.json collect.py build.py template.html serve.py README.md; do
  sudo install -m 0644 "$SRC/$item" "$DEST/$item"
done

if [ ! -f "$ENVFILE" ]; then
  sudo sh -c 'cat > "$1" <<EOF
HARDENING_CENTRAL_URL=http://192.168.0.8:8791
HARDENING_INGEST_TOKEN=CHANGE_ME
EOF
chmod 0600 "$1"' sh "$ENVFILE"
  echo "Created $ENVFILE - edit it now with the real ingest token."
fi

if command -v systemctl >/dev/null 2>&1; then
  sudo install -m 0644 "$SRC/deploy/hardening-publish.service" /etc/systemd/system/hardening-publish.service
  sudo install -m 0644 "$SRC/deploy/hardening-publish.timer" /etc/systemd/system/hardening-publish.timer
  sudo systemctl daemon-reload
  sudo systemctl enable --now hardening-publish.timer
  echo "Enabled hourly publishing. Status: systemctl status hardening-publish.timer"
else
  echo "systemd not found; add a cron job instead:"
  echo "0 * * * * /usr/bin/python3 $DEST/collect.py --quiet --publish http://192.168.0.8:8791"
fi

echo "One-time test: HARDENING_INGEST_TOKEN=<token> python3 $DEST/collect.py --publish http://192.168.0.8:8791"
