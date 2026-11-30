#!/bin/sh
# One-shot audit + rebuild of the self-contained dashboard.
set -eu
cd "$(dirname "$0")"
python3 collect.py "$@"
python3 build.py
