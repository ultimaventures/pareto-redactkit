#!/bin/sh
# Pareto RedactKit setup: optional short alias/symlink.
# Usage: ./setup.sh [--alias NAME] [--no-alias]
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ALIAS=""
case "${1:-}" in
  --no-alias) echo "No alias installed. Run: python3 $DIR/redact.py"; exit 0 ;;
  --alias) ALIAS="${2:?--alias needs a name}" ;;
  "") printf 'Install a short alias for Pareto RedactKit? [rk] (enter name, "no" to skip): '
      read -r ALIAS; [ -z "$ALIAS" ] && ALIAS=rk
      [ "$ALIAS" = "no" ] && { echo "Skipped."; exit 0; } ;;
  *) echo "usage: ./setup.sh [--alias NAME] [--no-alias]" >&2; exit 1 ;;
esac
case "$ALIAS" in *[!A-Za-z0-9_-]*) echo "Invalid alias name." >&2; exit 1 ;; esac
if command -v "$ALIAS" >/dev/null 2>&1; then
  echo "Warning: '$ALIAS' already exists on PATH ($(command -v "$ALIAS"))." >&2
  echo "Re-run with a different --alias NAME." >&2; exit 1
fi
BIN="${HOME}/.local/bin"; mkdir -p "$BIN"
printf '#!/bin/sh\nexec python3 "%s/redact.py" "$@"\n' "$DIR" > "$BIN/$ALIAS"
chmod +x "$BIN/$ALIAS"
echo "Installed $BIN/$ALIAS (ensure ~/.local/bin is on PATH). Try: $ALIAS selftest"
