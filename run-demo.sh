#!/bin/sh
set -eu

APP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROGRAM=${1:-examples/hello.exe}

case "$PROGRAM" in
    /*) ;;
    *) PROGRAM="$APP_DIR/$PROGRAM" ;;
esac

if [ ! -f "$PROGRAM" ]; then
    printf 'PE file not found: %s\n' "$PROGRAM" >&2
    exit 2
fi

cd "$APP_DIR"

status=0
if [ -x "$APP_DIR/bin/winbridge" ]; then
    "$APP_DIR/bin/winbridge" "$PROGRAM" || status=$?
elif command -v cargo >/dev/null 2>&1; then
    cargo run --locked -- "$PROGRAM" || status=$?
else
    printf 'Rust/Cargo est required. Install Rust, then rerun this script.\n' >&2
    status=127
fi

if [ "${SUD_LAUNCHER_PAUSE:-0}" = 1 ] && [ -t 0 ]; then
    printf '\nPress Enter to close this window...'
    IFS= read -r _
fi

exit "$status"
