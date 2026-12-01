#!/bin/sh
set -eu

SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
APP_NAME=winbridge

fail() {
    printf 'Installation failed: %s\n' "$1" >&2
    exit 1
}

if [ "$(uname -s)" != Linux ]; then
    fail "WinBridge requires Linux."
fi
case "$(uname -m)" in
    x86_64|amd64) ;;
    *) fail "the current SUD engine targets Linux x86_64 (detected architecture: $(uname -m))." ;;
esac

if [ -n "${CARGO_HOME:-}" ]; then
    CARGO_BIN_DIR=$CARGO_HOME/bin
else
    CARGO_BIN_DIR=$HOME/.cargo/bin
fi
case ":${PATH:-}:" in
    *":$CARGO_BIN_DIR:"*) ;;
    *) PATH="$CARGO_BIN_DIR${PATH:+:$PATH}"; export PATH ;;
esac

if ! command -v cargo >/dev/null 2>&1; then
    if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
        fail "Rust/Cargo is missing. Install it with rustup, or install curl/wget so WinBridge can bootstrap it automatically. See https://rust-lang.org/install."
    fi
    RUSTUP_SCRIPT=$(mktemp "${TMPDIR:-/tmp}/winbridge-rustup.XXXXXX") || fail "could not create a temporary rustup installer file."
    trap 'rm -f "$RUSTUP_SCRIPT"' 0 HUP INT TERM
    printf 'Rust/Cargo is missing. Installing the minimal stable Rust toolchain with rustup (no root access required)…\n'
    if command -v curl >/dev/null 2>&1; then
        if ! curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
            https://sh.rustup.rs --output "$RUSTUP_SCRIPT"; then
            if command -v wget >/dev/null 2>&1; then
                wget --quiet --output-document="$RUSTUP_SCRIPT" https://sh.rustup.rs \
                    || fail "could not download the official rustup installer."
            else
                fail "could not download the official rustup installer."
            fi
        fi
    else
        wget --quiet --output-document="$RUSTUP_SCRIPT" https://sh.rustup.rs \
            || fail "could not download the official rustup installer."
    fi
    sh "$RUSTUP_SCRIPT" -y --profile minimal --default-toolchain stable \
        || fail "rustup could not install the stable Rust toolchain."
    PATH="$CARGO_BIN_DIR${PATH:+:$PATH}"
    export PATH
    command -v cargo >/dev/null 2>&1 \
        || fail "rustup completed, but Cargo was not found in $CARGO_BIN_DIR. Open a new terminal and rerun ./install.sh."
fi
command -v python3 >/dev/null 2>&1 || fail "Python 3.10+ is required for the dashboard."
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
    >/dev/null 2>&1 || fail "Python 3.10 or newer is required."
if [ -n "${CC:-}" ]; then
    command -v "$CC" >/dev/null 2>&1 || fail "the compiler selected by CC could not be found."
else
    command -v cc >/dev/null 2>&1 || fail "a C compiler available as cc is required by Cargo."
fi

if [ -n "${XDG_DATA_HOME:-}" ]; then
    DATA_HOME=$XDG_DATA_HOME
else
    DATA_HOME=$HOME/.local/share
fi
case "$DATA_HOME" in
    /*) ;;
    *) fail "XDG_DATA_HOME must be an absolute path." ;;
esac
APP_DIR=$DATA_HOME/$APP_NAME
USER_BIN_DIR=$HOME/.local/bin
DESKTOP_DIR=$DATA_HOME/applications
if [ -n "${XDG_CONFIG_HOME:-}" ]; then
    CONFIG_HOME=$XDG_CONFIG_HOME
else
    CONFIG_HOME=$HOME/.config
fi
case "$CONFIG_HOME" in
    /*) ;;
    *) fail "XDG_CONFIG_HOME must be an absolute path." ;;
esac

mkdir -p "$APP_DIR" "$USER_BIN_DIR" "$DESKTOP_DIR"
SOURCE_REAL=$(CDPATH= cd -- "$SOURCE_DIR" && pwd -P)
INSTALL_REAL=$(CDPATH= cd -- "$APP_DIR" && pwd -P)
if [ "$SOURCE_REAL" != "$INSTALL_REAL" ]; then
    cp -R \
        "$SOURCE_DIR/Cargo.toml" \
        "$SOURCE_DIR/Cargo.lock" \
        "$SOURCE_DIR/README.md" \
        "$SOURCE_DIR/src" \
        "$SOURCE_DIR/gui" \
        "$SOURCE_DIR/examples" \
        "$SOURCE_DIR/run-demo.sh" \
        "$SOURCE_DIR/start-gui.sh" \
        "$APP_DIR/"
fi

chmod 755 "$APP_DIR/run-demo.sh" "$APP_DIR/start-gui.sh"
printf 'Compilation de WinBridge…\n'
(cd "$APP_DIR" && CARGO_TARGET_DIR="$APP_DIR/target" cargo build --release --locked)
mkdir -p "$APP_DIR/bin"
install -m 755 "$APP_DIR/target/release/winbridge" "$APP_DIR/bin/winbridge"

# Keep the user's existing favorites when upgrading from the previous name.
OLD_FAVORITES=$CONFIG_HOME/sud-pe-prototype/favorites.json
NEW_FAVORITES=$CONFIG_HOME/winbridge/favorites.json
if [ -f "$OLD_FAVORITES" ] && [ ! -e "$NEW_FAVORITES" ]; then
    mkdir -p "$CONFIG_HOME/winbridge"
    cp "$OLD_FAVORITES" "$NEW_FAVORITES"
fi

cat > "$USER_BIN_DIR/winbridge" <<'EOF'
#!/bin/sh
set -eu
if [ -n "${XDG_DATA_HOME:-}" ]; then
    DATA_HOME=$XDG_DATA_HOME
else
    DATA_HOME=$HOME/.local/share
fi
if [ "$#" -gt 0 ]; then
    exec "$DATA_HOME/winbridge/bin/winbridge" "$@"
fi
exec "$DATA_HOME/winbridge/start-gui.sh"
EOF

cat > "$USER_BIN_DIR/winbridge-demo" <<'EOF'
#!/bin/sh
set -eu
if [ -n "${XDG_DATA_HOME:-}" ]; then
    DATA_HOME=$XDG_DATA_HOME
else
    DATA_HOME=$HOME/.local/share
fi
exec env SUD_LAUNCHER_PAUSE=1 "$DATA_HOME/winbridge/run-demo.sh" "$DATA_HOME/winbridge/examples/hello.exe"
EOF

cat > "$USER_BIN_DIR/winbridge-uninstall" <<'EOF'
#!/bin/sh
set -eu
if [ -n "${XDG_DATA_HOME:-}" ]; then
    DATA_HOME=$XDG_DATA_HOME
else
    DATA_HOME=$HOME/.local/share
fi
printf 'Remove WinBridge from %s? [y/N] ' "$DATA_HOME/winbridge"
IFS= read -r answer || answer=
case "$answer" in
    y|Y|yes|YES|Yes) ;;
    *) printf 'Uninstallation cancelled.\n'; exit 0 ;;
esac
rm -rf "$DATA_HOME/winbridge"
rm -f "$HOME/.local/bin/winbridge" "$HOME/.local/bin/winbridge-demo" \
    "$HOME/.local/bin/winbridge-uninstall"
rm -f "$DATA_HOME/applications/winbridge.desktop" \
    "$DATA_HOME/applications/winbridge-demo.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DATA_HOME/applications" >/dev/null 2>&1 || true
fi
printf 'WinBridge was removed. Favorites are preserved in the user configuration.\n'
EOF

chmod 755 "$USER_BIN_DIR/winbridge" "$USER_BIN_DIR/winbridge-demo" \
    "$USER_BIN_DIR/winbridge-uninstall"

# Put ~/.local/bin on the next interactive shell's PATH, without duplicating entries.
PATH_MARKER='# WinBridge user commands'
add_posix_path() {
    path_file=$1
    if [ -f "$path_file" ] && grep -Fq "$PATH_MARKER" "$path_file"; then
        return
    fi
    mkdir -p "$(dirname -- "$path_file")"
    cat >> "$path_file" <<'EOF'

# WinBridge user commands
case ":${PATH:-}:" in
    *":$HOME/.local/bin:"*) ;;
    *) PATH="$HOME/.local/bin${PATH:+:$PATH}" ;;
esac
export PATH
EOF
}

case "${SHELL##*/}" in
    bash) add_posix_path "$HOME/.profile"; add_posix_path "$HOME/.bashrc" ;;
    zsh) add_posix_path "$HOME/.profile"; add_posix_path "$HOME/.zshrc" ;;
    fish)
        FISH_CONFIG=$CONFIG_HOME/fish/config.fish
        if [ ! -f "$FISH_CONFIG" ] || ! grep -Fq '# WinBridge user commands' "$FISH_CONFIG"; then
            mkdir -p "$(dirname -- "$FISH_CONFIG")"
            cat >> "$FISH_CONFIG" <<'EOF'

# WinBridge user commands
if not contains -- "$HOME/.local/bin" $PATH
    set -gx PATH "$HOME/.local/bin" $PATH
end
EOF
        fi
        ;;
    *) add_posix_path "$HOME/.profile" ;;
esac

desktop_exec() {
    escaped=$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/%/%%/g')
    printf '"%s"' "$escaped"
}
COMMAND_EXEC=$(desktop_exec "$USER_BIN_DIR/winbridge")
DEMO_EXEC=$(desktop_exec "$USER_BIN_DIR/winbridge-demo")
cat > "$DESKTOP_DIR/winbridge.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=WinBridge
Comment=Windows application compatibility on Linux
Exec=$COMMAND_EXEC
TryExec=$COMMAND_EXEC
Icon=$APP_DIR/gui/assets/app-logo.png
Terminal=false
StartupNotify=true
Categories=Utility;System;
EOF

cat > "$DESKTOP_DIR/winbridge-demo.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=WinBridge PE demo
Comment=Run the included PE example
Exec=$DEMO_EXEC
TryExec=$DEMO_EXEC
Terminal=true
StartupNotify=false
Categories=Development;
EOF
chmod 644 "$DESKTOP_DIR/winbridge.desktop" "$DESKTOP_DIR/winbridge-demo.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi

# Remove stale launchers created by the earlier prototype name; preserve its data directory.
rm -f "$USER_BIN_DIR/sud-pe-run" "$USER_BIN_DIR/sud-pe-gui" \
    "$USER_BIN_DIR/sud-pe-demo" "$USER_BIN_DIR/sud-pe-uninstall"
rm -f "$DESKTOP_DIR/sud-pe-compatibility-center.desktop" "$DESKTOP_DIR/sud-pe-demo.desktop"

printf '\nInstallation complete. Open a new terminal, then run: winbridge\n'
printf 'Launch a PE directly: winbridge "/path/to/application.exe"\n'
printf 'Demo: winbridge-demo\n'
printf 'Uninstall: winbridge-uninstall\n'
case ":${PATH:-}:" in
    *":$USER_BIN_DIR:"*) ;;
    *) printf 'The updated PATH will be available in a new terminal.\n' ;;
esac
if ! command -v wine >/dev/null 2>&1; then
    printf 'Wine is not installed. Programs outside the small SUD-supported subset will not run.\n'
fi
