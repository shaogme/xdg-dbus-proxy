#!/bin/sh
set -eu

script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
repo_root=$(CDPATH= cd "$script_dir/.." && pwd)

prefix=${PREFIX:-/usr}
destdir=${DESTDIR:-}
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    case $CARGO_TARGET_DIR in
        /*) target_dir=$CARGO_TARGET_DIR ;;
        *) target_dir=$repo_root/$CARGO_TARGET_DIR ;;
    esac
else
    target_dir=$(cd "$repo_root" && cargo metadata --format-version 1 --no-deps | \
        python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
fi
binary=$target_dir/release/xdg-dbus-proxy

if [ ! -x "$binary" ]; then
    printf '%s\n' "missing $binary; run cargo build --release --workspace first" >&2
    exit 1
fi

docdir=$destdir$prefix/share/doc/xdg-dbus-proxy

install -Dm755 "$binary" "$destdir$prefix/bin/xdg-dbus-proxy"
install -Dm644 "$repo_root/man/xdg-dbus-proxy.1" \
    "$destdir$prefix/share/man/man1/xdg-dbus-proxy.1"
install -Dm644 "$repo_root/LICENSE" \
    "$destdir$prefix/share/licenses/xdg-dbus-proxy/LICENSE"
install -Dm644 "$repo_root/examples/systemd/xdg-dbus-proxy.service" \
    "$destdir$prefix/lib/systemd/user/xdg-dbus-proxy.service"
install -Dm644 "$repo_root/examples/systemd/xdg-dbus-proxy.socket" \
    "$destdir$prefix/lib/systemd/user/xdg-dbus-proxy.socket"
install -Dm644 "$repo_root/examples/systemd/config.json" \
    "$docdir/config.json"
install -Dm644 "$repo_root/docs/cli.md" "$docdir/docs/cli.md"
install -Dm644 "$repo_root/docs/design.md" "$docdir/docs/design.md"
install -Dm644 "$repo_root/docs/schemas/proxy-config-v1.schema.json" \
    "$docdir/docs/schemas/proxy-config-v1.schema.json"
