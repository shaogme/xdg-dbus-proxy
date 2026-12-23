#!/bin/sh
set -eu

script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
repo_root=$(CDPATH= cd "$script_dir/.." && pwd)
suite=${1:-all}

case "$suite" in
    unit|real-bus|systemd-vm|stress|all)
        ;;
    *)
        printf '%s\n' "usage: $0 [unit|real-bus|systemd-vm|stress|all]" >&2
        exit 2
        ;;
esac

if [ "${XDP_TESTS_IN_NIX_SHELL:-}" != 1 ]; then
    exec nix-shell "$script_dir/shell.nix" --run \
        "XDP_TESTS_IN_NIX_SHELL=1 '$script_dir/run.sh' '$suite'"
fi

cd "$repo_root"

# nix-shell removes its private TMPDIR after exit, while an external sccache
# server can outlive that shell and retain the deleted path.
case "${RUSTC_WRAPPER:-}" in
    *sccache*)
        unset RUSTC_WRAPPER
        export SCCACHE_DISABLE=1
        ;;
esac

run_unit() {
    printf '%s\n' 'suite: unit'
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo cop --all-targets --all-features --workspace
}

run_real_bus() {
    printf '%s\n' 'suite: real-bus'
    cargo build -p xdg-dbus-proxy
    XDP_E2E_ARTIFACT_ROOT=/tmp/xdg-dbus-proxy-e2e python3 tests/e2e/run.py real-bus
}

run_stress() {
    printf '%s\n' 'suite: stress'
    cargo build -p xdg-dbus-proxy
    XDP_E2E_ARTIFACT_ROOT=/tmp/xdg-dbus-proxy-e2e python3 tests/e2e/run.py stress
}

run_release_and_package() {
    printf '%s\n' 'suite: release and package'
    cargo build --release --workspace
    cargo package --workspace --allow-dirty \
        --config 'patch.crates-io.dbus-wire.path="crates/dbus-wire"' \
        --config 'patch.crates-io.proxy-policy.path="crates/proxy-policy"' \
        --config 'patch.crates-io.proxy-runtime.path="crates/proxy-runtime"' \
        --config 'patch.crates-io.proxy-transport.path="crates/proxy-transport"' \
        --config 'patch.crates-io.xdg-dbus-proxy.path="crates/xdg-dbus-proxy"'

    staging_dir=$(mktemp -d)
    trap 'rm -rf "$staging_dir"' EXIT HUP INT TERM
    DESTDIR="$staging_dir" PREFIX=/usr ./packaging/install.sh

    for installed_file in \
        usr/bin/xdg-dbus-proxy \
        usr/share/licenses/xdg-dbus-proxy/LICENSE \
        usr/lib/systemd/user/xdg-dbus-proxy.service \
        usr/lib/systemd/user/xdg-dbus-proxy.socket \
        usr/share/doc/xdg-dbus-proxy/config.json \
        usr/share/doc/xdg-dbus-proxy/docs/cli.md \
        usr/share/doc/xdg-dbus-proxy/docs/design.md \
        usr/share/doc/xdg-dbus-proxy/docs/schemas/proxy-config-v1.schema.json \
        usr/share/man/man1/xdg-dbus-proxy.1; do
        if [ ! -f "$staging_dir/$installed_file" ]; then
            printf '%s\n' "missing staged install file: $installed_file" >&2
            exit 1
        fi
    done

    "$staging_dir/usr/bin/xdg-dbus-proxy" --help >/dev/null
    "$staging_dir/usr/bin/xdg-dbus-proxy" --version >/dev/null
    python3 -m json.tool docs/schemas/proxy-config-v1.schema.json >/dev/null
    python3 -m json.tool examples/systemd/config.json >/dev/null
    rm -rf "$staging_dir"
    trap - EXIT HUP INT TERM
}

run_systemd_vm() {
    printf '%s\n' 'suite: systemd-vm'
    nix-build "$script_dir/systemd-vm.nix" --no-out-link
}

case "$suite" in
    unit)
        run_unit
        ;;
    real-bus)
        run_real_bus
        ;;
    systemd-vm)
        run_systemd_vm
        ;;
    stress)
        run_stress
        ;;
    all)
        run_unit
        run_real_bus
        run_release_and_package
        run_systemd_vm
        ;;
esac
