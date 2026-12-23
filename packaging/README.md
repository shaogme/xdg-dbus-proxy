# Build and install

Build the executable and install the binary, manual page, license, sample
configuration, CLI and design documentation, JSON schema, and systemd units:

```sh
cargo build --release --workspace
DESTDIR=/tmp/xdg-dbus-proxy-root PREFIX=/usr ./packaging/install.sh
```

`DESTDIR` and `PREFIX` are optional. The script resolves source files relative
to itself, so it can be called from outside the repository root. It installs
the unit files as systemd user units, but does not enable or start them and
does not create a live configuration file. Copy the installed sample from
`share/doc/xdg-dbus-proxy/config.json` to
`~/.config/xdg-dbus-proxy/config.json`, set its backend address for the current
user, then enable the socket with `systemctl --user`.

Run the workspace checks and verify the staged install with `./tests/run.sh`.
That script enters the test shell defined in `tests/shell.nix`; nixpkgs is
locked by `npins/sources.json`. It also runs the NixOS QEMU integration test in
`tests/systemd-vm.nix`, which starts these user units through a live systemd
manager and verifies socket activation and D-Bus authentication.
