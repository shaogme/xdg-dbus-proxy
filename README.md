# xdg-dbus-proxy

`xdg-dbus-proxy` is a Unix D-Bus proxy that exposes local Unix-domain socket
listeners and forwards authenticated client connections to one or more Unix
D-Bus backends. It can relay traffic unchanged or enforce a configurable
filtering policy.

**License:** This project uses a project-specific Permissive No-Anthropic
License (`LicenseRef-NoAnthropic-1.0`). It grants broad, royalty-free rights
to eligible users and sets restrictions and limited exceptions for Anthropic,
PBC and related parties as defined by the license. Redistribution also has
conditions. See [LICENSE](LICENSE) for the complete terms.

The project is currently distributed as source. Clone this repository and
build the executable with Cargo; this README does not assume a prebuilt binary
or an operating-system package.

## Features

- Opaque forwarding for authenticated D-Bus frames.
- Filtered forwarding with name visibility, access levels, method-call rules,
  broadcast-signal rules, and a separate service-activation allowlist.
- Routing across multiple Unix D-Bus backends, with aliases and a merged
  client-visible bus view.
- Optional dynamic authorization through a local Unix `SOCK_SEQPACKET`
  service.
- Pathname, inherited-FD, and systemd socket-activated listeners.
- D-Bus Unix file-descriptor forwarding when both sides negotiate it.
- Bounded message, queue, connection, reply, and descriptor resources.
- Text or JSON logging with selectable categories and message-header allowlists.

## Requirements

- Rust 1.85 or newer and Cargo. The workspace uses Rust 2024.
- A Unix-like operating system with Unix-domain stream sockets.
- A D-Bus backend reachable over a Unix socket. Linux abstract Unix sockets
  are also supported.

Some features are platform-specific. Peer-credential authentication and
abstract Unix socket addresses are supported on Linux. Systemd listener mode
requires systemd socket activation.

The proxy accepts Unix D-Bus backend endpoints using `unix:path=...` and, on
Linux, `unix:abstract=...`. Other transports, including TCP endpoints, are not
used as backends.

## Build and install from source

Clone the repository and build the workspace in release mode:

```sh
git clone https://github.com/shaogme/xdg-dbus-proxy.git
cd xdg-dbus-proxy
cargo build --release --workspace --locked
```

Cargo writes the executable to `target/release/xdg-dbus-proxy`. Install it for
the current user:

```sh
install -Dm755 target/release/xdg-dbus-proxy \
  "$HOME/.local/bin/xdg-dbus-proxy"
```

Ensure `$HOME/.local/bin` is on `PATH`, then check the executable:

```sh
xdg-dbus-proxy --version
xdg-dbus-proxy --help
```

To install it system-wide instead, use an appropriate privileged install path:

```sh
sudo install -Dm755 target/release/xdg-dbus-proxy \
  /usr/local/bin/xdg-dbus-proxy
```

## Quick start: opaque proxy

Opaque mode is the default. It relays authenticated D-Bus frames without
applying name or message policy. Start the proxy in one terminal, using the
current session bus address and a new socket path in the runtime directory:

```sh
xdg-dbus-proxy \
  "$DBUS_SESSION_BUS_ADDRESS" \
  "$XDG_RUNTIME_DIR/app-bus.sock"
```

Point a client at the new socket from another terminal:

```sh
DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/app-bus.sock" \
  your-dbus-client
```

Replace `your-dbus-client` with the application or D-Bus tool to run. The
backend address must identify a Unix D-Bus endpoint supported by the runtime.

## Filtered proxy

Pass `--filter` after an `ADDRESS PATH` pair to enable policy enforcement. A
filtered positional proxy starts with an empty policy, so grant only the names
and operations the client needs:

```sh
xdg-dbus-proxy \
  "$DBUS_SESSION_BUS_ADDRESS" \
  "$XDG_RUNTIME_DIR/limited-bus.sock" \
  --filter \
  --see=org.example.Status \
  --client-call=org.example.Control=org.example.Control1.Reload@/org/example/Control \
  --backend-broadcast-signal=org.example.Events=org.example.Events1.Changed@/org/example/Events
```

The options following a pair apply to that pair. Use the resulting socket as a
client's bus address in the same way as in the opaque example.

The rule names include message direction. `--client-call` and
`--client-broadcast-signal` authorize messages sent by the application through
the proxy to its backend. `--backend-broadcast-signal` authorizes a backend
broadcast delivered to the client and still requires a matching client
`AddMatch` subscription. A client-originated broadcast signal does not require
the client to subscribe to itself.

SEE and TALK grants accumulate independently. OWN is a separate permission for
name ownership operations:

| Level | Effect |
| --- | --- |
| `SEE` | Makes names visible and permits relevant read-only name and owner queries. |
| `TALK` | Adds ordinary calls and signals, subject to applicable message checks. |
| `OWN` | Adds name ownership operations. |

Service activation has independent `start` and `list` permissions. `start`
controls `StartServiceByName` and method calls that would start an unowned
well-known name. Those calls also need ordinary `TALK` or `client_calls`
permission.
Calls to an owned service need only ordinary call permission. `list` controls
which names appear in `ListActivatableNames`; it does not grant start or call
permission, and `SEE` does not affect that list. Both permissions default to
empty. The CLI accepts repeatable `--activation-start=NAME` and
`--activation-list=NAME` options; `NAME.*` selects a namespace.

For a Portal that clients may start and call only through one method, use:

```json
"policy": {
  "activation": {
    "start": [
      { "kind": "exact", "base": "org.freedesktop.portal.Desktop", "backend": "session" }
    ],
    "list": [
      { "kind": "exact", "base": "org.freedesktop.portal.Desktop", "backend": "session" }
    ]
  }
}
```

The namespace selector also matches its base name and names separated from
the base by a dot, such as `org.example.Firefox.profile_1`. The optional
`backend` selector must name a configured backend; omit it to match every
backend. An explicit `null` is rejected. Rules match the client-visible name
before alias rewriting.

Add a narrow `client_calls` rule only when the client needs a specific Portal method.
For aliases, list the client-visible name.

To allow a client to send the dbusmenu `LayoutUpdated` broadcast without
granting broad `TALK` access to `org.freedesktop.DBus`, add this policy entry:

```json
"client_broadcast_signals": [
  {
    "path": { "kind": "exact", "value": "/com/canonical/dbusmenu" },
    "interface": "com.canonical.dbusmenu",
    "member": "LayoutUpdated"
  }
]
```

The rule matches only a signal with no destination and the configured
interface, member, and optional path. A client signal with a destination still
uses the existing unicast authorization. The reverse direction uses
`backend_broadcast_signals` for broadcasts and the inbound backend and peer
rule groups for directed messages.

Backend-initiated method calls and unicast signals may target the client's
backend unique name or a well-known name currently owned by that client on the
same backend. The destination ownership check and sender access check are
independent. An explicit sender `TALK` grant allows either message type;
otherwise a matching `policy.inbound.backend.method_calls` or
`policy.inbound.backend.unicast_signals` rule authorizes its own message type.
`OWN` never grants sender access, name visibility, or read-only owner queries.
Unknown, pending, failed, or transferred well-known ownership is denied.

Clients connected through the same filtered listener can address one another by
well-known names or by a unique name returned from `GetNameOwner`. The proxy
routes a unique name to the backend connection that owns it. Peer messages need
an explicit rule under `policy.inbound.peer.method_calls` or
`policy.inbound.peer.unicast_signals`; ordinary `TALK` and backend inbound rules
do not authorize a recognized same-listener peer message. Both endpoints must
be active clients on the same backend. Rules require sender, destination,
interface, and member, and can include a path and exact message signature.
Well-known endpoint selectors match each endpoint's current client-visible
owned names, including aliases. Owner transfer and disconnect remove the old
identity from peer matching.

Ordinary backend method calls addressed to the client use
`policy.inbound.backend.method_calls`; directed backend signals use
`policy.inbound.backend.unicast_signals`. Each rule requires `sender`,
`destination`, `interface`, and `member`; `path` is optional. The fields match
together, and rules in one array are alternatives. Sender selectors use the
same exact, namespace, PID-ID, and unique forms as `see` and `talk`.
Destination selectors use exact, namespace, and PID-ID patterns for well-known
names or `{ "kind": "unique" }` for the client's backend unique name. These
rules do not authorize broadcast signals.

Name patterns can match one exact well-known name, a dotted namespace such as
`org.example.*`, or a PID-ID name such as `org.example.Worker-*-*`, which
matches names like `org.example.Worker-4312-1`. Routing and deny rules use this
name shape without querying an owner. PID must be a canonical positive ASCII
decimal number that fits `u32`; ID must be a nonempty ASCII decimal string and
may have leading zeros or exceed `u32`. Access, call, and broadcast rules, as
well as inbound sender selectors, compare PID with the
resolved owner-side PID: the accepted socket's host-visible PID for the
current client, and the backend owner tracker's PID for other owners. For
backend inbound well-known destinations, the backend must first
confirm that
the name belongs to the current client; the client-visible name PID is then
compared with the client's namespace PID from trusted `NSpid` data. Missing or
zero namespace PID data fails closed without a host-PID fallback. ID does not
affect identity checks.

To migrate an old name pattern, change the CLI form `BASE-*` to `BASE-*-*` and
the JSON kind `pid_suffix` to `pid_id`. The configuration version remains 1.
`--client-call` and `--backend-broadcast-signal` add narrower rules. All fields
present in one rule must match; repeated rules are alternatives. Backend
broadcast rules require a matching client D-Bus `AddMatch` rule. The policy selector
`:*` matches valid unique names: `--see=:*` makes them visible, while
`--talk=:*` grants broad TALK access to all of them. The latter should be used
only when the configuration intends to allow ordinary calls and signals from
every unique name. The removed `--sloppy-names` option suggests migrating to
`--see=:*`; JSON configurations migrate `sloppy_names: true` to a
`{ "kind": "unique" }` entry in `policy.see`. Configuration version remains 1.

The old JSON fields `calls`, `broadcasts`, `callbacks`, and `unicast_signals`
are rejected. Use `client_calls`, `backend_broadcast_signals`,
`inbound.backend.method_calls`, and `inbound.backend.unicast_signals`, respectively.
The old top-level `backend_callbacks` and `backend_unicast_signals` fields are
also rejected and must move under `inbound.backend`. The old CLI
options `--call` and `--broadcast` are rejected in favor of
`--client-call` and `--backend-broadcast-signal`.

## JSON configuration

Use `--config=FILE` for named backends, multiple listeners, routing, aliases,
limits, structured logging, or dynamic policy. JSON configuration is UTF-8,
versioned, and limited to 4 MiB. The loader rejects unknown fields, duplicate
object keys, and invalid references. Every proxy requires a default backend;
filter-mode proxies also require a `policy` object.

This minimal example exposes one filtered listener and allows a narrow method
call:

```json
{
  "version": 1,
  "backends": [
    { "name": "session", "address": "unix:path=/run/user/1000/bus" }
  ],
  "proxies": [
    {
      "name": "app",
      "listener": {
        "kind": "path",
        "path": "/run/user/1000/app-bus.sock"
      },
      "mode": "filter",
      "default_backend": "session",
      "policy": {
        "see": [
          { "kind": "exact", "base": "org.example.Status" }
        ],
        "client_calls": [
          {
            "name": { "kind": "exact", "base": "org.example.Control" },
            "path": { "kind": "exact", "value": "/org/example/Control" },
            "interface": "org.example.Control1",
            "member": "Reload"
          }
        ]
      }
    }
  ]
}
```

Replace the example UID and paths with values for the current user. Save the
file, for example as `app-proxy.json`, then run:

```sh
xdg-dbus-proxy --config=app-proxy.json
```

Listener kinds are `path`, inherited `fd`, and named `systemd` activation.
Filter proxies can route names to different backends, deny names, and map
backend names to client-visible aliases. Their routed backends are presented as
one filtered bus view, with session-scoped unique-name mappings. See the
[command-line and configuration reference](docs/cli.md) for complete field
definitions and examples, and the
[version 1 JSON Schema](docs/schemas/proxy-config-v1.schema.json) for the
configuration shape.

Logging is configured per proxy with `level`, `format`, and one or more
`categories`. The `message_headers` allowlist defaults to empty. Positional
logging uses `--log-level`, `--log-format`, and repeatable `--log-category`
options. Configuration `version` remains `1`, but `log.events` and the old
`--log` shortcut have been removed; migrate them to `log.categories` and
explicit CLI options.

## Authentication and readiness

The default `auth_identity` is `proxy`: the proxy authenticates to its backend
as its effective user. With `auth_identity=peer`, the proxy uses the accepted
client connection's kernel-reported UID and GID for backend authentication; the
backend sees the proxy process as the kernel peer because Linux only permits an
unprivileged sender to pass its own PID. This is Linux-only and fails closed if
the credentials cannot be obtained or relayed.

The global `--fd=FD` option writes one readiness byte after listeners and
required filtered-backend owner monitors are ready. The process exits when the
other end of that descriptor closes. It can be used by a supervisor as both a
readiness notification and a lifetime channel. The process also handles
`SIGINT` and `SIGTERM`.

For pathname listeners, an existing path is an error by default. The
`--remove-stale-socket` option permits removal only when the existing entry is
verified to be a stale socket.

## Project layout

The Rust workspace separates protocol, transport, and policy responsibilities:

| Crate | Responsibility |
| --- | --- |
| `dbus-wire` | D-Bus authentication, message framing and decoding, signatures, match rules, and descriptor/frame association. |
| `proxy-transport` | Unix listeners, activation, peer credentials, descriptor I/O, and bounded pumps. |
| `proxy-policy` | Name patterns, access rules, routes, aliases, and owner state. |
| `proxy-runtime` | Reply and serial tracking, dynamic-policy protocol, and virtual multi-backend bus state. |
| `xdg-dbus-proxy` | CLI and JSON config, runtime lifecycle, filtering pipeline, and logging. |

The implementation and policy model are described in the
[system design document](docs/design.md). The repository also includes a
[manual page](man/xdg-dbus-proxy.1) and
[systemd socket activation examples](examples/systemd/).

## Development

Run the Rust unit tests with:

```sh
cargo test --workspace
```

The end-to-end test harness is in `tests/`; it uses Nix to provide its test
environment. See `tests/run.sh` for the available suites.

## License

The project is licensed under the project-specific **Permissive No-Anthropic
License** (`LicenseRef-NoAnthropic-1.0`). Read the full [LICENSE](LICENSE) for
the rights, conditions, exclusions, and redistribution requirements.
