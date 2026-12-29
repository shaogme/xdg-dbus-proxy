# Command-line reference

`xdg-dbus-proxy` creates local Unix-domain socket listeners and forwards
authenticated D-Bus connections to one or more Unix D-Bus backends. It can
either relay D-Bus traffic opaquely or apply a filtering policy. The executable
accepts a compact positional form for simple proxies and a versioned JSON
configuration for multiple listeners, backends, routes, and runtime limits.

The [version 1 JSON Schema](schemas/proxy-config-v1.schema.json) describes the
configuration field shapes. The checks listed here also include constraints
enforced by the runtime.

## Synopsis

```text
xdg-dbus-proxy [GLOBAL-OPTION ...] ADDRESS PATH [PROXY-OPTION ...] ...
xdg-dbus-proxy [GLOBAL-OPTION ...] --config=FILE
```

`ADDRESS` is a D-Bus backend address and `PATH` is a local Unix socket path for
clients. The positional form accepts multiple `ADDRESS PATH` pairs. Options
such as `--filter` and `--talk` apply to the pair immediately before them.
Global options must be given before the first pair.

The JSON form loads one configuration file. It cannot be combined with
positional proxy pairs. `--fd=FD` may be used with either form.

## Global options

| Option | Description |
| --- | --- |
| `--help` | Print usage and exit. |
| `--version` | Print the program version and exit. |
| `--config=FILE` | Load a version 1 JSON configuration. This option may appear once. |
| `--fd=FD` | Write one byte to the descriptor after listeners and required filtered-backend owner monitors are ready. The process stops when the descriptor's peer closes. If repeated, the last value is used. |
| `--args=FD` | Read NUL-separated arguments from the descriptor through EOF and insert them at this position in the argument list. |

Descriptor values must be non-negative decimal numbers. `--args` duplicates
the descriptor before reading, so the original descriptor remains open. An
input ending in NUL does not create an additional argument. With no JSON
configuration, argument expansion is limited to 1 MiB of input bytes and
16,384 expanded arguments. The JSON `max_args_bytes` and `max_args_count`
limits override these defaults when a leading `--config=FILE` is present.

`--fd` is a readiness and lifetime channel, not a listener. It receives one
ready byte only after startup has prepared listeners and initialized required
owner monitors. Closing the other end requests shutdown.

## Positional proxy options

Each proxy option applies to the preceding `ADDRESS PATH` pair. Options can be
repeated where noted.

| Option | Description |
| --- | --- |
| `--filter` | Enable policy filtering. Positional mode has one backend for this proxy and starts with an empty policy; add access or message rules to grant service access. |
| `--log-level=LEVEL` | Select `error`, `warn`, `info`, `debug`, or `trace` for this proxy. Defaults to `info` when logging is configured. |
| `--log-format=FORMAT` | Select `json` or `text`. Defaults to `json` when logging is configured. |
| `--log-category=CATEGORY` | Enable one category. Repeatable; at least one category is required when any `--log-*` option is used. |
| `--log-message-header=FIELD` | Allow one message header field (`path`, `interface`, `member`, `sender`, or `destination`) in trace message records. Repeatable. |
| `--see=NAME` | Grant `SEE` access to a well-known name pattern or `:*` for unique names. Repeatable. |
| `--talk=NAME` | Grant `TALK` access to a well-known name pattern or `:*` for unique names. Repeatable. |
| `--activation-start=NAME` | Allow explicit starts and calls that trigger activation for an exact well-known name or `NAME.*` namespace. Repeatable. |
| `--activation-list=NAME` | Show an exact well-known name or `NAME.*` namespace in `ListActivatableNames`. Repeatable. |
| `--own=NAME` | Grant `OWN` access to a name pattern. Repeatable. |
| `--client-call=NAME=RULE` | Add a client-to-backend method-call rule. `NAME` may be a well-known name pattern or `:*`. Repeatable; any matching rule can authorize the call. |
| `--client-broadcast-signal=INTERFACE.MEMBER[@PATH]` | Add a client-to-backend broadcast-signal rule. Interface and member are required; path is optional and may end in `/*` for a namespace. Repeatable. No client `AddMatch` subscription is required. |
| `--backend-broadcast-signal=NAME=RULE` | Add a backend-to-client broadcast-signal rule. `NAME` may be a well-known name pattern or `:*`. Repeatable; delivery still requires a matching client `AddMatch` subscription. |
| `--auth-identity=proxy` or `--auth-identity=peer` | Select the identity used to authenticate to the backend. The default is `proxy`. |
| `--remove-stale-socket` | Allow removal of a verified stale socket at this listener path. |

Without `--filter`, the proxy runs in opaque mode. Opaque mode forwards
authenticated D-Bus frames without applying name or message policy. It still
uses the D-Bus authentication exchange and bounded frame and descriptor
handling.

### Name patterns

`NAME` must be a valid well-known D-Bus name or one of these patterns:

| Form | Matches |
| --- | --- |
| `org.example.Service` | Exactly that well-known name. |
| `org.example.*` | The base name and names below its dotted namespace, such as `org.example.Service`. It does not match `org.examples.Service`. |
| `org.example.Worker-*-*` | Names with exactly two decimal fields after the base, such as `org.example.Worker-4312-1`. |

The PID must be a positive canonical ASCII decimal number that fits `u32`;
zero, leading zeros, and overflow are invalid. The item ID must contain one or
more ASCII decimal digits. It may have leading zeros and is not converted to an
integer. Extra fields are invalid. Route and deny rules use this shape without
querying an owner, so routing can happen before a service starts. Access,
client-call, backend-broadcast, and inbound sender selectors,
compare the name PID with the resolved owner-side PID. The current client's
names use the accepted socket's host-visible PID; other owners use the PID
recorded by the backend owner tracker. Backend inbound destinations first
require the selected backend to confirm that the name belongs to this client;
then compare the visible name PID with the client's namespace PID from `NSpid`.
Missing or zero namespace PID data fails closed without a host-PID fallback.
Exact, namespace, and unique destination selectors do not use PID data. Aliases
match the client-visible name while retaining the source-owner check on that
backend.

The old CLI form `BASE-*` is rejected; use `BASE-*-*`. In JSON, change the
name-pattern kind from `pid_suffix` to `pid_id` and keep top-level
`"version": 1`. Move `backend_callbacks` and `backend_unicast_signals` to
`policy.inbound.backend.method_calls` and
`policy.inbound.backend.unicast_signals`. The configuration version remains 1.

Patterns do not match unique names such as `:1.42`. Policy selectors also
accept `:*`, which matches every valid unique name. It is accepted only by
`--see`, `--talk`, `--client-call`, and `--backend-broadcast-signal`; `--own`
remains limited to well-known name patterns. In JSON, `{ "kind": "unique" }` is also accepted
for inbound sender and destination selectors. The selector is policy syntax and is never
treated as a D-Bus name or route destination. In a multi-backend proxy, sender
selectors match names from the backend currently being checked.

`--see=:*` makes unique names visible but does not allow ordinary calls or
unicast signals. `--talk=:*` grants broad `TALK` access to all unique names and
allows ordinary calls and signals subject to the existing message checks. Use
it only when the configuration intentionally grants that broad access. The
removed `--sloppy-names` option reports `--see=:*` as its migration.

`SEE` and `TALK` grants accumulate independently. `OWN` is a separate
permission:

* `SEE` makes names visible and allows the relevant read-only name and owner
  queries.
* `TALK` permits ordinary method calls and signals, subject to message rules.
* `OWN` permits `RequestName` and `ReleaseName` for matching well-known names.
  It does not grant ordinary-message access, name visibility, or read-only
  owner queries.

Service activation has separate `start` and `list` permissions. `start`
authorizes `StartServiceByName` even when the target already has an owner. It
also gates a method call to an unowned well-known name, which must separately
pass ordinary `TALK` or `client_calls` authorization. Calls to owned services do not
need `start`. Unique destinations skip activation checks. If the owner snapshot
is incomplete, calls to well-known names fail closed.

`list` alone controls `ListActivatableNames`; it neither grants start nor
ordinary call access. `SEE` does not affect this list, and an empty list policy
returns an empty array. The repeatable `--activation-start=NAME` and
`--activation-list=NAME` options accept exact names and `NAME.*` namespaces.
For positional proxies, each rule applies to the proxy's routed backend.
JSON rules can optionally name a `backend`. Rules match the client-visible
name before alias rewriting.

Backend-initiated method calls and unicast signals can target the client's
backend unique name or a well-known name currently owned by the client on that
backend. The proxy checks target ownership separately from sender access. An
explicit sender `TALK` grant authorizes either message type. Otherwise a
matching JSON `inbound.backend.method_calls` or
`inbound.backend.unicast_signals` rule authorizes only that message type.
Unknown or transferred ownership is denied, and owner-dependent checks fail
closed while an owner snapshot is pending or has failed.

Clients connected through one filtered listener can also send directed method
calls and signals to each other on the same backend. A unique destination
returned by `GetNameOwner` resolves to the owning connection. These messages
must match `policy.inbound.peer.method_calls` or
`policy.inbound.peer.unicast_signals`; TALK and ordinary backend rules do not
bypass a peer rule. Both endpoints must be active clients on this listener and
backend. Rules require sender, destination, interface, and member, with
optional path and exact message signature.

`client_calls` and `backend_broadcast_signals` grant narrower permissions. A rule's name
and each configured method, path, interface, or member field must match.
Repeating a rule option adds an alternative.

JSON `inbound.backend.method_calls` rules authorize ordinary backend method
calls addressed to the current client. `inbound.backend.unicast_signals` rules
authorize ordinary backend signals with a destination.
Each rule requires `sender`, `destination`, `interface`, and `member`; `path`
is optional. All fields match together, and rules within an array are
alternatives. Sender selectors have the same exact, namespace, PID-ID, and
unique forms as `see` and `talk`. Destination selectors use exact, namespace,
or PID-ID well-known-name patterns, or `{ "kind": "unique" }` for the current
client's backend unique name. Well-known destinations must belong to the
client on the current backend, and the client-visible alias is used for
pattern matching. These rules do not authorize broadcast signals.

`policy.inbound.peer` has the same `method_calls` and `unicast_signals` arrays.
Each peer rule has required `sender`, `destination`, `interface`, and `member`
selectors, with optional `path` and `signature`. Endpoint names use the current
owner snapshot and aliases. Unknown unique names, owner transfers, incomplete
snapshots, inactive peers, and peers on another backend fail closed. OWN does
not authorize peer traffic.

### Legacy call and broadcast rule syntax

The positional `RULE` syntax is:

```text
[METHOD][@PATH]
```

`METHOD` can be omitted or set to `*` to match any interface and member. It can
also be `interface.*` to match any member on one interface, or
`interface.member` to match one method or signal member. `PATH` is optional;
when present, it is an exact object path unless it ends in `/*`, which matches
that path and descendants on a slash boundary. For example:

```text
--client-call=org.example.Control=org.example.Control1.Reload@/org/example/Control
--client-call=org.example.Service=org.example.Service1.*@/org/example/Service/*
--backend-broadcast-signal=org.example.Events=org.example.Events1.Changed@/org/example/Events
--client-broadcast-signal=com.canonical.dbusmenu.LayoutUpdated@/com/canonical/dbusmenu
```

Call rules apply to method calls. Backend broadcast rules apply to
destination-less signals from the matching sender; clients must also have
registered a D-Bus match rule for the signal. `--client-broadcast-signal`
requires `INTERFACE.MEMBER` and accepts an optional `@PATH`; it does not
require a client match subscription.

### Backend addresses and authentication identity

Backend addresses must contain at least one supported Unix endpoint. The
runtime accepts `unix:path=...` and, on Linux, `unix:abstract=...`. Address
values support D-Bus percent escapes. Several alternatives can be separated
with semicolons; supported Unix endpoints are tried in order. Optional `guid`
fields are accepted when they contain a 32-character hexadecimal GUID. Other
Unix address fields and non-Unix transports are not supported as endpoints.

`proxy` authenticates to the backend as the proxy process's effective user.
`peer` uses the kernel-reported credentials of the connecting client. Peer
identity is supported on Linux and fails closed if credentials cannot be
obtained or relayed.

Path listeners fail if the path already exists unless `--remove-stale-socket`
is set and the existing entry is verified as a stale socket. The runtime
checks the listener path during startup and cleanup.

### Positional examples

Create an opaque proxy for one backend:

```sh
xdg-dbus-proxy \
  'unix:path=/run/user/1000/bus' \
  "$XDG_RUNTIME_DIR/app-bus.sock"
```

Create a filtered proxy and grant narrow access:

```sh
xdg-dbus-proxy \
  'unix:path=/run/user/1000/bus' \
  "$XDG_RUNTIME_DIR/app-bus.sock" \
  --filter \
  --see=org.example.Status \
  --talk=org.example.Control \
  --client-call=org.example.Control=org.example.Control1.Reload@/org/example/Control \
  --backend-broadcast-signal=org.example.Events=org.example.Events1.Changed@/org/example/Events
```

Add `--fd=3` before the address pair when a supervisor needs a readiness
notification and can keep descriptor 3 open for the proxy's lifetime.

## JSON configuration

Configuration files are UTF-8 JSON, limited to 4 MiB. The root object requires
`version`, `backends`, and `proxies`; `version` must be `1`. The loader rejects
duplicate object keys, unknown fields, duplicate names, and invalid
cross-references.

### Root and backend fields

```json
{
  "version": 1,
  "backends": [
    { "name": "session", "address": "unix:path=/run/user/1000/bus" },
    { "name": "isolated", "address": "unix:path=/run/example/isolated-bus" }
  ],
  "proxies": []
}
```

At least one backend and one proxy are required. Backend `name` values are
unique identifiers (1 to 63 ASCII characters, starting with a letter and
continuing with letters, digits, `_`, or `-`). `address` follows the Unix
backend-address rules above.

### Proxy fields

Every proxy requires `name`, `listener`, and `mode`.

| Field | Meaning |
| --- | --- |
| `name` | Unique proxy identifier, using the backend identifier syntax. It is used in structured log records. |
| `listener` | One of the listener objects described below. |
| `mode` | `opaque` or `filter`. |
| `default_backend` | Required by this runtime for both modes. Names a configured backend. |
| `routes` | Filter-mode name-to-backend rules. Opaque mode does not support routes. |
| `deny` | Filter-mode name patterns that routing always rejects. |
| `aliases` | Filter-mode mappings between a backend's source name and the name clients see. |
| `policy` | Filter-mode access and message rules. Required in filter mode; an empty object is valid but grants no ordinary service access. Forbidden in opaque mode. |
| `auth_identity` | `proxy` (default) or `peer`. |
| `log` | Optional structured logging configuration. |
| `dynamic_policy` | Optional Unix socket service consulted for applicable detailed call rules. Filter mode only. |

The former proxy-level `sloppy_names` field is rejected. Move `true` to
`policy.see` as `{ "kind": "unique" }`; the configuration version remains 1.

The listener is a tagged object with one of these shapes:

```json
{ "kind": "path", "path": "/run/user/1000/app-bus.sock" }
{ "kind": "path", "path": "/run/user/1000/app-bus.sock", "remove_stale_socket": true }
{ "kind": "fd", "fd": 3 }
{ "kind": "systemd", "fd_name": "app-bus" }
```

An `fd` listener must be an inherited listening `AF_UNIX` stream socket.
Systemd listeners are matched by `fd_name` against `LISTEN_FDNAMES`. Listener
paths, explicit FDs, and systemd names must be unique across the configuration;
duplicate FDs that refer to the same socket are rejected.

### Routes, denies, and aliases

Each route has a `name` pattern and a `backend` identifier:

```json
"routes": [
  {
    "name": { "kind": "namespace", "base": "org.example.Isolated" },
    "backend": "isolated"
  }
]
```

Name-pattern kinds are `exact`, `namespace`, and `pid_id`. Namespace patterns
match the base and dotted descendants. `pid_id` patterns match exactly
`BASE-PID-ID`, with a canonical positive `u32` PID and a nonempty ASCII decimal
ID. Route and deny patterns use this shape alone. Access, call, broadcast,
and inbound sender selectors compare the PID with
the resolved owner-side PID: the accepted socket's host-visible PID for the
current client, and the backend owner tracker's PID for other owners. For a
backend inbound well-known destination, the selected backend must
confirm that
the source name belongs to the current client, then the PID is compared with
the client's namespace PID from trusted `NSpid` data. Missing or zero
namespace PID data fails closed. The ID does not take part in identity checks.
Exact and namespace policy patterns do not depend on PID data. Route
patterns with equal specificity may not overlap. When patterns of different
specificity match, the more specific pattern wins. Names that match `deny` are
rejected before route selection. Calls with no destination use
`default_backend`. In multi-backend filter mode, destination-less client
signals are fanned out to all backends. Migrate `BASE-*` to `BASE-*-*` and
`pid_suffix` to `pid_id`; the JSON version remains 1.

Aliases map a well-known name on one backend to another name visible to
clients:

```json
"aliases": [
  {
    "backend": "isolated",
    "source": "org.example.InternalService",
    "visible": "org.example.PublicService"
  }
]
```

Alias backend names must exist. Visible names and backend/source pairs must
be unique, and aliases cannot form cycles or target denied visible names.
Aliases are translated in routed traffic and the merged filtered bus view.

Opaque mode requires a `default_backend` and rejects routes, denies, aliases,
static policy, and dynamic policy.

### Filter policy fields

Direction is relative to the proxy endpoints: `client` is the application
connected to the local listener, and `backend` is the D-Bus bus reached by the
proxy.

The `policy` object may contain `see`, `talk`, `activation`, `own`,
`client_calls`, `client_broadcast_signals`, `backend_broadcast_signals`, and
`inbound`. The optional `inbound` object contains `backend` and `peer` groups;
each group has `method_calls` and `unicast_signals` arrays. The optional `activation`
object contains independent `start` and `list` arrays. Each selector has
`kind` set to `exact` or `namespace`, a well-known `base`, and an optional
configured `backend`. PID-ID patterns and unique names are not accepted.
Namespace matching includes the base and names following it at a dot boundary.
Access arrays contain name-pattern objects such as
`{ "kind": "exact", "base": "org.example.Service" }`.

This policy lets clients request Portal activation without granting ordinary
Portal calls:

```json
"policy": {
  "activation": {
    "start": [
      { "kind": "exact", "base": "org.freedesktop.portal.Desktop", "backend": "session" },
      { "kind": "namespace", "base": "org.example.Firefox" }
    ],
    "list": [
      { "kind": "exact", "base": "org.freedesktop.portal.Desktop", "backend": "session" }
    ]
  }
}
```

Add a narrow `client_calls` rule if a client also needs a particular Portal method.

`client_calls` rules require `name` and may specify `path`, `interface`, `member`,
`return_signature`, and `arguments`. `backend_broadcast_signals` rules require `name` and may
specify `path`, `interface`, and `member`. An exact path object looks like
`{ "kind": "exact", "value": "/org/example/Control" }`; a namespace path
matches that object path and descendants on slash boundaries.

`client_broadcast_signals` rules require `interface` and `member`, and may
specify `path`. They authorize only destination-less signals sent from the
client to its backend. For example, to allow a menu client to send
`LayoutUpdated`:

```json
"client_broadcast_signals": [
  {
    "path": { "kind": "exact", "value": "/com/canonical/dbusmenu" },
    "interface": "com.canonical.dbusmenu",
    "member": "LayoutUpdated"
  }
]
```

A client broadcast rule does not authorize client signals with a destination.
Backend-originated broadcasts use `backend_broadcast_signals` and still
require a matching client subscription.

An example call rule:

```json
{
  "name": { "kind": "exact", "base": "org.example.Control" },
  "path": { "kind": "exact", "value": "/org/example/Control" },
  "interface": "org.example.Control1",
  "member": "SetLevel",
  "arguments": [
    { "index": 0, "signature": "s", "equals": "quiet" },
    { "index": 1, "signature": "u", "range": { "min": 1, "max": 4 } }
  ],
  "return_signature": ""
}
```

Argument indexes are zero-based and range from 0 through 254. Supported
predicate signatures are `s`, `o`, `g`, `b`, `y`, `n`, `q`, `i`, `u`, `x`, and
`t`. `equals` must have a value
type matching the signature. `range` is available for integer signatures and
both endpoints are inclusive. Argument indexes must be distinct within a
rule. `return_signature` is a valid D-Bus signature and is used when a dynamic
policy service evaluates the call.

Each configured field narrows a rule; all fields and argument predicates in
one rule must match. Different rules are alternatives. A broad `talk` grant
allows ordinary calls without a detailed call rule, but never grants service
activation. Start rules apply to explicit `StartServiceByName` and unowned
well-known method destinations. When a method call is to an unowned service,
both the start rule and normal call authorization must pass. A dynamic policy
service is consulted for a matching detailed client-call rule when broad access
has not already authorized the call. Backend broadcast rules require a
matching client `AddMatch` subscription.

### Dynamic policy

`dynamic_policy` has this shape:

```json
"dynamic_policy": {
  "socket_path": "/run/user/1000/policy.sock",
  "timeout_ms": 250,
  "allowed_uid": 1000,
  "max_frame_bytes": 1048576
}
```

`socket_path` is a Unix `SOCK_SEQPACKET` endpoint implementing the proxy's
`XDP1` version 1 request/response protocol. `timeout_ms` is required and must
be positive. `allowed_uid` defaults to the proxy's effective UID. The maximum
frame size defaults to the D-Bus message limit (128 MiB) and may be set from 1
byte through that limit. Dynamic policy is available only in filter mode.

### Structured logging

`log` requires `level`, `format`, and one or more `categories`. `message_headers`
is optional and defaults to an empty list:

```json
"log": {
  "level": "info",
  "format": "json",
  "categories": ["connection", "authentication", "backend", "routing", "policy"],
  "message_headers": ["interface", "member"]
}
```

Levels are `error`, `warn`, `info`, `debug`, and `trace`. Formats are `text`
and `json`. Categories are `lifecycle`, `connection`, `authentication`,
`backend`, `routing`, `policy`, `dynamic_policy`, `protocol`, `resource`,
`message`, and `logging`. Categories and message header fields cannot repeat.
Unknown names and empty category lists are rejected.

The current event names are stable identifiers:

| Category | Events |
| --- | --- |
| `lifecycle` | `listener_ready`, `listener_shutdown`, `listener_stopped`, `listener_failed`, `runtime_failed` |
| `connection` | `session_accepted`, `session_rejected`, `session_closed` |
| `authentication` | `authentication_succeeded`, `authentication_failed` |
| `backend` | `backend_connected`, `backend_connect_failed` |
| `routing` | `route_selected`, `route_denied` |
| `policy` | `policy_decision` |
| `dynamic_policy` | `request_completed`, `request_timeout` |
| `protocol` | `protocol_error` |
| `resource` | `resource_limit_reached` |
| `message` | `frame_forwarded` |
| `logging` | `queue_records_dropped`, `writer_failed`, `shutdown_timeout` |

CLI options use the same names and apply to the preceding `ADDRESS PATH` pair.
For example, `--log-level=trace --log-format=json
--log-category=message --log-message-header=interface` enables interface
logging.

Message records are emitted only when `message` is selected and the level is
`trace`. They always contain direction, frame size, message type, and serial
when a parsed frame is available. `path`, `interface`, `member`, `sender`, and
`destination` appear only when explicitly selected in `message_headers` or
`--log-message-header`. Message bodies, authentication data, descriptor
contents, backend addresses, peer credentials, and raw operating-system error
text are never logged.

JSON output is JSONL. Each record has `schema_version` (currently `1`),
`timestamp_unix_ms`, `level`, `category`, `event`, `process_id`, and `proxy`.
Applicable event fields include `session_id`, logical `backend`, `direction`,
stable `reason`, `duration_ms`, and counters. Error records use `operation`,
stable `error_kind`, optional integer `os_error_code`, and `retryable`. Records
are bounded and remain valid JSON when `truncated` is set.
`session_closed` reports `duration_ms`, `frames_client_to_backend`,
`bytes_client_to_backend`, `frames_backend_to_client`, and
`bytes_backend_to_client`; these totals count frames the proxy forwarded.

The shared bounded writer does not block forwarding. Queue drops are reported
by proxy and category when the writer drains. Writer failures and shutdown
timeouts are reported on stderr when possible; shutdown also returns the
unwritten or pending record counts to the runtime. Session close records
include duration and the frame and byte totals forwarded in each direction.

### Complete multi-backend example

```json
{
  "version": 1,
  "backends": [
    { "name": "session", "address": "unix:path=/run/user/1000/bus" },
    { "name": "isolated", "address": "unix:path=/run/example/isolated-bus" }
  ],
  "proxies": [
    {
      "name": "app",
      "listener": { "kind": "path", "path": "/run/user/1000/app-bus.sock" },
      "mode": "filter",
      "default_backend": "session",
      "routes": [
        {
          "name": { "kind": "namespace", "base": "org.example.Isolated" },
          "backend": "isolated"
        }
      ],
      "deny": [
        { "kind": "exact", "base": "org.example.Blocked" }
      ],
      "policy": {
        "see": [
          { "kind": "namespace", "base": "org.example" }
        ],
        "talk": [
          { "kind": "exact", "base": "org.example.Control" }
        ],
        "client_calls": [
          {
            "name": { "kind": "exact", "base": "org.example.Isolated.Manager" },
            "path": { "kind": "exact", "value": "/org/example/Isolated/Manager" },
            "interface": "org.example.Manager1",
            "member": "Reload"
          }
        ]
      },
      "auth_identity": "proxy"
    }
  ]
}
```

Run it with:

```sh
xdg-dbus-proxy --config=/etc/xdg-dbus-proxy/app.json
```

In filter mode, routed backends are presented through one merged client-visible
bus view. Unique names are mapped per session. `AddMatch` and `RemoveMatch`
subscriptions are sent to all backends, and destination-less client signals
are sent to each backend with policy checked for each destination.

## Resource limits

All configured limits must be positive. Values not supplied in `limits` use
these defaults:

| Field | Default | Description |
| --- | ---: | --- |
| `max_connections` | 8 | Concurrent client sessions across all listeners. |
| `max_names_per_backend` | 65,536 | Unique-name mappings kept per backend in a filtered session. |
| `max_message_bytes` | 16 MiB | Maximum D-Bus message size. The implementation ceiling is 128 MiB. |
| `max_fds_per_message` | 253 | Maximum descriptors in one message. The supported ceiling is 253. |
| `max_queued_fds_per_session` | 4,096 | Descriptor budget for queued, in-flight, and fanned-out session data. Must fit one maximum-sized message; supported maximum is 65,536. |
| `max_queued_bytes_per_direction` | 16 MiB | Output queue bound for each direction/stream. Must be at least `max_message_bytes`. |
| `max_total_queued_bytes` | No extra cap | Optional aggregate queue budget. When set, it can lower `max_connections` to fit the configured per-session buffers. |
| `max_pending_replies_per_session` | 4,096 | Outstanding filtered calls awaiting replies per session. |
| `max_args_bytes` | 1 MiB | Total bytes read from `--args` descriptors. |
| `max_args_count` | 16,384 | Expanded command-line argument count. |
| `max_auth_line_bytes` | 4,096 | Maximum D-Bus authentication line size. |
| `max_auth_buffer_bytes` | 8,192 | Authentication input buffer; must be at least `max_auth_line_bytes + 2`. |
| `auth_timeout_ms` | 30,000 | Authentication deadline. |
| `reply_timeout_ms` | 300,000 | Deadline for filtered replies and initial owner-tracker setup. |
| `policy_timeout_ms` | 30,000 | Maximum dynamic policy decision time. |
| `drain_timeout_ms` | 1,000 | Grace period for active sessions during shutdown. |

`max_queued_fds_per_session` cannot be lower than `max_fds_per_message`.
`max_total_queued_bytes` includes queue and input-buffer estimates for the
largest configured proxy. If that budget cannot hold one session, startup
fails.

## Startup, shutdown, and errors

The process prepares listeners and required filtered-backend owner monitors
before sending the readiness byte on `--fd`. It then serves clients until
`SIGINT`, `SIGTERM`, readiness-peer closure, or a listener/monitor failure.
Shutdown stops accepting connections and drains active sessions up to
`drain_timeout_ms`.

Invalid options, malformed JSON, unknown fields, duplicate JSON keys, invalid
listener descriptors, unsupported backend transports, and invalid route or
policy references are reported on stderr. Successful help/version output and
orderly shutdown return status 0. Input or runtime errors return status 2;
failure to write help or version output returns status 1.
