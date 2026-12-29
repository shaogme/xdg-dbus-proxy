# System Design

## Purpose and scope

`xdg-dbus-proxy` creates local Unix-domain socket listeners and forwards D-Bus
connections to one or more Unix D-Bus backends. It has two operating modes:

- **Opaque mode** relays authenticated D-Bus frames without applying name,
  routing, or message policy.
- **Filter mode** parses each frame, applies routing and access rules, and can
  present several physical backends as one client-visible bus.

The implementation is split into libraries so that wire parsing, socket I/O,
policy decisions, and process orchestration have separate owners. This document
describes the current implementation in the source tree. The configuration
schema is the source of truth for JSON field shapes; the code performs the
additional cross-field and platform checks described below.

## Architecture

```mermaid
flowchart LR
    C[Client Unix socket] --> T[proxy-transport]
    T --> W[dbus-wire]
    T --> F[Application frame processors]
    F --> P[proxy-policy]
    F --> R[proxy-runtime]
    F --> T
    T --> B1[Backend Unix socket]
    T --> B2[Additional backend sockets]
    A[CLI or JSON config] --> X[xdg-dbus-proxy runtime]
    X --> T
    X --> F
```

| Crate | Responsibility |
| --- | --- |
| `dbus-wire` | D-Bus authentication state, message headers and frames, body/signature decoding, message construction, match-rule parsing, and association of received descriptors with frames. |
| `proxy-transport` | Unix listeners and activation, safe pathname socket lifecycle, peer credentials, ancillary descriptor I/O, authentication relays, and bounded opaque or filtered pumps. |
| `proxy-policy` | Name and path patterns, access rules, call and broadcast matching, route selection, aliases, tracked name owners, and per-session policy state. |
| `proxy-runtime` | Backend/client serial and reply tracking, dynamic-policy client protocol, and the virtual multi-backend bus view. |
| `xdg-dbus-proxy` | CLI/config parsing, validation, listener/session lifecycle, frame processors, owner monitoring, and structured diagnostic logging. |

The application crate depends on these libraries. The libraries do not depend
on the executable crate. The workspace uses Rust 2024 and declares Rust 1.85 as
its minimum toolchain in the root manifest.

## Startup and process lifecycle

### Input and plan construction

The CLI accepts repeated `ADDRESS PATH` pairs, with proxy options applying to
the preceding pair, or one versioned JSON config selected with `--config=FILE`.
`--args=FD` expands NUL-separated arguments in place and reads to EOF within
configured byte and count limits. `--fd=FD` selects a readiness descriptor;
the last occurrence is used.

The JSON loader reads at most 4 MiB, rejects duplicate object keys and unknown
fields, deserializes version 1, then validates references and semantic
constraints. Validation includes unique proxy/backend names, listener
uniqueness, backend address support, policy rule values, route ambiguity,
alias consistency, and mode-specific restrictions. A validated input becomes
a `RunPlan`; runtime code consumes this plan rather than consulting raw config
objects while serving sessions. In JSON configuration, every proxy requires a
default backend and a filter proxy requires a policy object. CLI filter mode
starts with an empty policy and accumulates any supplied rules. JSON opaque
proxies reject routes, deny rules, aliases, static policy, and dynamic policy
because opaque mode does not run the filtering pipeline.

Backend addresses may contain semicolon-separated alternatives. The address
parser accepts connectable Unix `path` endpoints and Linux abstract endpoints;
it rejects non-Unix transports, unsupported Unix endpoint fields, malformed
escapes, and invalid GUID fields. A session tries its parsed endpoint paths in
order, with a 30-second timeout for each connection attempt.

### Preparation and readiness

The runtime validates resource limits, prepares pathname or inherited
listeners, and builds shared owner-tracker state keyed by backend address.
Inherited listeners can come from explicit file descriptors or systemd
activation. Duplicate descriptors that refer to the same listener socket are
rejected. Path listeners use a locked, identity-checked lifecycle so startup
does not silently replace an active or unrelated path; stale removal requires
the explicit option.

For eligible filtered backends, the runtime initializes background owner
monitors before signaling readiness. Each monitor authenticates, calls `Hello`,
subscribes to `NameOwnerChanged`, obtains `ListNames` and resolves well-known
owners, then reconciles owner changes observed during that snapshot. This
closes the gap between listing names and subscribing to changes. Monitor setup
uses the shared reply deadline and a failed required monitor is a runtime
failure. For PID-ID policy rules, monitors query the backend-reported PID only
for names with a valid `BASE-PID-ID` shape and their alias sources. Queries
are deduplicated and bounded; unknown, failed, or stale results never grant
PID-based access.

Only after listeners and required monitors are ready does `--fd` receive its
ready byte. The process then serves listeners and waits for `SIGINT`, `SIGTERM`,
readiness-peer closure, or a listener/monitor failure. Shutdown stops accepting
connections, gives active sessions the configured drain interval, then aborts
remaining session tasks if the interval expires. Listener path cleanup checks
the bound path identity before removing it.

### Connection and authentication lifecycle

An accepted connection must obtain a permit from a process-wide semaphore
shared by all configured listeners. When the connection limit is reached, the
new connection is closed and logged as rejected. A session connects to its
default backend before authentication.

`AuthenticatedPump` runs the D-Bus authentication exchange and enforces the
configured authentication timeout and line/buffer bounds. The default
`proxy` identity authenticates as the proxy process's effective user. The
`peer` identity reads kernel credentials from the accepted Unix socket and
uses the peer UID for backend authentication. Peer mode fails closed when the
credentials cannot be obtained or relayed; it is only supported on Linux.
Unix-FD forwarding is enabled only when the authentication exchange negotiated
it.

Opaque sessions use a bidirectional framed pump. Filtered sessions keep the
already authenticated default-backend connection and connect/authenticate the
other routed backends. A filter processor is created for each backend, then a
multi-backend processor owns the client-visible session view.

## Wire and transport design

### Frame handling

`FrameDecoder` buffers stream bytes until it has a complete D-Bus message,
validates the header and declared message size, and yields a `Frame`. Frames
retain their original bytes unless an application decision requires a header
or body rewrite. Rewrites use the message builder and are reparsed under the
same maximum message size.

Unix file descriptors travel out-of-band with `SCM_RIGHTS`. The ancillary
reader records the byte offset for each received descriptor bundle. The pump
associates each bundle with the frame whose byte range contains that offset,
then checks that the number of descriptors matches the D-Bus header and the
negotiated/configured limits. Receiving descriptors without bilateral
negotiation or sending them on a link that did not negotiate them is an error.

The opaque pump is opaque to D-Bus policy, but still observes frame boundaries
and descriptor associations. It forwards the original frame bytes and uses
bounded queues, high/low water marks, and half-close propagation for
backpressure. The filtered pump adds a `FrameProcessor` between decoded input
and output queues. The multi-backend pump indexes client and backend streams
separately and validates each output destination against that stream set.

### Listener types

Listeners can be pathname Unix sockets, inherited listening FDs, or named
systemd-activated FDs. Pathname listeners canonicalize and pin their parent
directory, serialize startup with a lock, and only clean up the socket inode
they created. Inherited listener descriptors are duplicated and checked as
listening Unix sockets before serving.

## Filtering and policy model

### Routing

`Router` maps a destination to a backend and a backend-side destination. Its
resolution order is:

1. Reject invalid destinations and names matched by a deny pattern.
2. Treat `org.freedesktop.DBus` as a bus-management destination on the default
   backend.
3. Resolve configured aliases to their named backend and source name.
4. Select the matching route with the greatest pattern specificity.
5. Use `default_backend`, if configured; otherwise deny because there is no
   destination route.

Calls and signals without a destination use the default backend. Unique names
cannot be selected by a well-known-name route. In a multi-backend session,
unique names must resolve through the session's virtual unique-name map.
Configured route patterns of equal specificity may not overlap, which keeps
route selection deterministic. Namespace patterns respect component
boundaries (`org.example` matches `org.example.Service`, not
`org.examples.Service`); `pid_id` patterns match a base followed by exactly
two decimal fields, `PID-ID`, for route selection. The PID must be a canonical
positive `u32`; the item ID is a nonempty ASCII decimal string. Route and deny
patterns use this name shape before a destination has an owner, so they can
select an activation backend. They do not grant policy access.

Aliases map one backend/source well-known name to one client-visible name.
Visible names and backend/source pairs must be unique, alias names must be
valid, and alias edges may not form cycles. Alias translation is also applied
when rewriting match rules and owner/name information.

### Access and message rules

`SEE` and `TALK` are ordinary access levels; `OWN` is stored separately.
`SEE` makes a name visible and permits read-only name and owner queries,
including `ListQueuedOwners`. `TALK` permits ordinary method calls and signals
under the relevant message checks. `OWN` only permits matching `RequestName`
and `ReleaseName` operations. It does not affect message access or name
visibility. The client's own unique name and `org.freedesktop.DBus` can satisfy
necessary `SEE` checks, but neither receives implicit `TALK`. Access to a
well-known name can contribute the corresponding `SEE` or `TALK` level to its
current unique owner. Policy selectors can also match any valid unique name
directly.

For access, `client_calls`, `backend_broadcast_signals`, and backend inbound
and peer sender selectors, a `pid_id` pattern compares the name PID with the resolved
owner-side PID. The current client's names use the accepted socket's
host-visible PID; other owners use the PID recorded by the backend owner
tracker. The item's ID does not affect identity matching.

Backend inbound well-known destination selectors compare the
client-visible name PID with the current client's namespace PID. The selected
backend's complete owner snapshot must first confirm that the source name
belongs to the client. Alias rules use the visible alias for name matching and
still check the source name's owner on that backend. A missing or zero
namespace PID fails closed; it never falls back to the host PID. Exact,
namespace, and unique destination selectors do not use PID metadata.

`RequestName` and `ReleaseName` use the final PID from the accepted peer's
`NSpid` status field. The proxy obtains a stable peer PID descriptor from the
accepted Unix socket and checks that the peer remains alive while reading
`/proc/<host-pid>/status`; an unavailable descriptor, unreadable status,
malformed or duplicate `NSpid` field, or PID mismatch leaves the namespace PID
unknown. PID-ID OWN rules then deny the request. Exact and namespace OWN rules
remain independent of PID metadata. Owner monitoring continues to record
backend-reported owner PIDs for policy checks that use owner-side identity.

Migrate CLI patterns from `BASE-*` to `BASE-*-*` and JSON pattern kinds from
`pid_suffix` to `pid_id`. The JSON configuration version remains 1.

Client method-call rules and backend broadcast rules also make their matched
names visible at `TALK` level for name listing, while remaining narrow
permissions. Their name selector may be a well-known pattern or the unique-name
selector:

- `client_calls` match the destination name, and any configured path, interface, and
  member. Optional body predicates compare selected basic-typed arguments by
  index and signature using exact equality or an integer range. A unique-name
  selector applies only to this client method-call rule path and does not
  authorize backend-initiated calls. All predicates in one rule must match.
  Multiple rules are alternatives.
- `client_broadcast_signals` match a client-originated destination-less signal
  by required interface and member and optional path. They do not depend on
  the current client registering a D-Bus match rule; the backend bus applies
  its own recipient subscriptions after forwarding.
- `backend_broadcast_signals` match the backend sender name and optional path,
  interface, and member, including when the sender has a unique name. A signal
  must also match a client's registered D-Bus match rule.
- A callback rule matches a backend method call sent to this client. A
  unicast-signal rule matches a backend signal with a destination. Each rule
  requires sender and destination selectors, interface, and member; path is
  optional. Every configured field must match. The two groups do not grant
  access to each other's message types or to destination-less signals. A
  well-known destination is checked against the client's visible name only
  after the current backend confirms that its source name is owned by the
  client. The `unique` destination selector matches only that backend's client
  unique name.
- Broad `TALK` access bypasses detailed call rules. A dynamic policy service is
  consulted only for detailed-rule calls when broad access did not already
  allow the call.

Bus-management traffic is handled separately from ordinary calls. The policy
validates recognized calls such as `Hello`, `AddMatch`, `RemoveMatch`, name
queries/listing, and ownership operations, including their signatures and
required access level. `ListQueuedOwners` requires `SEE`; `OWN` alone is not
enough. Unknown or malformed management calls are denied.
Service activation has independent `activation.start` and `activation.list`
rules. Start rules match an exact well-known name or a namespace including its
base and dot-delimited descendants, optionally limited to a backend. They
match the client-visible name before alias rewriting. Explicit
`StartServiceByName` always requires a start rule, including for an already
owned service. A method call to an owned service uses the ordinary `TALK` or
`client_calls` policy. A method call to an unowned well-known name requires both a
start rule and ordinary method-call permission; an incomplete owner snapshot
fails closed. Unique destinations skip activation checks. `activation.list`
independently filters `ListActivatableNames` after alias translation. `SEE`
does not affect this list, and list permission does not grant start or call
access. Both rule sets default to empty.
`Hello` is accepted once per session. Match subscriptions are parsed and
tracked per session, capped at 512 entries, and `RemoveMatch` requires a
matching registered rule. Match rules allow ASCII spaces and horizontal tabs
at the start and after commas; these separator bytes are omitted from the
canonical rule forwarded to backends, while value whitespace is preserved.
Hidden name queries may receive synthetic
`NameHasOwner=false` results or an
`org.freedesktop.DBus.Error.NameHasNoOwner` error for `GetNameOwner` instead
of exposing a backend name. The processor also constructs synthetic
access-denied, invalid argument, and limit replies where appropriate.

The policy is applied in both directions. Client method calls and unicast
signals are routed and authorized before backend forwarding. Client-originated
broadcast signals are checked against `client_broadcast_signals` before each
backend receives its copy. Backend method calls and unicast signals may target the client's backend unique name or a well-known
name that the current backend's owner tracker maps to that client. The target
check is separate from the sender check. Explicit `TALK` permits ordinary
backend service traffic; otherwise `policy.inbound.backend.method_calls` or
`policy.inbound.backend.unicast_signals` authorizes the matching message type.
The former top-level callback arrays are rejected under configuration version
1 and move to those nested fields.

Each filtered listener owns a separate active-peer registry. A backend unique
name enters it only after that session's `Hello` reply succeeds, and leaves on
session cleanup or an observed unique-name disconnect. Registrations are keyed
by backend and carry a token so delayed cleanup cannot remove a newer entry.
The registry is separate from the shared owner tracker: it proves listener
membership but grants no message access by itself.

For a client-to-backend call or directed signal, the proxy resolves a
well-known alias on the selected backend, confirms the current owner, and
checks whether that owner has an active registration in this listener. For a
backend-to-client directed message, it resolves the bus sender and current
target the same way. If both endpoints are listener peers on the same backend,
the matching `policy.inbound.peer.method_calls` or
`policy.inbound.peer.unicast_signals` rule is the only authorization path.
TALK, OWN, and ordinary backend rules cannot bypass it. Peer rules match the
resolved endpoints' visible names and the configured path, interface, member,
and optional exact message signature. An incomplete owner snapshot, unknown
unique name, transfer, disconnect, or cross-backend pair fails closed.

Single-backend unique destinations resolve through that backend's owner
tracker. In multi-backend mode, `GetNameOwner` returns a session-scoped virtual
unique name, which is translated back only through its current backend mapping.
The peer registry then restricts peer authorization to active sessions on
that same listener and backend. Replies continue through the existing
backend, sender, destination, serial, and deadline correlation checks.
Well-known owner checks and sender-name enumeration require a complete owner
snapshot and fail closed while the snapshot is pending or has failed. Unique
name selector comparisons do not require the owner table, while unique
destination routing and peer identity resolution do. Ownership transfers take
effect immediately, and each backend uses its own owner tracker. Alias and
PID checks use the source identity from that backend before the allowed
message's sender is rewritten for the client.
Backend-originated broadcast signals must satisfy a client subscription and
broad talk access or a configured `backend_broadcast_signals` rule. Replies are associated with pending
requests and checked for backend, sender, destination, serial, and deadline
consistency before delivery.

### Multi-backend virtual bus

`MultiFilterProcessor` combines one `FilterProcessor` per backend. It assigns
client-visible unique names to backend unique names using a session-scoped
bidirectional map. The mapping is bounded by the per-backend name limit; a
backend unique name cannot be mapped twice, and names are removed when their
backend owner disappears.

The virtual bus merges routed names and aliases, translates owner names and
owners into the client namespace, and filters the resulting view through the
client policy. Name-owner changes are translated and emitted using visible
names. Management queries such as `ListNames`, `GetNameOwner`, and
`NameHasOwner` can be answered from this merged view rather than exposing one
backend's local view.

`AddMatch` and `RemoveMatch` are sent to all backends so each backend can
deliver matching backend broadcasts. Match rules are rewritten for backend aliases
and unique-name mappings. The operation is coordinated across backends; if a
partial fanout fails, successful changes are compensated where possible. A
client virtual unique name is included as a subscription-match candidate for
broadcasts from its mapped backend. This candidate is only used for matching
the client's registered subscription; authorization continues to use the
backend sender identity and its backend owner data. A client signal without a
destination is copied to each backend, with policy checked at each backend
processor. `ListActivatableNames` results are aggregated, translated,
deduplicated, and policy-filtered.

## Dynamic policy service

An optional dynamic policy endpoint is a Unix `SOCK_SEQPACKET` service. The
client connects for each applicable call, checks the peer UID against
`allowed_uid` (the effective UID by default), and exchanges a bounded `XDP1`
version 1 request/response packet. The request carries correlation fields,
message header metadata, the configured return signature, and only argument
values authorized by the matching static rule; it does not send the complete
message body.

The response must match the request ID, call serial, and destination. It can
allow, deny, or synthesize a method return. A synthetic return is accepted
only when the static rule declared a return signature and the supplied
signature and encoded body validate against it. Transport, timeout, malformed
protocol, identity, or correlation errors fail closed as denied calls. The
per-proxy timeout is capped by the runtime's `policy_timeout_ms`.

The packet format is deliberately length-delimited and little-endian for its
own integer fields. The request begins with the four-byte magic `XDP1`,
version, request kind, and a 64-bit request ID, followed by direction,
original D-Bus byte order, call serial, optional destination/sender/path/
interface/member strings, input and optional return signatures, and a count of
authorized arguments. Optional text uses a 16-bit length with `0xffff` for
absence; signatures use an 8-bit input-signature length. Each argument carries
its D-Bus index and type code before a length-delimited or fixed-width value.
The response carries the magic/version/kind, request ID, original serial,
destination, and decision byte (`0` deny, `1` allow, `2` synthetic). A
synthetic response appends its signature and a 32-bit body length followed by
the D-Bus body bytes. Decoding rejects truncated fields, extra trailing bytes,
oversized packets, ancillary data, and mismatched correlation fields.

## Resource bounds and failure behavior

The defaults in `RuntimeLimits` are:

| Limit | Default |
| --- | ---: |
| Concurrent client sessions | 8 |
| Maximum D-Bus message | 16 MiB |
| File descriptors per message | 253 |
| Queued FDs per session | 4,096 |
| Tracked names per backend | 65,536 |
| Pending replies per session | 4,096 |
| Expanded CLI argument bytes / count | 1 MiB / 16,384 |
| Queued bytes per output direction | 16 MiB |
| Authentication timeout | 30 s |
| Authentication line / buffer | 4,096 B / 8,192 B |
| Dynamic-policy timeout cap | 30 s |
| Reply and owner-snapshot deadline | 300 s |
| Session drain deadline | 1 s |

The configuration can lower or raise supported limits within implementation
constraints. For example, a message limit cannot exceed the D-Bus maximum,
the per-message FD limit cannot exceed 253, the queued FD limit must fit one
maximum-sized message, and the authentication buffer must fit the configured
line plus CRLF. `max_total_queued_bytes` reduces `max_connections` using an
estimate of per-stream input and output buffers; it is rejected if the budget
cannot hold one session. These controls bound frame buffers, queues, pending
reply state, owner tables, and CLI expansion.

Malformed frames, inconsistent FD counts, failed authentication, expired or
unexpected replies, and exhausted queue limits terminate the affected
session. Startup/configuration errors fail before readiness. Runtime listener
or owner-monitor failures stop the process and produce a nonzero exit status.

## Logging

Each proxy can configure a level, `json` or `text` format, categories, and an
optional message-header allowlist. Categories are `lifecycle`, `connection`,
`authentication`, `backend`, `routing`, `policy`, `dynamic_policy`, `protocol`,
`resource`, `message`, and `logging`. `message` events are always trace-level;
they contain direction, frame size, message kind, and serial. D-Bus path,
interface, member, sender, and destination are emitted only when explicitly
selected. Bodies, authentication data, descriptor contents, backend addresses,
and peer credentials never enter the records.

JSONL records use a separate `schema_version` starting at 1 and always include
timestamp, level, category, event, process ID, and proxy. Applicable events add
session ID, logical backend, direction, reason, duration, counters, or stable
error fields. Strings and records are bounded; truncation retains valid JSON
and sets `truncated=true`.

All proxies share one fixed-capacity, nonblocking writer queue to stderr.
Dropped records are counted per proxy and category and summarized after drain.
Writer failure stops later writes and is exposed in the shutdown report.
Shutdown waits for a bounded interval; a timeout reports the pending record
count. Neither logging failure nor queue pressure changes D-Bus forwarding.
Session close events include session duration and the frames and bytes the
proxy forwarded in each direction.

Unconfigured logging is disabled. In positional mode, repeated
`--log-level`, `--log-format`, and `--log-category` options use the same names
as JSON configuration; at least one category is required. Message headers are
empty by default.

## Source map and verification surfaces

The primary executable flow is `cli.rs` → `config.rs` / `runtime.rs` →
`runtime/session.rs`. Filtering is centered on `filter/processor.rs` for a
single backend and `filter/multi.rs` plus its `multi/` modules for merged
sessions. Listener-scoped peer registration starts in `runtime/serve.rs` and
flows through `runtime/session.rs`. The reusable policy and wire behavior lives in `proxy-policy`,
`proxy-runtime`, `proxy-transport`, and `dbus-wire` respectively.

The repository's executable behavior is exercised by `tests/e2e/`, including
real-bus, dynamic-policy, stress, authentication, and Linux boundary scenarios.
The versioned JSON shape is maintained in
[`schemas/proxy-config-v1.schema.json`](schemas/proxy-config-v1.schema.json);
the systemd example under `examples/systemd/` shows an activated filtered
listener with a named backend.
