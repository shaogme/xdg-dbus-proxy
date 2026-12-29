# Test Guide

This guide describes the checks that are present in the repository and how to
run them. Rust unit tests are embedded in the crate source under `#[cfg(test)]`.
Python end-to-end tests live in `tests/e2e/` and launch the proxy against
isolated local D-Bus services. The NixOS test in `tests/systemd-vm.nix` covers
the packaged systemd user-service setup.

For the system behavior exercised by these tests, see [System Design](design.md).
For configuration fields and command-line options used by fixtures, see the
[Command-line reference](cli.md) and the [version 1 schema](schemas/proxy-config-v1.schema.json).

## Run a suite

Use the repository wrapper from the workspace root:

```sh
./tests/run.sh [unit|real-bus|systemd-vm|stress|all]
```

Omitting the suite name selects `all`.

| Suite | What it runs |
| --- | --- |
| `unit` | Formatting check, Clippy, all Rust workspace unit tests, and `cargo-cop`. |
| `real-bus` | Builds the debug executable and runs the real D-Bus, Linux-boundary, and dynamic-policy Python suites. |
| `systemd-vm` | Builds and runs the NixOS VM test for systemd user socket activation and peer authentication. |
| `stress` | Builds the debug executable and runs concurrent and large-message end-to-end checks. |
| `all` | Runs `unit`, `real-bus`, release/package checks, and `systemd-vm`. It does not run `stress`. |

Unless `XDP_TESTS_IN_NIX_SHELL=1` is already set, `tests/run.sh` enters
`tests/shell.nix`. That environment supplies Rust tooling, `dbus-daemon`, and
Python with `dbus-next`. The `unit` suite also invokes `cargo cop`, so
`cargo-cop` must be available in the environment's `PATH`.

The end-to-end runner can also be invoked directly after building the proxy
and preparing the dependencies:

```sh
cargo build -p xdg-dbus-proxy
python3 tests/e2e/run.py real-bus
python3 tests/e2e/run.py stress
```

The Python runner accepts only `real-bus` and `stress`; use `tests/run.sh` for
the other suites and for the full package checks.

## Rust unit tests

`./tests/run.sh unit` runs these commands in order:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo cop --all-targets --all-features --workspace
```

The unit tests cover local parsing, state transitions, validation, and async
transport behavior without needing a separately running D-Bus daemon. The
main coverage areas are:

| Crate and source area | Behaviors covered |
| --- | --- |
| [`dbus-wire`](../crates/dbus-wire/src/) | Authentication state transitions and configured line limits; header, signature, and body validation; frame boundaries and oversized arrays; message construction and rewrites in both byte orders; match-rule parsing, comma-boundary whitespace normalization, value whitespace preservation, escaping, matching, alias rewriting, and serialization. |
| [`proxy-transport`](../crates/proxy-transport/src/) | Activation environment and listener-FD validation; authentication relays, peer identity, and Unix-FD negotiation; ancillary descriptor/frame association; stable peer PID descriptor ownership, close-on-exec, and cleanup; pathname socket ownership and cleanup; readiness writes; bounded opaque, filtered, and multi-backend pumps, including backpressure, half-close, and descriptor budgets. |
| [`proxy-policy`](../crates/proxy-policy/src/) | Name and path patterns, including namespace boundaries, canonical PID-ID identity checks, host-versus-namespace requester PID use, missing-mapping denial, and unique policy selectors; route specificity, deny rules, aliases, and backend-scoped unique names; access levels and scoped message rules; listener-scoped peer registration and lease cleanup; bounded match subscriptions; owner snapshots, PID query bounds, and concurrent owner changes. |
| [`proxy-runtime`](../crates/proxy-runtime/src/) | Dynamic-policy packet contents, response correlation, synthetic replies, peer credentials, and malformed packets; pending-reply source/owner checks; virtual name and owner translation. |
| [`xdg-dbus-proxy`](../crates/xdg-dbus-proxy/src/) | Positional argument parsing and NUL-delimited `--args` expansion; JSON duplicate-key, field, cross-reference, and resource-limit validation; strict `/proc/<pid>/status` `NSpid` parsing and peer-exit checks; address parsing and activation; single- and multi-backend filter processing; owner monitoring; logging migration errors, schema fields, category drop counts, writer drain/failure state, header privacy, and session totals. |

These tests include both synchronous `#[test]` cases and Tokio-driven
`#[tokio::test]` cases. The workspace test command runs all crate targets
selected by Cargo's default test behavior.

## Real-bus end-to-end suite

`./tests/run.sh real-bus` builds `xdg-dbus-proxy`, then runs
`tests/e2e/test_real_bus.py`, `test_linux_boundaries.py`, and
`test_dynamic_policy.py`. Each test creates its own temporary directory,
starts a private `dbus-daemon` and Python fixture services as needed, and
cleans up its child processes. It does not rely on the caller's session bus.

### Traffic, filtering, and the virtual bus

The real-bus cases exercise:

- Opaque method calls and broadcast signals across a real local bus.
- `AddMatch` with comma-separated formatting whitespace and `RemoveMatch` with
  a different spacing form, rejection of eavesdrop match rules, and the
  512-entry match-rule limit (the 513th request receives a limit error).
- PID-ID authorization against backend-reported process IDs, including
  mismatched owner PIDs, owner replacement, aliases, multi-backend isolation,
  leading-zero and long item IDs, malformed PID and ID fields, and rejection
  of old `BASE-PID` names; exact body-argument predicates. Filtered
  `RequestName` and `ReleaseName` authorization uses the last PID in a trusted
  peer `NSpid` field; missing mappings deny PID-ID OWN rules while exact and
  namespace OWN rules remain usable.
- Direct `:*` / `kind: unique` policy selectors for unique-name SEE and TALK,
  separate backend inbound and peer method/signal rules, owner snapshot fail-closed
  behavior, alias and PID identity checks, and broadcast rules that still
  require matching message fields and a client `AddMatch` subscription. Old
  `sloppy_names` configuration and `--sloppy-names` options report their
  migration paths.
- Delivery of a signal addressed to a unique name only to its target session.
- Same-listener peer calls routed by a `GetNameOwner` unique name, exact peer callback signal rules, denial for an unmatched member or signature, and isolation from an external backend client or a different listener.
- Multi-backend peer calls through an alias and virtual unique name, with backend-specific endpoint identity checks.
- Multi-backend virtual unique-name `AddMatch` delivery on the mapped backend,
  rejection of the same broadcast from another backend, and effective
  `RemoveMatch` cleanup.
- Hidden-name behavior for management queries, `ListQueuedOwners` requiring
  SEE, and OWN granting only `RequestName` and `ReleaseName`.
- Alias translation in bus-management replies and owner-change events.
- Exact and namespace activation rules, namespace dot boundaries, backend
  scope, rule deduplication, and independent `start` and `list` permissions.
- Explicit starts and implicit activation across routed aliases; unowned
  calls require both start and ordinary call policy, owned calls require only
  ordinary call policy, and incomplete owner snapshots fail closed.
- `ListActivatableNames` filtering by activation list rules without SEE,
  including alias translation, backend scope, and result deduplication.
- Name-owner release and reacquisition, including the client's merged bus view.
- Routing to two physical backends, alias presentation, route precedence,
  deny handling, and fail-closed behavior when a required default is absent.
- Sharing a single owner-monitor subscription among proxies using the same
  backend address.
- Reply serial correlation across a chain of two proxies when concurrent calls
  complete out of order.
- JSONL logging records expose schema/category/process fields, honor the
  message-header allowlist, and omit unselected paths and destinations.

### Linux and transport boundaries

`test_linux_boundaries.py` uses raw Unix-socket clients in addition to
`dbus-next` clients. It checks:

- PID-ID name ownership from a nested PID namespace, including acceptance of
  the client's namespace PID and rejection of a different embedded PID. This
  case skips when the test environment cannot create the required user/PID
  namespace; parser and fail-closed behavior remain covered by Rust tests.
- Backend callbacks to a client-owned PID-ID name from a nested PID namespace,
  including delivery when host and namespace PIDs differ and rejection of an
  owned target name embedding the host PID. This case uses a real backend
  method call and skips when the test environment cannot create the required
  user/PID namespace.
- Backend callback policies use `policy.inbound.backend.method_calls`; legacy top-level `backend_callbacks` is rejected with its migration path.
- D-Bus authentication lines arriving one byte at a time, authentication
  challenge relay, idle timeout, and recovery for the next client.
- Peer authentication using kernel credentials, rejection of unsupported
  mechanisms, and resistance to a client claiming a different UID in its
  `AUTH EXTERNAL` text.
- Explicit stale-socket removal, preservation of an active socket, races
  between two proxy startups, rejection of an overlong listener path, and
  rollback of listeners if a later listener fails to start.
- A single readiness byte only after all listeners are ready, followed by
  listener-path cleanup on termination; inherited listener-FD operation is
  also exercised.
- Forwarding a negotiated Unix FD and closing only the offending session for
  unnegotiated FDs or descriptor-count mismatches. The negative cases also
  check that rejected sessions do not leak descriptors into the proxy.
- Isolation of malformed authentication, message types, headers, signatures,
  bodies, and oversized frames: the affected session closes while the proxy
  remains usable by a subsequent client.

These tests inspect Linux-specific facilities such as peer credentials,
`SCM_RIGHTS`, and `/proc/<pid>/fd`; run them on Linux.

### Dynamic policy

The dynamic-policy fixture implements the `XDP1` protocol over a Unix
`SOCK_SEQPACKET` socket. End-to-end cases cover allow, deny, and synthetic
method-return decisions. They also verify fail-closed behavior for a timed-out
service, a disallowed service UID, mismatched request ID/serial/destination,
trailing response bytes, unexpected ancillary FDs, a closed service, and an
invalid synthetic return signature.

## Stress suite

`./tests/run.sh stress` runs `tests/e2e/test_stress.py` against a local bus. The
test sends 40 concurrent delayed method calls and checks that every response
is correlated with its original request even when completion order differs.
It then sends 12 concurrent string round trips with 128 KiB payloads and
checks that the proxy stays alive and every reply preserves its payload.

## systemd VM suite

`./tests/run.sh systemd-vm` builds the NixOS test described in
[`tests/systemd-vm.nix`](../tests/systemd-vm.nix). The VM runs the user units
from `examples/systemd/` and verifies:

- systemd socket activation starts the proxy service on the first connection,
  and a raw D-Bus client can complete `Hello` and `GetId`;
- the filtered proxy allows a configured method and returns an error for a
  method outside the policy;
- `auth_identity = "peer"` rejects a client running as another UID, even when
  the listener's socket mode permits that user to connect;
- the proxy updates the visible owner state as the fixture service releases,
  then reacquires, its well-known name; and
- stopping the socket and service units removes both configured socket paths.

This suite needs Nix's NixOS VM test support and can take longer than the
in-process Rust and Python suites.

## Release and package checks

The `all` suite additionally runs these checks:

1. `cargo build --release --workspace` builds optimized workspace artifacts.
2. `cargo package --workspace --allow-dirty` checks package contents while
   patching workspace crate dependencies to their local paths.
3. `packaging/install.sh` installs into a temporary `DESTDIR`; the runner
   checks for the executable, license, systemd units, example config, existing
   design and CLI docs, schema, and man page.
4. The staged executable's `--help` and `--version` commands must succeed, and
   the JSON schema and systemd example config must parse as JSON.

## Failure diagnostics

The wrapper stops at the first failing command. Python end-to-end tests launch
each child process with a per-test log file and update `stage.txt` as setup and
execution progress. Successful tests delete their artifact directory;
failing tests retain it and print its path as `E2E diagnostics` so the logs
and last recorded stage can be inspected. The wrapper sets
`XDP_E2E_ARTIFACT_ROOT=/tmp/xdg-dbus-proxy-e2e` for its Python suites. When
running `tests/e2e/run.py` directly, the default artifact root is `/tmp` and
can be changed with `XDP_E2E_ARTIFACT_ROOT`.
