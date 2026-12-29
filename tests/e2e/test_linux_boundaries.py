import json
import os
import select
import shutil
import socket
import sys
import tempfile
import textwrap
import time
from pathlib import Path

from dbus_next import Message

from raw_client import RawClient
from support import (
    E2ECase,
    REPO_ROOT,
    address_for,
    call,
    connect_bus,
    expect_method_return,
    proxy_binary,
    run_async,
    TIMEOUT_SECONDS,
    timed_call,
)


class LinuxBoundaryTests(E2ECase):
    def start_auth_challenge_fixture(self, socket_path):
        ready_read, ready_write = os.pipe()
        process = self.launch(
            "auth-challenge-backend",
            [
                os.environ.get("PYTHON", "python3"),
                str(REPO_ROOT / "tests/e2e/auth_challenge_fixture.py"),
                str(socket_path),
                str(ready_write),
            ],
            pass_fds=(ready_write,),
        )
        os.close(ready_write)
        ready = select.select([ready_read], [], [], TIMEOUT_SECONDS)[0]
        payload = os.read(ready_read, 1) if ready else b""
        os.close(ready_read)
        if payload != b"x":
            self.fail(f"AUTH challenge fixture readiness failed: {self.process_log(process)}")
        return process

    def test_pid_id_ownership_uses_the_clients_pid_namespace_pid(self):
        unshare = shutil.which("unshare")
        if unshare is None:
            self.skipTest("util-linux unshare is unavailable")

        probe = self.launch(
            "pid-namespace-probe",
            [
                unshare,
                "--user",
                "--map-root-user",
                "--pid",
                "--fork",
                "--",
                sys.executable,
                "-c",
                "import os; raise SystemExit(os.getpid() != 1)",
            ],
        )
        probe.wait(timeout=TIMEOUT_SECONDS)
        if probe.returncode != 0:
            self.skipTest(
                "the environment cannot create a user and PID namespace: "
                + self.process_log(probe)
            )

        backend = self.start_bus("pid-namespace-backend")
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "pid-namespace",
                self.artifact_dir / "pid-namespace.sock",
                "backend",
                mode="filter",
                policy={"own": [{"kind": "pid_id", "base": "org.example.Worker"}]},
            ),
        )
        client_script = textwrap.dedent(
            """
            import os
            import struct
            import sys
            from dbus_next import Message

            sys.path.insert(0, "tests/e2e")
            from raw_client import RawClient

            client = RawClient(sys.argv[1].removeprefix("unix:path="))
            client.authenticate(int(sys.argv[2]), negotiate_unix_fd=False)
            client.call_hello()

            def ownership_call(member, name, with_flags, serial):
                signature = "su" if with_flags else "s"
                request = Message(
                    destination="org.freedesktop.DBus",
                    path="/org/freedesktop/DBus",
                    serial=serial,
                    interface="org.freedesktop.DBus",
                    member=member,
                    signature=signature,
                    body=[name, 0] if with_flags else [name],
                )._marshall()
                client.connection.sendall(request)
                reply = client.read_message()
                while reply[1] == 4:
                    reply = client.read_message()
                body_offset = 16 + ((struct.unpack_from("<I", reply, 12)[0] + 7) & ~7)
                if reply[1] == 3:
                    return "error", RawClient.message_string_field(reply, 4)
                if reply[1] != 2:
                    raise AssertionError(f"unexpected D-Bus reply type: {reply[1]}")
                return "return", struct.unpack_from("<I", reply, body_offset)[0]

            process_id = os.getpid()
            valid_name = f"org.example.Worker-{process_id}-1"
            wrong_name = f"org.example.Worker-{process_id + 1}-1"
            assert ownership_call("RequestName", valid_name, True, 2) == ("return", 1)
            assert ownership_call("RequestName", wrong_name, True, 3) == (
                "error",
                "org.freedesktop.DBus.Error.AccessDenied",
            )
            assert ownership_call("ReleaseName", valid_name, False, 4) == ("return", 1)
            assert ownership_call("ReleaseName", wrong_name, False, 5) == (
                "error",
                "org.freedesktop.DBus.Error.AccessDenied",
            )
            client.close()
            """
        )
        process = self.launch(
            "pid-namespace-client",
            [
                unshare,
                "--user",
                "--map-root-user",
                "--pid",
                "--fork",
                "--",
                sys.executable,
                "-c",
                client_script,
                proxy,
                str(os.getuid()),
            ],
        )
        process.wait(timeout=TIMEOUT_SECONDS)
        self.assertEqual(process.returncode, 0, self.process_log(process))

    def test_pid_id_callback_target_uses_the_clients_pid_namespace_pid(self):
        unshare = shutil.which("unshare")
        if unshare is None:
            self.skipTest("util-linux unshare is unavailable")

        probe = self.launch(
            "callback-pid-namespace-probe",
            [
                unshare,
                "--user",
                "--map-root-user",
                "--pid",
                "--fork",
                "--",
                sys.executable,
                "-c",
                "import os; raise SystemExit(os.getpid() != 1)",
            ],
        )
        probe.wait(timeout=TIMEOUT_SECONDS)
        if probe.returncode != 0:
            self.skipTest(
                "the environment cannot create a user and PID namespace: "
                + self.process_log(probe)
            )

        backend = self.start_bus("pid-callback-backend")
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "pid-callback",
                self.artifact_dir / "pid-callback.sock",
                "backend",
                mode="filter",
                policy={
                    "own": [{"kind": "namespace", "base": "org.example"}],
                    "client_calls": [
                        {
                            "name": {"kind": "exact", "base": "org.example.Service"},
                            "interface": "org.example.Fixture",
                            "member": "TriggerCallback",
                        }
                    ],
                    "inbound": {
                        "backend": {
                            "method_calls": [
                                {
                                    "sender": {
                                        "kind": "exact",
                                        "base": "org.example.Service",
                                    },
                                    "destination": {
                                        "kind": "pid_id",
                                        "base": "org.example.Worker",
                                    },
                                    "interface": "org.example.Client",
                                    "member": "Quit",
                                }
                            ]
                        }
                    },
                },
            ),
        )
        client_script = textwrap.dedent(
            """
            import asyncio
            import os
            import sys

            from dbus_next import Message
            from dbus_next.aio import MessageBus
            from dbus_next.constants import MessageType
            from dbus_next.service import ServiceInterface, method

            class Callback(ServiceInterface):
                def __init__(self, received):
                    super().__init__("org.example.Client")
                    self.received = received

                @method()
                def Quit(self) -> "":
                    self.received.put_nowait("quit")

            async def main():
                nspid_line = next(
                    line for line in open("/proc/self/status") if line.startswith("NSpid:")
                )
                namespace_ids = [int(value) for value in nspid_line.split()[1:]]
                assert len(namespace_ids) > 1, namespace_ids
                host_pid = namespace_ids[0]
                namespace_pid = os.getpid()
                assert host_pid != namespace_pid, (host_pid, namespace_pid)

                bus = await MessageBus(bus_address=sys.argv[1]).connect()
                received = asyncio.Queue()
                bus.export("/org/example/Client", Callback(received))
                namespace_name = f"org.example.Worker-{namespace_pid}-1"
                host_name = f"org.example.Worker-{host_pid}-1"
                await bus.request_name(namespace_name)
                await bus.request_name(host_name)
                await asyncio.sleep(0.1)

                async def request_callback(name):
                    reply = await bus.call(
                        Message(
                            destination="org.example.Service",
                            path="/org/example/Fixture",
                            interface="org.example.Fixture",
                            member="TriggerCallback",
                            signature="s",
                            body=[name],
                        )
                    )
                    assert reply.message_type is MessageType.METHOD_RETURN, reply

                await request_callback(namespace_name)
                assert await asyncio.wait_for(received.get(), 2) == "quit"
                await request_callback(host_name)
                try:
                    await asyncio.wait_for(received.get(), 0.2)
                except asyncio.TimeoutError:
                    pass
                else:
                    raise AssertionError("callback to the host-PID target was delivered")
                bus.disconnect()

            asyncio.run(main())
            """
        )
        process = self.launch(
            "pid-callback-namespace-client",
            [
                unshare,
                "--user",
                "--map-root-user",
                "--pid",
                "--fork",
                "--",
                sys.executable,
                "-c",
                client_script,
                proxy,
            ],
        )
        process.wait(timeout=TIMEOUT_SECONDS)
        self.assertEqual(process.returncode, 0, self.process_log(process))

    def test_auth_lines_split_one_byte_at_a_time_cross_real_bus(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "fragmented-auth",
                self.artifact_dir / "fragmented-auth.sock",
                "backend",
            ),
        )
        raw = RawClient(self.artifact_dir / "fragmented-auth.sock")
        self.addCleanup(raw.close)
        raw.authenticate(os.getuid(), fragment_size=1)
        destination, unique_name = raw.call_hello()
        self.assertEqual(destination, unique_name)

    def test_authentication_idle_timeout_closes_session_and_proxy_recovers(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy("auth-timeout", self.artifact_dir / "auth-timeout.sock", "backend"),
            limits={"auth_timeout_ms": 100},
        )
        stalled = RawClient(self.artifact_dir / "auth-timeout.sock")
        self.addCleanup(stalled.close)
        stalled.connection.sendall(b"\0")
        stalled.wait_closed()
        self.assertIsNone(process.poll(), "AUTH timeout terminated the proxy")

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                reply = await call(bus, "org.example.Service", "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["backend"])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_auth_challenge_response_is_relayed(self):
        backend_path = self.artifact_dir / "auth-challenge-backend.sock"
        backend_process = self.start_auth_challenge_fixture(backend_path)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": address_for(backend_path)}],
            self.basic_proxy(
                "auth-challenge",
                self.artifact_dir / "auth-challenge-proxy.sock",
                "backend",
            ),
        )
        raw = RawClient(proxy.removeprefix("unix:path="))
        self.addCleanup(raw.close)
        raw.authenticate_with_challenge(os.getuid())
        deadline = time.monotonic() + TIMEOUT_SECONDS
        while "challenge exchange completed" not in self.process_log(backend_process):
            if backend_process.poll() is not None:
                break
            if time.monotonic() >= deadline:
                self.fail(
                    "backend did not observe completed AUTH challenge exchange:\n"
                    + self.process_log(backend_process)
                )
            time.sleep(0.01)
        self.assertIn("challenge exchange completed", self.process_log(backend_process))

    def test_stale_socket_is_removed_only_when_explicitly_requested(self):
        backend = self.start_bus()
        self.start_service(backend)
        listener_path = self.artifact_dir / "stale.sock"
        stale_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale_listener.bind(str(listener_path))
        stale_listener.close()
        proxy_config = self.basic_proxy("stale", listener_path, "backend")
        proxy_config["listener"]["remove_stale_socket"] = True
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            proxy_config,
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                reply = await call(bus, "org.example.Service", "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["backend"])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_readiness_fd_reports_one_byte_after_all_listeners_and_term_cleans_paths(self):
        backend = self.start_bus()
        self.start_service(backend, label="ready-service")
        listener_paths = [
            self.artifact_dir / "ready-first.sock",
            self.artifact_dir / "ready-second.sock",
        ]
        config_path = self.artifact_dir / "ready.json"
        config_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "backends": [{"name": "backend", "address": backend}],
                    "proxies": [
                        {
                            "name": f"ready-{index}",
                            "listener": {"kind": "path", "path": str(path)},
                            "mode": "opaque",
                            "default_backend": "backend",
                        }
                        for index, path in enumerate(listener_paths)
                    ],
                }
            )
        )
        ready_read, ready_write = os.pipe()
        process = self.launch(
            "proxy-ready",
            [str(proxy_binary()), f"--config={config_path}", f"--fd={ready_write}"],
            pass_fds=(ready_write,),
        )
        os.close(ready_write)
        for path in listener_paths:
            self.wait_for_socket(path, process, "ready listener")
        readable = select.select([ready_read], [], [], TIMEOUT_SECONDS)[0]
        self.assertTrue(readable, "proxy did not signal readiness")
        self.assertEqual(os.read(ready_read, 2), b"x")
        self.assertFalse(select.select([ready_read], [], [], 0.1)[0], "ready FD had extra bytes")

        async def exercise():
            for path in listener_paths:
                bus = await connect_bus(address_for(path))
                try:
                    reply = await call(bus, "org.example.Service", "Identify")
                    self.assertEqual(expect_method_return(reply, "s"), ["ready-service"])
                finally:
                    bus.disconnect()

        run_async(exercise())
        process.terminate()
        process.wait(timeout=3)
        os.close(ready_read)
        self.assertTrue(all(not path.exists() for path in listener_paths))

    def test_unix_fd_marker_crosses_authenticated_real_proxy(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy("unix-fd", self.artifact_dir / "unix-fd.sock", "backend"),
        )

        async def exercise(descriptor):
            bus = await connect_bus(proxy, negotiate_unix_fd=True)
            try:
                reply = await timed_call(
                    bus,
                    Message(
                        destination="org.example.Service",
                        path="/org/example/Fixture",
                        interface="org.example.Fixture",
                        member="ReadFd",
                        signature="h",
                        body=[0],
                        unix_fds=[descriptor],
                    ),
                )
                self.assertEqual(expect_method_return(reply, "s"), ["fd-marker-from-client"])
            finally:
                bus.disconnect()

        with tempfile.TemporaryFile() as marker_file:
            marker_file.write(b"fd-marker-from-client")
            marker_file.flush()
            marker_file.seek(0)
            run_async(exercise(marker_file.fileno()))

    def test_inherited_listener_fd_accepts_real_bus_client(self):
        backend = self.start_bus()
        self.start_service(backend, label="inherited-listener")
        listener_path = self.artifact_dir / "inherited.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(listener_path))
        listener.listen()
        proxy = {
            "name": "inherited",
            "listener": {"kind": "fd", "fd": listener.fileno()},
            "mode": "opaque",
            "default_backend": "backend",
        }
        config = self.write_config([{"name": "backend", "address": backend}], proxy)
        process = self.launch(
            "proxy-inherited",
            [str(proxy_binary()), f"--config={config}"],
            pass_fds=(listener.fileno(),),
        )
        listener.close()
        self.wait_for_socket(listener_path, process, "inherited")

        async def exercise():
            bus = await connect_bus(address_for(listener_path))
            try:
                reply = await call(bus, "org.example.Service", "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["inherited-listener"])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_peer_auth_uses_kernel_identity_and_rejects_non_external(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "peer-auth",
                self.artifact_dir / "peer.sock",
                "backend",
                auth_identity="peer",
            ),
        )
        raw = RawClient(self.artifact_dir / "peer.sock")
        self.addCleanup(raw.close)
        raw.connection.sendall(b"\0AUTH ANONYMOUS\r\n")
        raw.wait_closed()
        raw.close()

        forged = RawClient(self.artifact_dir / "peer.sock")
        self.addCleanup(forged.close)
        claimed_uid = (os.getuid() + 1) % (2**32)
        forged.authenticate(claimed_uid, negotiate_unix_fd=False)
        destination, unique_name = forged.call_hello()
        self.assertEqual(
            destination,
            unique_name,
            "peer auth should use kernel credentials even when AUTH text claims another UID",
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                reply = await call(bus, "org.example.Service", "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["backend"])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_malformed_protocol_session_does_not_stop_proxy_or_next_client(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy("malformed", self.artifact_dir / "malformed.sock", "backend"),
        )
        raw = RawClient(self.artifact_dir / "malformed.sock")
        self.addCleanup(raw.close)
        raw.authenticate(os.getuid())
        raw.send_invalid_message_type()
        raw.wait_closed()
        invalid_auth = RawClient(self.artifact_dir / "malformed.sock")
        self.addCleanup(invalid_auth.close)
        invalid_auth.connection.sendall(b"\0BEGIN\r\n")
        invalid_auth.wait_closed()
        self.assertIsNone(process.poll(), "malformed client terminated the proxy")

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                reply = await call(bus, "org.example.Service", "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["backend"])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_malformed_header_and_body_corpus_isolated_from_next_session(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy("malformed-corpus", self.artifact_dir / "malformed-corpus.sock", "backend"),
        )
        valid = RawClient.hello_message()
        invalid_frames = []

        wrong_version = bytearray(valid)
        wrong_version[3] = 2
        invalid_frames.append(bytes(wrong_version))

        zero_serial = bytearray(valid)
        zero_serial[8:12] = bytes(4)
        invalid_frames.append(bytes(zero_serial))

        invalid_body = bytearray(valid)
        invalid_body[4:8] = (1).to_bytes(4, "little")
        invalid_frames.append(bytes(invalid_body) + b"\0")

        invalid_signature = RawClient.method_call_message(
            "org.example.Service", "Identify", signature="?"
        )
        invalid_frames.append(invalid_signature)

        oversized = bytearray(valid[:16])
        oversized[4:8] = ((128 * 1024 * 1024) + 1).to_bytes(4, "little")
        invalid_frames.append(bytes(oversized))

        for message in invalid_frames:
            raw = RawClient(self.artifact_dir / "malformed-corpus.sock")
            self.addCleanup(raw.close)
            raw.authenticate(os.getuid(), negotiate_unix_fd=False)
            raw.connection.sendall(message)
            raw.wait_closed()

        self.assertIsNone(process.poll(), "malformed D-Bus corpus terminated the proxy")

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                reply = await call(bus, "org.example.Service", "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["backend"])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_unix_fd_unnegotiated_and_count_mismatches_close_only_session(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy("fd-negative", self.artifact_dir / "fd-negative.sock", "backend"),
        )
        frame = RawClient.method_call_message(
            "org.example.Service", "ReadFd", signature="h", body=bytes(4), unix_fds=1
        )

        async def warm_up():
            bus = await connect_bus(proxy)
            try:
                reply = await call(bus, "org.example.Service", "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["backend"])
            finally:
                bus.disconnect()

        run_async(warm_up())
        time.sleep(0.1)
        fd_root = f"/proc/{process.pid}/fd"
        baseline_fds = len(os.listdir(fd_root))

        with tempfile.TemporaryFile() as descriptor_file:
            cases = (
                (False, 1, True),
                (True, 0, True),
                (True, 1, False),
            )
            for _round in range(4):
                for negotiate, declared_fds, attach_fd in cases:
                    raw = RawClient(self.artifact_dir / "fd-negative.sock")
                    self.addCleanup(raw.close)
                    raw.authenticate(os.getuid(), negotiate_unix_fd=negotiate)
                    invalid_frame = RawClient.method_call_message(
                        "org.example.Service",
                        "ReadFd",
                        signature="h",
                        body=bytes(4),
                        unix_fds=declared_fds,
                    )
                    if attach_fd:
                        raw.send_with_fd(invalid_frame, descriptor_file.fileno())
                    else:
                        raw.connection.sendall(invalid_frame)
                    raw.wait_closed()

        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if len(os.listdir(fd_root)) == baseline_fds:
                break
            time.sleep(0.02)
        self.assertEqual(
            len(os.listdir(fd_root)),
            baseline_fds,
            "rejected FD sessions leaked descriptors in the proxy",
        )

        self.assertIsNone(process.poll(), "FD protocol error terminated the proxy")

    def test_existing_socket_is_preserved_and_stays_usable(self):
        backend = self.start_bus()
        listener_path = self.artifact_dir / "occupied.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(listener_path))
        listener.listen()
        proxy = self.basic_proxy("occupied", listener_path, "backend")
        config = self.write_config([{"name": "backend", "address": backend}], proxy)
        process = self.launch("proxy-occupied", [str(proxy_binary()), f"--config={config}"])
        try:
            process.wait(timeout=3)
            self.assertNotEqual(process.returncode, 0)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(listener_path))
            self.assertTrue(listener_path.is_socket())
        finally:
            listener.close()

    def test_competing_proxy_starts_leave_exactly_one_live_listener(self):
        backend = self.start_bus()
        self.start_service(backend, label="race-winner")
        listener_path = self.artifact_dir / "competing.sock"
        backend_list = [{"name": "backend", "address": backend}]
        configs = [
            self.write_config(
                backend_list,
                self.basic_proxy(name, listener_path, "backend"),
            )
            for name in ("race-a", "race-b")
        ]
        processes = [
            self.launch(name, [str(proxy_binary()), f"--config={config}"])
            for name, config in zip(("proxy-race-a", "proxy-race-b"), configs, strict=True)
        ]

        deadline = time.monotonic() + TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if any(process.poll() is not None for process in processes) and listener_path.is_socket():
                break
            time.sleep(0.02)
        self.assertTrue(listener_path.is_socket(), "neither process created the listener")
        self.assertEqual(sum(process.poll() is None for process in processes), 1)
        for process in processes:
            if process.poll() is not None:
                self.assertNotEqual(process.returncode, 0)

        async def exercise():
            bus = await connect_bus(address_for(listener_path))
            try:
                reply = await call(bus, "org.example.Service", "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["race-winner"])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_long_listener_path_fails_before_ready_or_socket_creation(self):
        backend = self.start_bus()
        long_path = self.artifact_dir / ("p" * 180)
        proxy = self.basic_proxy("long-path", long_path, "backend")
        config = self.write_config([{"name": "backend", "address": backend}], proxy)
        ready_read, ready_write = os.pipe()
        process = self.launch(
            "proxy-long-path",
            [str(proxy_binary()), f"--config={config}", f"--fd={ready_write}"],
            pass_fds=(ready_write,),
        )
        os.close(ready_write)
        process.wait(timeout=3)
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(os.read(ready_read, 1), b"")
        os.close(ready_read)
        self.assertFalse(long_path.exists())

    def test_listener_startup_failure_rolls_back_prior_listener_and_ready_fd(self):
        backend = self.start_bus()
        first_path = self.artifact_dir / "first-listener.sock"
        long_path = self.artifact_dir / ("q" * 180)
        config_path = self.artifact_dir / "rollback.json"
        config_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "backends": [{"name": "backend", "address": backend}],
                    "proxies": [
                        {
                            "name": "first",
                            "listener": {"kind": "path", "path": str(first_path)},
                            "mode": "opaque",
                            "default_backend": "backend",
                        },
                        {
                            "name": "second",
                            "listener": {"kind": "path", "path": str(long_path)},
                            "mode": "opaque",
                            "default_backend": "backend",
                        },
                    ],
                }
            )
        )
        ready_read, ready_write = os.pipe()
        process = self.launch(
            "proxy-rollback",
            [str(proxy_binary()), f"--config={config_path}", f"--fd={ready_write}"],
            pass_fds=(ready_write,),
        )
        os.close(ready_write)
        process.wait(timeout=3)
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(os.read(ready_read, 1), b"")
        os.close(ready_read)
        self.assertFalse(first_path.exists(), "first listener survived failed startup")
        self.assertFalse(long_path.exists())


if __name__ == "__main__":
    import unittest

    unittest.main()
