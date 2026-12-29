import asyncio
import json
import os
import select
import sys
import time

from dbus_next import Message, MessageType
from dbus_next.service import ServiceInterface, method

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
    timed_call,
)


BACKEND = "org.example.Service"
CONTROL = "org.example.Control"
SERVICE_PATH = "/org/example/Fixture"
SERVICE_INTERFACE = "org.example.Fixture"


class RealBusTests(E2ECase):
    def start_dynamic_policy(self, socket_path):
        ready_read, ready_write = os.pipe()
        process = self.launch(
            "pid-alias-dynamic-policy",
            [
                os.environ.get("PYTHON", "python3"),
                str(REPO_ROOT / "tests/e2e/dynamic_policy_fixture.py"),
                str(socket_path),
                str(ready_write),
            ],
            pass_fds=(ready_write,),
        )
        os.close(ready_write)
        ready = select.select([ready_read], [], [], 8)[0]
        payload = os.read(ready_read, 1) if ready else b""
        os.close(ready_read)
        if payload != b"x":
            self.fail(f"dynamic policy fixture readiness failed: {self.process_log(process)}")

    def start_owner_observer(self, backend, listener_path, output_path, name):
        ready_read, ready_write = os.pipe()
        process = self.launch(
            name,
            [
                os.environ.get("PYTHON", "python3"),
                str(REPO_ROOT / "tests/e2e/bus_observer_fixture.py"),
                backend.removeprefix("unix:path="),
                str(listener_path),
                str(output_path),
                str(ready_write),
            ],
            pass_fds=(ready_write,),
        )
        os.close(ready_write)
        ready = select.select([ready_read], [], [], 8)[0]
        payload = os.read(ready_read, 1) if ready else b""
        os.close(ready_read)
        if payload != b"x":
            self.fail(f"{name} readiness failed: {self.process_log(process)}")
        return address_for(listener_path), process

    def test_start_service_allowlist_activates_only_named_service_on_routed_backend(self):
        source_name = "org.internal.Portal"
        visible_name = "org.public.Portal"
        service_dir = self.artifact_dir / "services"
        service_dir.mkdir()
        service_file = service_dir / "org.internal.Portal.service"
        service_file.write_text(
            "[D-BUS Service]\n"
            f"Name={source_name}\n"
            f"Exec={sys.executable} {REPO_ROOT / 'tests/e2e/activation_service_fixture.py'} {source_name}\n"
        )
        host = self.start_bus("activation-host")
        container = self.start_bus("activation-container", service_dir=service_dir)
        backends = [
            {"name": "host", "address": host},
            {"name": "container", "address": container},
        ]
        alias = [
            {
                "backend": "container",
                "source": source_name,
                "visible": visible_name,
            }
        ]
        talk_proxy, _talk_process = self.start_proxy(
            backends,
            self.basic_proxy(
                "activation-talk-only",
                self.artifact_dir / "activation-talk-only.sock",
                "host",
                mode="filter",
                aliases=alias,
                policy={"talk": [{"kind": "exact", "base": visible_name}]},
            ),
        )
        activation_proxy, _activation_process = self.start_proxy(
            backends,
            self.basic_proxy(
                "activation-allowlist",
                self.artifact_dir / "activation-allowlist.sock",
                "host",
                mode="filter",
                aliases=alias,
                policy={
                    "activation": {
                        "start": [{"kind": "exact", "base": visible_name}],
                        "list": [{"kind": "exact", "base": visible_name}],
                    },
                    "client_calls": [
                        {
                            "name": {"kind": "exact", "base": visible_name},
                            "path": {"kind": "exact", "value": "/org/example/Activation"},
                            "interface": "org.example.Activation1",
                            "member": "Identify",
                        }
                    ],
                },
            ),
        )

        async def exercise():
            talk_bus = await connect_bus(talk_proxy)
            try:
                activatable = await timed_call(
                    talk_bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="ListActivatableNames",
                    ),
                )
                self.assertEqual(expect_method_return(activatable, "as"), [[]])
                implicit = await timed_call(
                    talk_bus,
                    Message(
                        destination=visible_name,
                        path="/org/example/Activation",
                        interface="org.example.Activation1",
                        member="Identify",
                    ),
                )
                self.assertEqual(implicit.message_type, MessageType.ERROR)
                self.assertEqual(implicit.error_name, "org.freedesktop.DBus.Error.AccessDenied")
                denied = await timed_call(
                    talk_bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="StartServiceByName",
                        signature="su",
                        body=[visible_name, 0],
                    ),
                )
                self.assertEqual(denied.message_type, MessageType.ERROR)
                self.assertEqual(denied.error_name, "org.freedesktop.DBus.Error.AccessDenied")
            finally:
                talk_bus.disconnect()

            bus = await connect_bus(activation_proxy)
            try:
                activatable = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="ListActivatableNames",
                    ),
                )
                self.assertEqual(
                    expect_method_return(activatable, "as"), [[visible_name]]
                )
                implicitly_started = await timed_call(
                    bus,
                    Message(
                        destination=visible_name,
                        path="/org/example/Activation",
                        interface="org.example.Activation1",
                        member="Identify",
                    ),
                )
                self.assertEqual(expect_method_return(implicitly_started, "s"), ["activated"])
                started = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="StartServiceByName",
                        signature="su",
                        body=[visible_name, 0],
                    ),
                )
                self.assertIn(expect_method_return(started, "u"), ([1], [2]))
                identified = await timed_call(
                    bus,
                    Message(
                        destination=visible_name,
                        path="/org/example/Activation",
                        interface="org.example.Activation1",
                        member="Identify",
                    ),
                )
                self.assertEqual(expect_method_return(identified, "s"), ["activated"])
                unrelated = await timed_call(
                    bus,
                    Message(
                        destination=visible_name,
                        path="/org/example/Activation",
                        interface="org.example.Activation1",
                        member="Shutdown",
                    ),
                )
                self.assertEqual(unrelated.message_type, MessageType.ERROR)
                self.assertEqual(unrelated.error_name, "org.freedesktop.DBus.Error.AccessDenied")
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_opaque_method_and_broadcast_signal_cross_real_bus(self):
        backend = self.start_bus()
        self.start_service(backend, label="opaque-backend")
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "opaque",
                self.artifact_dir / "opaque.sock",
                "backend",
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                reply = await call(bus, BACKEND, "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["opaque-backend"])
                changed = asyncio.Queue()

                def receive(message):
                    if message.message_type is MessageType.SIGNAL and message.member == "Changed":
                        changed.put_nowait(message.body[0])
                    return False

                bus.add_message_handler(receive)
                match = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="AddMatch",
                        signature="s",
                        body=["type='signal',interface='org.example.Fixture',member='Changed'"],
                    )
                )
                expect_method_return(match)
                emit = await call(bus, BACKEND, "Emit", "s", ["broadcast-value"])
                expect_method_return(emit)
                self.assertEqual(await asyncio.wait_for(changed.get(), 2), "broadcast-value")
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_client_broadcast_signal_policy_and_multi_backend_fanout(self):
        backend_a = self.start_bus("client-signal-a")
        backend_b = self.start_bus("client-signal-b")
        self.start_service(backend_a, label="client-signal-backend")
        exact_rule = {
            "path": {"kind": "exact", "value": "/com/canonical/dbusmenu"},
            "interface": "com.canonical.dbusmenu",
            "member": "LayoutUpdated",
        }
        allowed_policy = {
            "client_calls": [
                {
                    "name": {"kind": "exact", "base": BACKEND},
                    "path": {"kind": "exact", "value": SERVICE_PATH},
                    "interface": SERVICE_INTERFACE,
                    "member": "EventGroup",
                }
            ],
            "client_broadcast_signals": [exact_rule],
        }
        allowed_proxy, _allowed_process = self.start_proxy(
            [{"name": "a", "address": backend_a}],
            self.basic_proxy(
                "client-signal-allowed",
                self.artifact_dir / "client-signal-allowed.sock",
                "a",
                mode="filter",
                policy=allowed_policy,
            ),
        )
        no_rule_proxy, _no_rule_process = self.start_proxy(
            [{"name": "a", "address": backend_a}],
            self.basic_proxy(
                "client-signal-no-rule",
                self.artifact_dir / "client-signal-no-rule.sock",
                "a",
                mode="filter",
                policy={},
            ),
        )
        wrong_rule_proxy, _wrong_rule_process = self.start_proxy(
            [{"name": "a", "address": backend_a}],
            self.basic_proxy(
                "client-signal-wrong-rule",
                self.artifact_dir / "client-signal-wrong-rule.sock",
                "a",
                mode="filter",
                policy={
                    "client_broadcast_signals": [
                        {**exact_rule, "interface": "com.example.dbusmenu"}
                    ]
                },
            ),
        )
        multi_proxy, multi_process = self.start_proxy(
            [
                {"name": "a", "address": backend_a},
                {"name": "b", "address": backend_b},
            ],
            self.basic_proxy(
                "client-signal-multi",
                self.artifact_dir / "client-signal-multi.sock",
                "a",
                mode="filter",
                policy=allowed_policy,
            ),
        )

        async def exercise():
            received_a = asyncio.Queue()
            received_b = asyncio.Queue()
            observer_a = await connect_bus(backend_a)
            observer_b = await connect_bus(backend_b)

            def receive_into(queue):
                def receive(message):
                    if (
                        message.message_type is MessageType.SIGNAL
                        and message.interface == "com.canonical.dbusmenu"
                        and message.member == "LayoutUpdated"
                    ):
                        queue.put_nowait(message.body[0])
                    return False

                return receive

            observer_a.add_message_handler(receive_into(received_a))
            observer_b.add_message_handler(receive_into(received_b))
            match = "type='signal',interface='com.canonical.dbusmenu',member='LayoutUpdated'"
            for observer in (observer_a, observer_b):
                expect_method_return(
                    await timed_call(
                        observer,
                        Message(
                            destination="org.freedesktop.DBus",
                            path="/org/freedesktop/DBus",
                            interface="org.freedesktop.DBus",
                            member="AddMatch",
                            signature="s",
                            body=[match],
                        ),
                    )
                )

            def layout_updated(value):
                return Message(
                    message_type=MessageType.SIGNAL,
                    path="/com/canonical/dbusmenu",
                    interface="com.canonical.dbusmenu",
                    member="LayoutUpdated",
                    signature="u",
                    body=[value],
                )

            try:
                allowed_client = await connect_bus(allowed_proxy)
                try:
                    event_group = await call(
                        allowed_client,
                        BACKEND,
                        "EventGroup",
                        "s",
                        ["event-group"],
                    )
                    self.assertEqual(expect_method_return(event_group, "s"), ["event-group"])
                    allowed_client.send(layout_updated(17))
                    self.assertEqual(await asyncio.wait_for(received_a.get(), 2), 17)
                finally:
                    allowed_client.disconnect()

                for proxy in (no_rule_proxy, wrong_rule_proxy):
                    client = await connect_bus(proxy)
                    try:
                        client.send(layout_updated(18))
                        with self.assertRaises(asyncio.TimeoutError):
                            await asyncio.wait_for(received_a.get(), 0.2)
                    finally:
                        client.disconnect()

                multi_client = await connect_bus(multi_proxy)
                try:
                    multi_client.send(layout_updated(19))
                    self.assertEqual(await asyncio.wait_for(received_a.get(), 2), 19)
                    self.assertEqual(await asyncio.wait_for(received_b.get(), 2), 19)
                finally:
                    multi_client.disconnect()
            finally:
                observer_a.disconnect()
                observer_b.disconnect()

        run_async(exercise())
        log = self.process_log(multi_process)
        self.assertGreaterEqual(log.count("client_broadcast_signal_policy"), 2, log)
        self.assertIn("client_to_backend", log)

    def test_match_rules_install_remove_and_reject_eavesdrop(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "match-rules",
                self.artifact_dir / "match-rules.sock",
                "backend",
                mode="filter",
                policy={"talk": [{"kind": "exact", "base": BACKEND}]},
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            signals = asyncio.Queue()

            def receive(message):
                if message.message_type is MessageType.SIGNAL and message.member == "Changed":
                    signals.put_nowait(message.body[0])
                return False

            bus.add_message_handler(receive)
            rule = "type='signal', interface='org.example.Fixture', member='Changed'"
            try:
                added = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="AddMatch",
                        signature="s",
                        body=[rule],
                    ),
                )
                expect_method_return(added)
                expect_method_return(
                    await call(bus, BACKEND, "EmitNamed", "ss", ["Other", "not-matched"])
                )
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(signals.get(), 0.15)

                expect_method_return(await call(bus, BACKEND, "Emit", "s", ["matched-signal"]))
                self.assertEqual(await asyncio.wait_for(signals.get(), 2), "matched-signal")

                removed = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="RemoveMatch",
                        signature="s",
                        body=["type='signal',interface='org.example.Fixture',member='Changed'"],
                    ),
                )
                expect_method_return(removed)
                expect_method_return(await call(bus, BACKEND, "Emit", "s", ["removed-signal"]))
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(signals.get(), 0.2)

            finally:
                bus.disconnect()

            rejected = await connect_bus(proxy)
            try:
                refusal = await timed_call(
                    rejected,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="AddMatch",
                        signature="s",
                        body=[rule + ",eavesdrop='true'"],
                    )
                )
                self.assertEqual(refusal.message_type, MessageType.ERROR)
                self.assertEqual(
                    refusal.error_name,
                    "org.freedesktop.DBus.Error.MatchRuleInvalid",
                )
                reply = await call(rejected, BACKEND, "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["backend"])
            finally:
                rejected.disconnect()

        run_async(exercise())

    def test_match_rule_limit_returns_limits_exceeded_at_513(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "match-limit",
                self.artifact_dir / "match-limit.sock",
                "backend",
                mode="filter",
                policy={},
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                for index in range(512):
                    rule = (
                        "type='signal',interface='org.example.Fixture',"
                        f"member='Signal{index}'"
                    )
                    reply = await timed_call(
                        bus,
                        Message(
                            destination="org.freedesktop.DBus",
                            path="/org/freedesktop/DBus",
                            interface="org.freedesktop.DBus",
                            member="AddMatch",
                            signature="s",
                            body=[rule],
                        ),
                    )
                    expect_method_return(reply)
                overflow = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="AddMatch",
                        signature="s",
                        body=[
                            "type='signal',interface='org.example.Fixture',member='Overflow'"
                        ],
                    ),
                )
                self.assertEqual(overflow.message_type, MessageType.ERROR)
                self.assertEqual(
                    overflow.error_name,
                    "org.freedesktop.DBus.Error.LimitsExceeded",
                )
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_pid_id_policy_requires_the_backend_owner_process_id(self):
        backend = self.start_bus()
        service = self.start_service(
            backend,
            "org.example.Worker",
            "matching-worker",
            control_name=False,
            pid_id=True,
            item_id="0007",
        )
        matching_name = f"org.example.Worker-{service.pid}-0007"
        mismatched_name = f"org.example.Worker-{service.pid + 100000}-1"
        self.start_service(backend, mismatched_name, "mismatched-worker", control_name=False)
        long_id_service = self.start_service(
            backend,
            "org.example.Worker",
            "long-id-worker",
            control_name=False,
            pid_id=True,
            item_id="4294967296",
        )
        long_id_name = f"org.example.Worker-{long_id_service.pid}-4294967296"
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "pid-id",
                self.artifact_dir / "pid-id.sock",
                "backend",
                mode="filter",
                policy={
                    "talk": [{"kind": "pid_id", "base": "org.example.Worker"}],
                    "backend_broadcast_signals": [
                        {
                            "name": {"kind": "pid_id", "base": "org.example.Worker"},
                            "path": {"kind": "exact", "value": SERVICE_PATH},
                            "interface": SERVICE_INTERFACE,
                            "member": "Changed",
                        }
                    ],
                },
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                allowed = await call(bus, matching_name, "Identify")
                self.assertEqual(expect_method_return(allowed, "s"), ["matching-worker"])
                long_id_allowed = await call(bus, long_id_name, "Identify")
                self.assertEqual(expect_method_return(long_id_allowed, "s"), ["long-id-worker"])

                changed = asyncio.Queue()

                def receive(message):
                    if message.message_type is MessageType.SIGNAL and message.member == "Changed":
                        changed.put_nowait(message.body[0])
                    return False

                bus.add_message_handler(receive)
                expect_method_return(
                    await timed_call(
                        bus,
                        Message(
                            destination="org.freedesktop.DBus",
                            path="/org/freedesktop/DBus",
                            interface="org.freedesktop.DBus",
                            member="AddMatch",
                            signature="s",
                            body=[
                                "type='signal',interface='org.example.Fixture',member='Changed'"
                            ],
                        ),
                    )
                )
                expect_method_return(await call(bus, matching_name, "Emit", "s", ["pid-id-signal"]))
                self.assertEqual(await asyncio.wait_for(changed.get(), 2), "pid-id-signal")

                invalid_names = [
                    mismatched_name,
                    f"org.example.Worker-{service.pid}",
                    "org.example.Worker-042-1",
                    "org.example.Worker-0-1",
                    "org.example.Worker-4294967296-1",
                    f"org.example.Worker-{service.pid}-",
                    f"org.example.Worker-{service.pid}-one",
                    f"org.example.Worker-{service.pid}-1-extra",
                ]
                for name in invalid_names:
                    denied = await call(bus, name, "Identify")
                    self.assertEqual(denied.message_type, MessageType.ERROR, name)
                    self.assertEqual(
                        denied.error_name,
                        "org.freedesktop.DBus.Error.AccessDenied",
                        name,
                    )
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_pid_id_policy_resolves_alias_owner_on_its_backend(self):
        backend = self.start_bus()
        service = self.start_service(
            backend,
            "org.internal.Worker",
            "aliased-worker",
            control_name=False,
            pid_id=True,
        )
        matching_source = f"org.internal.Worker-{service.pid}-1"
        matching_visible = f"org.public.Worker-{service.pid}-0007"
        mismatched_pid = service.pid + 100000
        mismatched_source = f"org.internal.Worker-{mismatched_pid}-1"
        mismatched_visible = f"org.public.Worker-{mismatched_pid}-0007"
        self.start_service(backend, mismatched_source, "wrong-owner", control_name=False)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            {
                **self.basic_proxy(
                    "pid-alias",
                    self.artifact_dir / "pid-alias.sock",
                    "backend",
                    mode="filter",
                    policy={
                        "talk": [
                            {"kind": "pid_id", "base": "org.public.Worker"}
                        ]
                    },
                ),
                "aliases": [
                    {
                        "backend": "backend",
                        "source": matching_source,
                        "visible": matching_visible,
                    },
                    {
                        "backend": "backend",
                        "source": mismatched_source,
                        "visible": mismatched_visible,
                    },
                ],
            },
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                allowed = await call(bus, matching_visible, "Identify")
                self.assertEqual(expect_method_return(allowed, "s"), ["aliased-worker"])
                denied = await call(bus, mismatched_visible, "Identify")
                self.assertEqual(denied.message_type, MessageType.ERROR)
                self.assertEqual(denied.error_name, "org.freedesktop.DBus.Error.AccessDenied")
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_pid_id_policy_checks_every_alias_for_unique_destinations(self):
        backend = self.start_bus("pid-unique-alias")
        service = self.start_service(
            backend,
            "org.internal.First",
            "multi-alias-worker",
            control_name=False,
            pid_id=True,
            additional_names=["org.internal.Second"],
        )
        pid = service.pid
        first_source = f"org.internal.First-{pid}-1"
        second_source = f"org.internal.Second-{pid}-1"
        first_visible = f"org.public.First-{pid}-0007"
        second_visible = f"org.public.Second-{pid}-0007"
        dynamic_path = self.artifact_dir / "pid-alias-dynamic-policy.sock"
        self.start_dynamic_policy(dynamic_path)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            {
                **self.basic_proxy(
                    "pid-unique-alias",
                    self.artifact_dir / "pid-unique-alias-proxy.sock",
                    "backend",
                    mode="filter",
                    policy={
                        "client_calls": [
                            {
                                "name": {
                                    "kind": "pid_id",
                                    "base": "org.public.Second",
                                },
                                "path": {"kind": "exact", "value": SERVICE_PATH},
                                "interface": SERVICE_INTERFACE,
                                "member": "DynamicAllow",
                                "arguments": [
                                    {
                                        "index": 0,
                                        "signature": "s",
                                        "equals": "authorized",
                                    }
                                ],
                            }
                        ]
                    },
                    dynamic_policy={
                        "socket_path": str(dynamic_path),
                        "timeout_ms": 200,
                        "allowed_uid": os.getuid(),
                        "max_frame_bytes": 4096,
                    },
                ),
                "aliases": [
                    {
                        "backend": "backend",
                        "source": first_source,
                        "visible": first_visible,
                    },
                    {
                        "backend": "backend",
                        "source": second_source,
                        "visible": second_visible,
                    },
                ],
            },
        )

        async def exercise():
            bus = await connect_bus(proxy)
            direct_bus = await connect_bus(backend)
            try:
                owner_reply = await timed_call(
                    direct_bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="GetNameOwner",
                        signature="s",
                        body=[second_source],
                    ),
                )
                owner = expect_method_return(owner_reply, "s")[0]
                alias_reply = await call(bus, second_visible, "DynamicAllow", "s", ["authorized"])
                self.assertEqual(
                    expect_method_return(alias_reply, "s"),
                    ["dynamic-allow:authorized"],
                )
                unique_reply = await call(bus, owner, "DynamicAllow", "s", ["authorized"])
                self.assertEqual(
                    expect_method_return(unique_reply, "s"),
                    ["dynamic-allow:authorized"],
                )
            finally:
                direct_bus.disconnect()
                bus.disconnect()

        run_async(exercise())

    def test_pid_id_policy_collects_owner_pid_for_peer_authenticated_backend(self):
        backend = self.start_bus("pid-peer-auth")
        service = self.start_service(
            backend,
            "org.example.Worker",
            "peer-worker",
            control_name=False,
            pid_id=True,
        )
        name = f"org.example.Worker-{service.pid}-1"
        proxy, process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "pid-peer-auth",
                self.artifact_dir / "pid-peer-auth-proxy.sock",
                "backend",
                mode="filter",
                auth_identity="peer",
                policy={
                    "talk": [
                        {"kind": "pid_id", "base": "org.example.Worker"}
                    ]
                },
            ),
        )

        async def exercise():
            try:
                bus = await connect_bus(proxy)
            except (ConnectionError, TimeoutError) as error:
                self.fail(
                    f"peer-authenticated client connection failed ({error}):\n"
                    f"{self.process_log(process)}"
                )
            try:
                reply = await call(bus, name, "Identify")
                self.assertEqual(expect_method_return(reply, "s"), ["peer-worker"])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_pid_id_policy_isolated_between_backends(self):
        backend_a = self.start_bus("pid-backend-a")
        backend_b = self.start_bus("pid-backend-b")
        service_a = self.start_service(
            backend_a,
            "org.example.Worker",
            "backend-a-worker",
            control_name=False,
            pid_id=True,
        )
        service_b = self.start_service(
            backend_b,
            "org.example.Worker",
            "backend-b-worker",
            control_name=False,
            pid_id=True,
        )
        name_a = f"org.example.Worker-{service_a.pid}-1"
        name_b = f"org.example.Worker-{service_b.pid}-1"
        mismatched_name = f"org.example.Worker-{service_a.pid + 100000}-1"
        self.start_service(backend_b, mismatched_name, "wrong-backend-owner", control_name=False)
        routes = [
            {"name": {"kind": "exact", "base": name_a}, "backend": "a"},
            {"name": {"kind": "exact", "base": name_b}, "backend": "b"},
            {"name": {"kind": "exact", "base": mismatched_name}, "backend": "b"},
        ]
        proxy_config = self.basic_proxy(
            "pid-multi-backend",
            self.artifact_dir / "pid-multi-backend.sock",
            "a",
            mode="filter",
            policy={"talk": [{"kind": "pid_id", "base": "org.example.Worker"}]},
        )
        proxy_config["routes"] = routes
        proxy, _process = self.start_proxy(
            [
                {"name": "a", "address": backend_a},
                {"name": "b", "address": backend_b},
            ],
            proxy_config,
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                for name, label in [(name_a, "backend-a-worker"), (name_b, "backend-b-worker")]:
                    reply = await call(bus, name, "Identify")
                    self.assertEqual(expect_method_return(reply, "s"), [label], name)
                denied = await call(bus, mismatched_name, "Identify")
                self.assertEqual(denied.message_type, MessageType.ERROR)
                self.assertEqual(denied.error_name, "org.freedesktop.DBus.Error.AccessDenied")
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_pid_id_owner_change_does_not_reuse_the_previous_owner_pid(self):
        backend = self.start_bus("pid-owner-change")
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "pid-owner-change",
                self.artifact_dir / "pid-owner-change-proxy.sock",
                "backend",
                mode="filter",
                policy={
                    "talk": [
                        {"kind": "pid_id", "base": "org.example.Worker"}
                    ]
                },
            ),
        )
        first_service = self.start_service(
            backend,
            "org.example.Worker",
            "first-owner",
            pid_id=True,
        )
        service_name = f"org.example.Worker-{first_service.pid}-1"

        async def exercise():
            bus = await connect_bus(proxy)
            direct_bus = await connect_bus(backend)
            try:
                deadline = time.monotonic() + 2
                while True:
                    reply = await call(bus, service_name, "Identify")
                    if reply.message_type == MessageType.METHOD_RETURN:
                        self.assertEqual(expect_method_return(reply, "s"), ["first-owner"])
                        break
                    self.assertEqual(reply.error_name, "org.freedesktop.DBus.Error.AccessDenied")
                    if time.monotonic() >= deadline:
                        self.fail("owner monitor did not collect the new service PID")
                    await asyncio.sleep(0.01)

                released = await call(direct_bus, "org.example.Control", "ReleaseName")
                self.assertEqual(expect_method_return(released, "b"), [True])
                self.start_service(backend, service_name, "replacement-owner", control_name=False)
                await asyncio.sleep(0.05)
                denied = await call(bus, service_name, "Identify")
                self.assertEqual(denied.message_type, MessageType.ERROR)
                self.assertEqual(denied.error_name, "org.freedesktop.DBus.Error.AccessDenied")
            finally:
                direct_bus.disconnect()
                bus.disconnect()

        run_async(exercise())

    def test_filter_body_rule_allows_only_exact_argument(self):
        backend = self.start_bus()
        self.start_service(backend)
        policy = {
            "client_calls": [
                {
                    "name": {"kind": "exact", "base": BACKEND},
                    "path": {"kind": "exact", "value": SERVICE_PATH},
                    "interface": SERVICE_INTERFACE,
                    "member": "ReadEntry",
                    "arguments": [{"index": 0, "signature": "s", "equals": "public-entry"}],
                }
            ]
        }
        marker = "private-entry-canary"
        logger = {
            "level": "trace",
            "format": "json",
            "categories": ["message"],
            "message_headers": ["interface"],
        }
        proxy, process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "filtered",
                self.artifact_dir / "filtered.sock",
                "backend",
                mode="filter",
                policy=policy,
                log=logger,
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                allowed = await call(bus, BACKEND, "ReadEntry", "s", ["public-entry"])
                self.assertEqual(expect_method_return(allowed, "s"), ["public-entry"])
                denied = await call(bus, BACKEND, "ReadEntry", "s", [marker])
                self.assertEqual(denied.message_type, MessageType.ERROR)
                self.assertTrue(denied.error_name)
                deadline = time.monotonic() + 2
                output = self.process_log(process)
                while '"event":"frame_forwarded"' not in output and time.monotonic() < deadline:
                    time.sleep(0.02)
                    output = self.process_log(process)
                records = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
                frame_records = [record for record in records if record.get("event") == "frame_forwarded"]
                self.assertTrue(frame_records, output)
                self.assertTrue(all(record["schema_version"] == 1 for record in records))
                self.assertTrue(all(record["category"] == "message" for record in records))
                self.assertTrue(
                    any(record.get("interface") == SERVICE_INTERFACE for record in frame_records)
                )
                self.assertTrue(all("path" not in record for record in frame_records))
                self.assertTrue(all("destination" not in record for record in frame_records))
                self.assertNotIn(marker, output)
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_unique_name_signal_reaches_only_its_target_session(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "unicast-signal",
                self.artifact_dir / "unicast.sock",
                "backend",
                mode="filter",
                policy={"talk": [{"kind": "exact", "base": BACKEND}]},
            ),
        )

        async def exercise():
            sender = await connect_bus(proxy)
            target = await connect_bus(proxy)
            sender_events = asyncio.Queue()
            target_events = asyncio.Queue()

            def receive(queue):
                def handler(message):
                    if message.message_type is MessageType.SIGNAL and message.member == "Changed":
                        queue.put_nowait(message.body[0])
                    return False

                return handler

            sender.add_message_handler(receive(sender_events))
            target.add_message_handler(receive(target_events))
            try:
                add_match = Message(
                    destination="org.freedesktop.DBus",
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                    member="AddMatch",
                    signature="s",
                    body=[
                        "type='signal',interface='org.example.Fixture',"
                        f"member='Changed',destination='{target.unique_name}'"
                    ],
                )
                expect_method_return(await timed_call(target, add_match))
                sent = await call(
                    sender,
                    BACKEND,
                    "EmitTo",
                    "ss",
                    [target.unique_name, "unicast-to-target"],
                )
                expect_method_return(sent)
                self.assertEqual(await asyncio.wait_for(target_events.get(), 2), "unicast-to-target")
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(sender_events.get(), 0.2)
            finally:
                sender.disconnect()
                target.disconnect()

        run_async(exercise())

    def test_peer_unique_name_call_signal_and_listener_boundaries(self):
        backend = self.start_bus("peer-backend")
        peer_policy = {
            "see": [
                {"kind": "exact", "base": "org.example.Target"},
                {"kind": "unique"},
            ],
            "own": [{"kind": "exact", "base": "org.example.Target"}],
            "inbound": {
                "peer": {
                    "method_calls": [
                        {
                            "sender": {"kind": "unique"},
                            "destination": {
                                "kind": "exact",
                                "base": "org.example.Target",
                            },
                            "path": {"kind": "exact", "value": "/org/example/Peer"},
                            "interface": "org.example.Peer1",
                            "member": "Launch",
                            "signature": "s",
                        }
                    ],
                    "unicast_signals": [
                        {
                            "sender": {
                                "kind": "exact",
                                "base": "org.example.Target",
                            },
                            "destination": {"kind": "unique"},
                            "path": {"kind": "exact", "value": "/org/example/Peer"},
                            "interface": "org.example.Peer1",
                            "member": "Callback",
                            "signature": "s",
                        }
                    ],
                }
            },
        }
        first_proxy, _first_process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "peer-first-listener",
                self.artifact_dir / "peer-first.sock",
                "backend",
                mode="filter",
                policy=peer_policy,
            ),
        )
        second_proxy, _second_process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "peer-second-listener",
                self.artifact_dir / "peer-second.sock",
                "backend",
                mode="filter",
                policy=peer_policy,
            ),
        )

        async def exercise():
            class Target(ServiceInterface):
                def __init__(self):
                    super().__init__("org.example.Peer1")

                @method()
                def Launch(self, value: "s") -> "s":
                    return f"launched:{value}"

            target = await connect_bus(first_proxy)
            caller = await connect_bus(first_proxy)
            other_listener = await connect_bus(second_proxy)
            outside = await connect_bus(backend)
            callbacks = asyncio.Queue()
            target_name = "org.example.Target"
            try:
                await target.request_name(target_name)
                target.export("/org/example/Peer", Target())
                caller.add_message_handler(
                    lambda message: callbacks.put_nowait(message.body[0])
                    if message.message_type is MessageType.SIGNAL
                    and message.interface == "org.example.Peer1"
                    and message.member == "Callback"
                    else False
                )
                expect_method_return(
                    await timed_call(
                        caller,
                        Message(
                            destination="org.freedesktop.DBus",
                            path="/org/freedesktop/DBus",
                            interface="org.freedesktop.DBus",
                            member="AddMatch",
                            signature="s",
                            body=[
                                "type='signal',interface='org.example.Peer1',"
                                f"member='Callback',destination='{caller.unique_name}'"
                            ],
                        ),
                    )
                )
                owner_reply = await timed_call(
                    caller,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="GetNameOwner",
                        signature="s",
                        body=[target_name],
                    ),
                )
                owner = expect_method_return(owner_reply, "s")[0]
                self.assertTrue(owner.startswith(":xdp_"))

                launched = await timed_call(
                    caller,
                    Message(
                        destination=owner,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Launch",
                        signature="s",
                        body=["package"],
                    ),
                )
                self.assertEqual(expect_method_return(launched, "s"), ["launched:package"])
                wrong_member = await timed_call(
                    caller,
                    Message(
                        destination=owner,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Shutdown",
                    ),
                )
                self.assertEqual(wrong_member.error_name, "org.freedesktop.DBus.Error.AccessDenied")
                wrong_signature = await timed_call(
                    caller,
                    Message(
                        destination=owner,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Launch",
                        signature="u",
                        body=[7],
                    ),
                )
                self.assertEqual(wrong_signature.error_name, "org.freedesktop.DBus.Error.AccessDenied")

                target.send(
                    Message(
                        destination=caller.unique_name,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Callback",
                        message_type=MessageType.SIGNAL,
                        signature="s",
                        body=["callback-value"],
                    )
                )
                self.assertEqual(await asyncio.wait_for(callbacks.get(), 2), "callback-value")

                cross_listener = await timed_call(
                    other_listener,
                    Message(
                        destination=target.unique_name,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Launch",
                        signature="s",
                        body=["outside-listener"],
                    ),
                )
                self.assertEqual(cross_listener.error_name, "org.freedesktop.DBus.Error.AccessDenied")
                external_call = await timed_call(
                    outside,
                    Message(
                        destination=target.unique_name,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Launch",
                        signature="s",
                        body=["outside-proxy"],
                    ),
                )
                self.assertEqual(external_call.error_name, "org.freedesktop.DBus.Error.AccessDenied")

                await target.release_name(target_name)
                await outside.request_name(target_name)
                transferred_owner = await timed_call(
                    caller,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="GetNameOwner",
                        signature="s",
                        body=[target_name],
                    ),
                )
                self.assertNotEqual(expect_method_return(transferred_owner, "s")[0], owner)
                transferred_call = await timed_call(
                    caller,
                    Message(
                        destination=target_name,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Launch",
                        signature="s",
                        body=["after-transfer"],
                    ),
                )
                self.assertEqual(transferred_call.error_name, "org.freedesktop.DBus.Error.AccessDenied")

                target.disconnect()
                deadline = time.monotonic() + 2
                still_owned = True
                while time.monotonic() < deadline:
                    has_owner = await timed_call(
                        caller,
                        Message(
                            destination="org.freedesktop.DBus",
                            path="/org/freedesktop/DBus",
                            interface="org.freedesktop.DBus",
                            member="NameHasOwner",
                            signature="s",
                            body=[owner],
                        ),
                    )
                    still_owned = expect_method_return(has_owner, "b")[0]
                    if not still_owned:
                        break
                    await asyncio.sleep(0.05)
                self.assertFalse(still_owned)
                disconnected_call = await timed_call(
                    caller,
                    Message(
                        destination=owner,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Launch",
                        signature="s",
                        body=["after-disconnect"],
                    ),
                )
                self.assertEqual(disconnected_call.message_type, MessageType.ERROR)
            finally:
                target.disconnect()
                caller.disconnect()
                other_listener.disconnect()
                outside.disconnect()

        run_async(exercise())

    def test_multi_backend_peer_alias_uses_mapped_virtual_unique_name(self):
        backend_a = self.start_bus("peer-multi-a")
        backend_b = self.start_bus("peer-multi-b")
        visible_name = "org.public.Target"
        source_name = "org.internal.Target"
        decoy_name = "org.example.Decoy"
        policy = {
            "see": [
                {"kind": "exact", "base": visible_name},
                {"kind": "exact", "base": decoy_name},
                {"kind": "unique"},
            ],
            "own": [
                {"kind": "exact", "base": source_name},
                {"kind": "exact", "base": decoy_name},
            ],
            "inbound": {
                "peer": {
                    "method_calls": [
                        {
                            "sender": {"kind": "unique"},
                            "destination": {"kind": "exact", "base": visible_name},
                            "path": {"kind": "exact", "value": "/org/example/Peer"},
                            "interface": "org.example.Peer1",
                            "member": "Launch",
                            "signature": "s",
                        }
                    ]
                }
            },
        }
        proxy, _process = self.start_proxy(
            [
                {"name": "a", "address": backend_a},
                {"name": "b", "address": backend_b},
            ],
            {
                "name": "peer-multi",
                "listener": {"kind": "path", "path": str(self.artifact_dir / "peer-multi.sock")},
                "mode": "filter",
                "default_backend": "a",
                "routes": [
                    {"name": {"kind": "exact", "base": source_name}, "backend": "b"},
                    {"name": {"kind": "exact", "base": decoy_name}, "backend": "a"},
                ],
                "aliases": [
                    {"backend": "b", "source": source_name, "visible": visible_name}
                ],
                "policy": policy,
            },
        )

        async def exercise():
            class Target(ServiceInterface):
                def __init__(self):
                    super().__init__("org.example.Peer1")

                @method()
                def Launch(self, value: "s") -> "s":
                    return f"launched:{value}"

            target = await connect_bus(proxy)
            caller = await connect_bus(proxy)
            try:
                await target.request_name(source_name)
                await target.request_name(decoy_name)
                target.export("/org/example/Peer", Target())
                owner_reply = await timed_call(
                    caller,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="GetNameOwner",
                        signature="s",
                        body=[visible_name],
                    ),
                )
                owner = expect_method_return(owner_reply, "s")[0]
                self.assertTrue(owner.startswith(":"))
                self.assertNotEqual(owner, target.unique_name)

                allowed = await timed_call(
                    caller,
                    Message(
                        destination=owner,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Launch",
                        signature="s",
                        body=["via-alias"],
                    ),
                )
                self.assertEqual(expect_method_return(allowed, "s"), ["launched:via-alias"])

                decoy_reply = await timed_call(
                    caller,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="GetNameOwner",
                        signature="s",
                        body=[decoy_name],
                    ),
                )
                decoy_owner = expect_method_return(decoy_reply, "s")[0]
                denied = await timed_call(
                    caller,
                    Message(
                        destination=decoy_owner,
                        path="/org/example/Peer",
                        interface="org.example.Peer1",
                        member="Launch",
                        signature="s",
                        body=["wrong-backend"],
                    ),
                )
                self.assertEqual(denied.error_name, "org.freedesktop.DBus.Error.AccessDenied")
            finally:
                target.disconnect()
                caller.disconnect()

        run_async(exercise())

    def test_filter_management_hides_unseen_names(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "filter-management",
                self.artifact_dir / "management.sock",
                "backend",
                mode="filter",
                policy={},
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                has_owner = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="NameHasOwner",
                        signature="s",
                        body=[BACKEND],
                    )
                )
                self.assertEqual(expect_method_return(has_owner, "b"), [False])
                listing = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="ListNames",
                    )
                )
                names = expect_method_return(listing, "as")[0]
                self.assertNotIn(BACKEND, names)
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_call_rule_union_and_see_talk_own_levels_are_scoped(self):
        backend = self.start_bus()
        self.start_service(backend)
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "policy-levels",
                self.artifact_dir / "policy-levels.sock",
                "backend",
                mode="filter",
                policy={
                    "see": [{"kind": "exact", "base": BACKEND}],
                    "talk": [{"kind": "exact", "base": CONTROL}],
                    "own": [{"kind": "exact", "base": "org.example.ClientOwned"}],
                    "client_calls": [
                        {
                            "name": {"kind": "exact", "base": BACKEND},
                            "path": {"kind": "exact", "value": SERVICE_PATH},
                            "interface": SERVICE_INTERFACE,
                            "member": "Identify",
                        },
                        {
                            "name": {"kind": "exact", "base": BACKEND},
                            "path": {"kind": "exact", "value": SERVICE_PATH},
                            "interface": SERVICE_INTERFACE,
                            "member": "ReadEntry",
                            "arguments": [
                                {"index": 0, "signature": "s", "equals": "rule-union"}
                            ],
                        },
                    ],
                },
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                has_owner = await call(
                    bus,
                    "org.freedesktop.DBus",
                    "NameHasOwner",
                    "s",
                    [BACKEND],
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                )
                self.assertEqual(expect_method_return(has_owner, "b"), [True])

                identify = await call(bus, BACKEND, "Identify")
                self.assertEqual(expect_method_return(identify, "s"), ["backend"])
                entry = await call(bus, BACKEND, "ReadEntry", "s", ["rule-union"])
                self.assertEqual(expect_method_return(entry, "s"), ["rule-union"])

                denied_body = await call(bus, BACKEND, "ReadEntry", "s", ["not-in-rule"])
                self.assertEqual(denied_body.message_type, MessageType.ERROR)
                denied_header = await call(
                    bus,
                    BACKEND,
                    "ReadEntry",
                    "s",
                    ["rule-union"],
                    path="/org/example/OtherObject",
                )
                self.assertEqual(denied_header.message_type, MessageType.ERROR)

                talk = await call(bus, CONTROL, "Identify")
                self.assertEqual(expect_method_return(talk, "s"), ["backend"])

                request_name = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="RequestName",
                        signature="su",
                        body=["org.example.ClientOwned", 0],
                    ),
                )
                self.assertEqual(expect_method_return(request_name, "u"), [1])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_alias_management_uses_visible_name_for_owner_changes(self):
        backend_a = self.start_bus("alias-default")
        backend_b = self.start_bus("alias-source")
        self.start_service(backend_a, "org.example.Default", "default")
        self.start_service(backend_b, "org.example.Source", "aliased")
        alias = "org.example.VisibleAlias"
        proxy, _process = self.start_proxy(
            [
                {"name": "a", "address": backend_a},
                {"name": "b", "address": backend_b},
            ],
            {
                "name": "alias-owner",
                "listener": {"kind": "path", "path": str(self.artifact_dir / "alias-owner.sock")},
                "mode": "filter",
                "default_backend": "a",
                "routes": [
                    {"name": {"kind": "exact", "base": "org.example.Source"}, "backend": "b"},
                    {"name": {"kind": "exact", "base": CONTROL}, "backend": "b"},
                ],
                "aliases": [
                    {"backend": "b", "source": "org.example.Source", "visible": alias}
                ],
                "policy": {
                    "talk": [
                        {"kind": "exact", "base": alias},
                        {"kind": "exact", "base": CONTROL},
                        {"kind": "exact", "base": "org.freedesktop.DBus"},
                    ],
                    "backend_broadcast_signals": [
                        {
                            "name": {"kind": "exact", "base": "org.freedesktop.DBus"},
                            "path": {"kind": "exact", "value": "/org/freedesktop/DBus"},
                            "interface": "org.freedesktop.DBus",
                            "member": "NameOwnerChanged",
                        }
                    ],
                },
            },
        )

        async def exercise():
            bus = await connect_bus(proxy)
            changes = asyncio.Queue()

            def receive(message):
                if (
                    message.message_type is MessageType.SIGNAL
                    and message.interface == "org.freedesktop.DBus"
                    and message.member == "NameOwnerChanged"
                ):
                    changes.put_nowait(message.body)
                return False

            bus.add_message_handler(receive)
            try:
                rule = (
                    "type='signal',interface='org.freedesktop.DBus',"
                    f"member='NameOwnerChanged',arg0='{alias}'"
                )
                expect_method_return(
                    await timed_call(
                        bus,
                        Message(
                            destination="org.freedesktop.DBus",
                            path="/org/freedesktop/DBus",
                            interface="org.freedesktop.DBus",
                            member="AddMatch",
                            signature="s",
                            body=[rule],
                        ),
                    )
                )

                owner_reply = await call(
                    bus,
                    "org.freedesktop.DBus",
                    "GetNameOwner",
                    "s",
                    [alias],
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                )
                owner = expect_method_return(owner_reply, "s")[0]
                self.assertTrue(owner.startswith(":"))

                source_owner = await call(
                    bus,
                    "org.freedesktop.DBus",
                    "NameHasOwner",
                    "s",
                    ["org.example.Source"],
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                )
                self.assertEqual(expect_method_return(source_owner, "b"), [False])

                expect_method_return(await call(bus, CONTROL, "ReleaseName"))
                change = await asyncio.wait_for(changes.get(), 2)
                self.assertEqual(change, [alias, owner, ""])
                visible_owner = await call(
                    bus,
                    "org.freedesktop.DBus",
                    "NameHasOwner",
                    "s",
                    [alias],
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                )
                self.assertEqual(expect_method_return(visible_owner, "b"), [False])

                expect_method_return(await call(bus, CONTROL, "RequestName"))
                acquired = await asyncio.wait_for(changes.get(), 2)
                self.assertEqual(acquired[0], alias)
                self.assertEqual(acquired[1], "")
                self.assertTrue(acquired[2].startswith(":"))
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_service_owner_release_and_reacquire_updates_bus_view(self):
        backend = self.start_bus()
        self.start_service(backend)
        policy = {
            "talk": [
                {"kind": "exact", "base": BACKEND},
                {"kind": "exact", "base": CONTROL},
            ]
        }
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "owner-view",
                self.artifact_dir / "owner.sock",
                "backend",
                mode="filter",
                policy=policy,
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)

            async def query_owner():
                return await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="NameHasOwner",
                        signature="s",
                        body=[BACKEND],
                    )
                )

            try:
                self.assertEqual(expect_method_return(await query_owner(), "b"), [True])
                dropped = await call(bus, BACKEND, "ReleaseName")
                expect_method_return(dropped, "b")
                deadline = asyncio.get_running_loop().time() + 2
                while expect_method_return(await query_owner(), "b") != [False]:
                    if asyncio.get_running_loop().time() > deadline:
                        self.fail("proxy did not observe NameOwnerChanged release")
                    await asyncio.sleep(0.02)
                acquired = await call(bus, CONTROL, "RequestName")
                expect_method_return(acquired, "b")
                self.assertEqual(expect_method_return(await query_owner(), "b"), [True])
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_two_backend_route_and_alias_present_virtual_name(self):
        backend_a = self.start_bus("backend-a")
        backend_b = self.start_bus("backend-b")
        self.start_service(backend_a, "org.example.Default", "backend-a")
        self.start_service(backend_b, "org.example.Source", "backend-b")
        proxy_config = {
            "name": "routed",
            "listener": {"kind": "path", "path": str(self.artifact_dir / "routed.sock")},
            "mode": "filter",
            "default_backend": "a",
            "routes": [
                {"name": {"kind": "exact", "base": "org.example.Source"}, "backend": "b"}
            ],
            "aliases": [
                {"backend": "b", "source": "org.example.Source", "visible": "org.example.Alias"}
            ],
            "policy": {
                "talk": [
                    {"kind": "exact", "base": "org.example.Default"},
                    {"kind": "exact", "base": "org.example.Alias"},
                ]
            },
        }
        proxy, _process = self.start_proxy(
            [
                {"name": "a", "address": backend_a},
                {"name": "b", "address": backend_b},
            ],
            proxy_config,
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                default_reply = await call(bus, "org.example.Default", "Identify")
                alias_reply = await call(bus, "org.example.Alias", "Identify")
                self.assertEqual(expect_method_return(default_reply, "s"), ["backend-a"])
                self.assertEqual(expect_method_return(alias_reply, "s"), ["backend-b"])
                listing = await timed_call(
                    bus,
                    Message(
                        destination="org.freedesktop.DBus",
                        path="/org/freedesktop/DBus",
                        interface="org.freedesktop.DBus",
                        member="ListNames",
                    )
                )
                names = expect_method_return(listing, "as")[0]
                self.assertIn("org.example.Alias", names)
                self.assertNotIn("org.example.Source", names)
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_route_precedence_deny_and_missing_default_config_fail_closed(self):
        backend_a = self.start_bus("route-a")
        backend_b = self.start_bus("route-b")
        self.start_service(backend_a, "org.example.Worker-42-1", "exact-route")
        self.start_service(backend_a, "org.example.Namespace", "namespace-route")
        self.start_service(backend_a, "org.example.Routed", "explicit-route")
        self.start_service(backend_b, "org.example.Worker-43-1", "pid-route")
        self.start_service(backend_b, "org.other.Default", "default-route")

        proxy_config = {
            "name": "route-precedence",
            "listener": {
                "kind": "path",
                "path": str(self.artifact_dir / "route-precedence.sock"),
            },
            "mode": "filter",
            "default_backend": "b",
            "routes": [
                {"name": {"kind": "namespace", "base": "org.example"}, "backend": "a"},
                {"name": {"kind": "pid_id", "base": "org.example.Worker"}, "backend": "b"},
                {"name": {"kind": "exact", "base": "org.example.Worker-42-1"}, "backend": "a"},
            ],
            "deny": [{"kind": "exact", "base": "org.example.Blocked"}],
            "policy": {
                "talk": [
                    {"kind": "namespace", "base": "org.example"},
                    {"kind": "exact", "base": "org.other.Default"},
                ]
            },
        }
        precedence_proxy, _process = self.start_proxy(
            [
                {"name": "a", "address": backend_a},
                {"name": "b", "address": backend_b},
            ],
            proxy_config,
        )

        no_default_config = {
            "name": "no-default-route",
            "listener": {
                "kind": "path",
                "path": str(self.artifact_dir / "no-default-route.sock"),
            },
            "mode": "filter",
            "routes": [
                {"name": {"kind": "exact", "base": "org.example.Routed"}, "backend": "a"}
            ],
            "policy": {"talk": [{"kind": "namespace", "base": "org.example"}]},
        }
        no_default_path = self.write_config(
            [
                {"name": "a", "address": backend_a},
                {"name": "b", "address": backend_b},
            ],
            no_default_config,
        )
        no_default_process = self.launch(
            "proxy-no-default-route",
            [str(proxy_binary()), f"--config={no_default_path}"],
        )
        no_default_process.wait(timeout=3)
        self.assertEqual(no_default_process.returncode, 2)
        self.assertIn("requires a default_backend", self.process_log(no_default_process))
        self.assertFalse(os.path.exists(no_default_config["listener"]["path"]))

        async def exercise():
            bus = await connect_bus(precedence_proxy)
            try:
                expected = {
                    "org.example.Worker-42-1": "exact-route",
                    "org.example.Worker-43-1": "pid-route",
                    "org.example.Namespace": "namespace-route",
                    "org.other.Default": "default-route",
                }
                for destination, label in expected.items():
                    reply = await call(bus, destination, "Identify")
                    self.assertEqual(expect_method_return(reply, "s"), [label], destination)

                denied = await call(bus, "org.example.Blocked", "Identify")
                self.assertEqual(denied.message_type, MessageType.ERROR)
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_owner_monitor_subscription_count_stays_one_per_backend_address(self):
        backend_a = self.start_bus("owner-count-a")
        backend_b = self.start_bus("owner-count-b")
        self.start_service(backend_a, "org.example.OwnerA", "owner-a")
        self.start_service(backend_b, "org.example.OwnerB", "owner-b")
        observed_a, _observer_a = self.start_owner_observer(
            backend_a,
            self.artifact_dir / "owner-observer-a.sock",
            self.artifact_dir / "owner-observer-a.log",
            "owner-observer-a",
        )
        observed_b, _observer_b = self.start_owner_observer(
            backend_b,
            self.artifact_dir / "owner-observer-b.sock",
            self.artifact_dir / "owner-observer-b.log",
            "owner-observer-b",
        )
        proxy, _process = self.start_proxy(
            [
                {"name": "a", "address": observed_a},
                {"name": "b", "address": observed_b},
            ],
            {
                "name": "shared-owner-monitor",
                "listener": {
                    "kind": "path",
                    "path": str(self.artifact_dir / "shared-owner-monitor.sock"),
                },
                "mode": "filter",
                "default_backend": "a",
                "routes": [
                    {"name": {"kind": "exact", "base": "org.example.OwnerB"}, "backend": "b"}
                ],
                "policy": {
                    "talk": [
                        {"kind": "exact", "base": "org.example.OwnerA"},
                        {"kind": "exact", "base": "org.example.OwnerB"},
                    ]
                },
            },
        )

        async def exercise():
            sessions = []
            try:
                for index in range(4):
                    client = await connect_bus(proxy)
                    sessions.append(client)
                    destination = "org.example.OwnerA" if index % 2 == 0 else "org.example.OwnerB"
                    expected = "owner-a" if index % 2 == 0 else "owner-b"
                    reply = await call(client, destination, "Identify")
                    self.assertEqual(expect_method_return(reply, "s"), [expected])
            finally:
                for client in sessions:
                    client.disconnect()

        run_async(exercise())
        for output_path in (
            self.artifact_dir / "owner-observer-a.log",
            self.artifact_dir / "owner-observer-b.log",
        ):
            deadline = time.monotonic() + 2
            count = 0
            while time.monotonic() < deadline:
                count = output_path.read_text().count("owner-match") if output_path.exists() else 0
                if count:
                    break
                time.sleep(0.02)
            self.assertEqual(count, 1, f"expected one shared owner match in {output_path.name}")

    def test_two_proxy_chain_correlates_concurrent_delayed_replies(self):
        backend = self.start_bus()
        self.start_service(backend)
        logging = {
            "level": "trace",
            "format": "text",
            "categories": [
                "lifecycle",
                "connection",
                "authentication",
                "backend",
                "routing",
                "policy",
                "dynamic_policy",
                "protocol",
                "resource",
                "message",
                "logging",
            ],
        }
        first, _first_process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "first",
                self.artifact_dir / "first.sock",
                "backend",
                mode="opaque",
                log=logging,
            ),
        )
        raw = RawClient(self.artifact_dir / "first.sock")
        self.addCleanup(raw.close)
        raw.authenticate(os.getuid())
        hello_destination, hello_name = raw.call_hello()
        self.assertEqual(
            hello_destination,
            hello_name,
            f"Hello body {hello_name!r} and reply destination {hello_destination!r} differ",
        )
        raw.close()
        second, _second_process = self.start_proxy(
            [{"name": "first", "address": first}],
            self.basic_proxy(
                "second",
                self.artifact_dir / "second.sock",
                "first",
                mode="filter",
                policy={"talk": [{"kind": "exact", "base": BACKEND}]},
                log=logging,
            ),
        )

        async def exercise():
            bus = await connect_bus(second)
            try:
                async def request(value, delay):
                    reply = await call(bus, BACKEND, "Delayed", "su", [value, delay])
                    return expect_method_return(reply, "s")[0]

                replies = await asyncio.gather(
                    request("fast", 10),
                    request("slow", 80),
                    request("middle", 40),
                )
                self.assertEqual(replies, ["fast", "slow", "middle"])
            finally:
                bus.disconnect()

        run_async(exercise())


if __name__ == "__main__":
    import unittest

    unittest.main()
