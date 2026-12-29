import os
import select

from dbus_next import Message, MessageType

from support import E2ECase, REPO_ROOT, call, connect_bus, expect_method_return, run_async


BACKEND = "org.example.Service"
PATH = "/org/example/Fixture"
INTERFACE = "org.example.Fixture"


class DynamicPolicyTests(E2ECase):
    def start_dynamic_policy(self, socket_path):
        ready_read, ready_write = os.pipe()
        process = self.launch(
            "dynamic-policy",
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
        return process

    def test_dynamic_policy_allow_deny_synthetic_and_correlation_failure(self):
        backend = self.start_bus()
        self.start_service(backend)
        dynamic_path = self.artifact_dir / "dynamic-policy.sock"
        self.start_dynamic_policy(dynamic_path)

        def call_rule(member, synthetic=False):
            rule = {
                "name": {"kind": "exact", "base": BACKEND},
                "path": {"kind": "exact", "value": PATH},
                "interface": INTERFACE,
                "member": member,
                "arguments": [{"index": 0, "signature": "s", "equals": "authorized"}],
            }
            if synthetic:
                rule["return_signature"] = "s"
            return rule

        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "dynamic-policy",
                self.artifact_dir / "dynamic-policy-proxy.sock",
                "backend",
                mode="filter",
                policy={
                    "client_calls": [
                        call_rule("DynamicAllow"),
                        call_rule("DynamicDeny"),
                        call_rule("DynamicSynthetic", synthetic=True),
                        call_rule("DynamicMismatch"),
                        call_rule("DynamicSerialMismatch"),
                        call_rule("DynamicDestinationMismatch"),
                        call_rule("DynamicTimeout"),
                        call_rule("DynamicTrailing"),
                        call_rule("DynamicFd"),
                        call_rule("DynamicClosed"),
                        call_rule("DynamicBadSignature", synthetic=True),
                    ]
                },
                dynamic_policy={
                    "socket_path": str(dynamic_path),
                    "timeout_ms": 200,
                    "allowed_uid": os.getuid(),
                    "max_frame_bytes": 4096,
                },
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                allowed = await call(bus, BACKEND, "DynamicAllow", "s", ["authorized"])
                self.assertEqual(
                    expect_method_return(allowed, "s"), ["dynamic-allow:authorized"]
                )

                for member in (
                    "DynamicDeny",
                    "DynamicMismatch",
                    "DynamicSerialMismatch",
                    "DynamicDestinationMismatch",
                    "DynamicTrailing",
                    "DynamicFd",
                    "DynamicClosed",
                    "DynamicBadSignature",
                ):
                    denied = await call(bus, BACKEND, member, "s", ["authorized"])
                    self.assertEqual(denied.message_type, MessageType.ERROR, member)
                    self.assertEqual(
                        denied.error_name,
                        "org.freedesktop.DBus.Error.AccessDenied",
                        member,
                    )

                synthetic = await call(
                    bus, BACKEND, "DynamicSynthetic", "s", ["authorized"]
                )
                self.assertEqual(
                    expect_method_return(synthetic, "s"), ["synthetic-from-policy"]
                )

                timeout = await call(bus, BACKEND, "DynamicTimeout", "s", ["authorized"])
                self.assertEqual(timeout.message_type, MessageType.ERROR)
                self.assertEqual(timeout.error_name, "org.freedesktop.DBus.Error.AccessDenied")
            finally:
                bus.disconnect()

        run_async(exercise())

    def test_dynamic_policy_rejects_control_service_with_wrong_uid(self):
        backend = self.start_bus()
        self.start_service(backend)
        dynamic_path = self.artifact_dir / "wrong-uid-policy.sock"
        self.start_dynamic_policy(dynamic_path)
        call_rule = {
            "name": {"kind": "exact", "base": BACKEND},
            "path": {"kind": "exact", "value": PATH},
            "interface": INTERFACE,
            "member": "DynamicAllow",
            "arguments": [{"index": 0, "signature": "s", "equals": "authorized"}],
        }
        proxy, _process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy(
                "wrong-uid-policy",
                self.artifact_dir / "wrong-uid-policy-proxy.sock",
                "backend",
                mode="filter",
                policy={"client_calls": [call_rule]},
                dynamic_policy={
                    "socket_path": str(dynamic_path),
                    "timeout_ms": 200,
                    "allowed_uid": (os.getuid() + 1) % (2**32),
                    "max_frame_bytes": 4096,
                },
            ),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                refused = await call(bus, BACKEND, "DynamicAllow", "s", ["authorized"])
                self.assertEqual(refused.message_type, MessageType.ERROR)
                self.assertEqual(
                    refused.error_name,
                    "org.freedesktop.DBus.Error.AccessDenied",
                )
            finally:
                bus.disconnect()

        run_async(exercise())
