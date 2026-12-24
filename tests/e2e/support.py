import asyncio
import json
import os
import select
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from dbus_next import Message
from dbus_next.aio import MessageBus


REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).with_name("bus_fixture.py")
TIMEOUT_SECONDS = 8


def run_async(awaitable):
    return asyncio.run(awaitable)


def address_for(path):
    return f"unix:path={path}"


def proxy_binary():
    configured = os.environ.get("XDP_BINARY")
    if configured:
        return Path(configured).resolve()
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", REPO_ROOT / "target"))
    return target_dir / "debug" / "xdg-dbus-proxy"


class E2ECase(unittest.TestCase):
    def run(self, result=None):
        artifact_root = Path(os.environ.get("XDP_E2E_ARTIFACT_ROOT", "/tmp"))
        artifact_root.mkdir(parents=True, exist_ok=True)
        self.artifact_dir = Path(
            tempfile.mkdtemp(prefix="xdg-dbus-proxy-e2e-", dir=artifact_root)
        )
        result = result or self.defaultTestResult()
        failures_before = len(result.failures) + len(result.errors)
        super().run(result)
        failures_after = len(result.failures) + len(result.errors)
        if failures_after > failures_before:
            print(f"\nE2E diagnostics: {self.artifact_dir}")
        else:
            shutil.rmtree(self.artifact_dir, ignore_errors=True)
        return result

    def setUp(self):
        self.processes = []
        self.stage = "setup"
        self.addCleanup(self.stop_processes)

    @property
    def stage(self):
        return getattr(self, "_stage", "setup")

    @stage.setter
    def stage(self, value):
        self._stage = value
        artifact_dir = getattr(self, "artifact_dir", None)
        if artifact_dir is not None:
            (artifact_dir / "stage.txt").write_text(value + "\n")

    def stop_processes(self):
        for process, _log in reversed(self.processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)

    def launch(self, name, arguments, pass_fds=()):
        log_path = self.artifact_dir / f"{name}.log"
        with log_path.open("wb") as log_file:
            process = subprocess.Popen(
                arguments,
                cwd=REPO_ROOT,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                pass_fds=pass_fds,
                start_new_session=True,
            )
        self.processes.append((process, log_path))
        return process

    def process_log(self, process):
        for candidate, path in self.processes:
            if candidate is process:
                try:
                    return path.read_text(errors="replace")
                except OSError:
                    return ""
        return ""

    def wait_for_socket(self, path, process, description):
        deadline = time.monotonic() + TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.fail(
                    f"{description} exited with {process.returncode}:\n"
                    f"{self.process_log(process)}"
                )
            if Path(path).is_socket():
                return
            time.sleep(0.02)
        self.fail(f"timed out waiting for {description} socket {path}")

    def start_bus(self, name="backend", service_dir=None):
        self.stage = f"start-{name}-bus"
        bus_path = self.artifact_dir / f"{name}.sock"
        config_path = self.artifact_dir / f"{name}-bus.conf"
        service_directory = f"<servicedir>{service_dir}</servicedir>" if service_dir else ""
        config_path.write_text(
            "<busconfig>"
            "<type>session</type>"
            f"<listen>{address_for(bus_path)}</listen>"
            f"{service_directory}"
            "<auth>EXTERNAL</auth>"
            "<policy context='default'>"
            "<allow send_destination='*' eavesdrop='true'/>"
            "<allow eavesdrop='true'/>"
            "<allow own='*'/>"
            "</policy>"
            "</busconfig>"
        )
        process = self.launch(
            name,
            [
                "dbus-daemon",
                f"--config-file={config_path}",
                "--nofork",
                "--nopidfile",
            ],
        )
        self.wait_for_socket(bus_path, process, name)
        return address_for(bus_path)

    def start_service(
        self,
        address,
        name="org.example.Service",
        label="backend",
        control_name=True,
        pid_id=False,
        item_id="1",
        additional_names=(),
    ):
        self.stage = f"start-{name}-service"
        ready_read, ready_write = os.pipe()
        arguments = [
            os.environ.get("PYTHON", "python3"),
            str(FIXTURE),
            address,
            name,
            label,
            "--ready-fd",
            str(ready_write),
        ]
        if not control_name:
            arguments.append("--no-control-name")
        if pid_id:
            arguments.extend(["--pid-id", "--item-id", item_id])
        for additional_name in additional_names:
            arguments.extend(["--additional-name", additional_name])
        process = self.launch(
            f"service-{name.replace('.', '-')}",
            arguments,
            pass_fds=(ready_write,),
        )
        os.close(ready_write)
        ready = select.select([ready_read], [], [], TIMEOUT_SECONDS)[0]
        payload = os.read(ready_read, 1) if ready else b""
        os.close(ready_read)
        if payload != b"x":
            self.fail(
                f"service readiness failed: {self.process_log(process)}"
            )
        return process

    def write_config(self, backends, proxy, limits=None):
        config_path = self.artifact_dir / f"config-{proxy['name']}.json"
        config = {"version": 1, "backends": backends, "proxies": [proxy]}
        if limits:
            config["limits"] = limits
        config_path.write_text(json.dumps(config, indent=2))
        return config_path

    def start_proxy(self, backends, proxy, limits=None):
        self.stage = f"start-{proxy['name']}-proxy"
        proxy.setdefault(
            "log",
            {
                "level": "debug",
                "format": "text",
                "categories": ["lifecycle", "connection", "authentication", "backend", "routing", "policy", "dynamic_policy", "protocol", "resource", "message", "logging"],
            },
        )
        config_path = self.write_config(backends, proxy, limits)
        if not proxy_binary().is_file():
            self.fail(f"proxy binary not found at {proxy_binary()}")
        process = self.launch(
            f"proxy-{proxy['name']}",
            [str(proxy_binary()), f"--config={config_path}"],
        )
        listener = proxy["listener"]["path"]
        self.wait_for_socket(listener, process, proxy["name"])
        if "lifecycle" not in proxy["log"]["categories"]:
            return address_for(listener), process
        deadline = time.monotonic() + TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.fail(
                    f"{proxy['name']} exited with {process.returncode}:\n"
                    f"{self.process_log(process)}"
                )
            process_output = self.process_log(process)
            if (
                "event=listener_ready" in process_output
                or '"event":"listener_ready"' in process_output
            ):
                return address_for(listener), process
            time.sleep(0.02)
        self.fail(
            f"timed out waiting for {proxy['name']} readiness:\n"
            f"{self.process_log(process)}"
        )
        return address_for(listener), process

    def basic_proxy(self, name, listener, backend, mode="opaque", policy=None, **options):
        proxy = {
            "name": name,
            "listener": {"kind": "path", "path": str(listener)},
            "mode": mode,
            "default_backend": backend,
        }
        if policy is not None:
            proxy["policy"] = policy
        proxy.update(options)
        return proxy


async def connect_bus(address, negotiate_unix_fd=False):
    return await asyncio.wait_for(
        MessageBus(
            bus_address=address,
            negotiate_unix_fd=negotiate_unix_fd,
        ).connect(),
        TIMEOUT_SECONDS,
    )


def call_message(destination, member, signature="", body=None, path="/org/example/Fixture", interface="org.example.Fixture"):
    return Message(
        destination=destination,
        path=path,
        interface=interface,
        member=member,
        signature=signature,
        body=body or [],
    )


async def call(bus, destination, member, signature="", body=None, path="/org/example/Fixture", interface="org.example.Fixture"):
    return await timed_call(
        bus,
        call_message(destination, member, signature, body, path, interface),
    )


async def timed_call(bus, message):
    return await asyncio.wait_for(bus.call(message), TIMEOUT_SECONDS)


def expect_method_return(reply, signature=None):
    if reply is None:
        raise AssertionError("method call timed out")
    if reply.message_type.name != "METHOD_RETURN":
        raise AssertionError(
            f"expected method return, got {reply.message_type}: "
            f"{reply.error_name} {reply.body}"
        )
    if signature is not None and reply.signature != signature:
        raise AssertionError(f"expected signature {signature!r}, got {reply.signature!r}")
    return reply.body

