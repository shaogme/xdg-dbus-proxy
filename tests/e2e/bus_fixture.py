#!/usr/bin/env python3

import argparse
import asyncio
import os

from dbus_next import Message, MessageType
from dbus_next.constants import MessageFlag
from dbus_next.aio import MessageBus
from dbus_next.service import ServiceInterface, method, signal


SERVICE_PATH = "/org/example/Fixture"
SERVICE_INTERFACE = "org.example.Fixture"
CONTROL_NAME = "org.example.Control"


class Fixture(ServiceInterface):
    def __init__(self, bus, name, label):
        super().__init__(SERVICE_INTERFACE)
        self.bus = bus
        self.service_name = name
        self.label = label

    @method()
    def Identify(self) -> "s":
        return self.label

    @method()
    def EventGroup(self, value: "s") -> "s":
        return value

    @method()
    def Echo(self, value: "s") -> "s":
        return value

    @method()
    async def Delayed(self, value: "s", delay_ms: "u") -> "s":
        await asyncio.sleep(delay_ms / 1000)
        return value

    @method()
    def ReadEntry(self, value: "s") -> "s":
        return value

    @method()
    def DynamicAllow(self, value: "s") -> "s":
        return f"dynamic-allow:{value}"

    @method()
    def DynamicDeny(self, value: "s") -> "s":
        return f"unexpected-dynamic-forward:{value}"

    @method()
    def DynamicSynthetic(self, value: "s") -> "s":
        return f"unexpected-dynamic-forward:{value}"

    @method()
    def DynamicMismatch(self, value: "s") -> "s":
        return f"unexpected-dynamic-forward:{value}"

    @method()
    def TriggerCallback(self, destination: "s") -> "":
        self.bus.send(
            Message(
                destination=destination,
                path="/org/example/Client",
                interface="org.example.Client",
                member="Quit",
                message_type=MessageType.METHOD_CALL,
                flags=MessageFlag.NO_REPLY_EXPECTED,
            )
        )

    @method()
    def ReadFd(self, descriptor: "h") -> "s":
        os.lseek(descriptor, 0, os.SEEK_SET)
        return os.read(descriptor, 4096).decode()

    @method()
    def Emit(self, value: "s") -> "":
        self.bus.send(
            Message(
                path=SERVICE_PATH,
                interface=SERVICE_INTERFACE,
                member="Changed",
                message_type=MessageType.SIGNAL,
                signature="s",
                body=[value],
            )
        )

    @method()
    def EmitNamed(self, member: "s", value: "s") -> "":
        self.bus.send(
            Message(
                path=SERVICE_PATH,
                interface=SERVICE_INTERFACE,
                member=member,
                message_type=MessageType.SIGNAL,
                signature="s",
                body=[value],
            )
        )

    @method()
    def EmitTo(self, destination: "s", value: "s") -> "":
        self.bus.send(
            Message(
                destination=destination,
                path=SERVICE_PATH,
                interface=SERVICE_INTERFACE,
                member="Changed",
                message_type=MessageType.SIGNAL,
                signature="s",
                body=[value],
            )
        )

    @method()
    async def ReleaseName(self) -> "b":
        await self.bus.release_name(self.service_name)
        return True

    @method()
    async def RequestName(self) -> "b":
        await self.bus.request_name(self.service_name)
        return True

    @signal()
    def Changed(self, value: "s") -> "s":
        return value


async def serve(address, name, label, ready_fd, control_name, pid_id, item_id, additional_names):
    if pid_id:
        name = f"{name}-{os.getpid()}-{item_id}"
    bus = await MessageBus(bus_address=address, negotiate_unix_fd=True).connect()
    await bus.request_name(name)
    for additional_name in additional_names:
        if pid_id:
            additional_name = f"{additional_name}-{os.getpid()}-{item_id}"
        await bus.request_name(additional_name)
    if control_name:
        await bus.request_name(CONTROL_NAME)
    bus.export(SERVICE_PATH, Fixture(bus, name, label))
    os.write(ready_fd, b"x")
    os.close(ready_fd)
    await bus.wait_for_disconnect()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("address")
    parser.add_argument("name")
    parser.add_argument("label")
    parser.add_argument("--ready-fd", type=int, required=True)
    parser.add_argument("--no-control-name", action="store_true")
    parser.add_argument("--pid-id", action="store_true")
    parser.add_argument("--item-id", default="1")
    parser.add_argument("--additional-name", action="append", default=[])
    arguments = parser.parse_args()
    asyncio.run(
        serve(
            arguments.address,
            arguments.name,
            arguments.label,
            arguments.ready_fd,
            not arguments.no_control_name,
            arguments.pid_id,
            arguments.item_id,
            arguments.additional_name,
        )
    )


if __name__ == "__main__":
    main()
