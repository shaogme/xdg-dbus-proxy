#!/usr/bin/env python3

import asyncio
import os
import sys

from dbus_next.aio import MessageBus
from dbus_next.service import ServiceInterface, method


class ActivatedService(ServiceInterface):
    def __init__(self):
        super().__init__("org.example.Activation1")

    @method()
    def Identify(self) -> "s":
        return "activated"


async def serve(name):
    address = os.environ["DBUS_STARTER_ADDRESS"]
    bus = await MessageBus(bus_address=address).connect()
    await bus.request_name(name)
    bus.export("/org/example/Activation", ActivatedService())
    await bus.wait_for_disconnect()


if __name__ == "__main__":
    asyncio.run(serve(sys.argv[1]))
