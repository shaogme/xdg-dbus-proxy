import asyncio

from support import E2ECase, call, connect_bus, expect_method_return, run_async


class StressTests(E2ECase):
    def test_concurrent_calls_keep_reply_serials_and_proxy_alive(self):
        backend = self.start_bus()
        self.start_service(backend, label="stress-backend")
        proxy, process = self.start_proxy(
            [{"name": "backend", "address": backend}],
            self.basic_proxy("stress", self.artifact_dir / "stress.sock", "backend"),
        )

        async def exercise():
            bus = await connect_bus(proxy)
            try:
                async def request(index):
                    value = f"request-{index}"
                    delay = (79 - index % 80) % 80
                    reply = await call(bus, "org.example.Service", "Delayed", "su", [value, delay])
                    return expect_method_return(reply, "s")[0]

                replies = await asyncio.gather(*(request(index) for index in range(40)))
                self.assertEqual(replies, [f"request-{index}" for index in range(40)])

                large_payloads = [f"large-{index}-" + ("x" * (128 * 1024)) for index in range(12)]
                large_replies = await asyncio.gather(
                    *(
                        call(bus, "org.example.Service", "Echo", "s", [payload])
                        for payload in large_payloads
                    )
                )
                self.assertEqual(
                    [expect_method_return(reply, "s")[0] for reply in large_replies],
                    large_payloads,
                )
                self.assertIsNone(process.poll())
            finally:
                bus.disconnect()

        run_async(exercise())


if __name__ == "__main__":
    import unittest

    unittest.main()
