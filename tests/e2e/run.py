#!/usr/bin/env python3

import sys
import unittest


SUITES = {
    "real-bus": (
        "test_real_bus.py",
        "test_linux_boundaries.py",
        "test_dynamic_policy.py",
    ),
    "stress": ("test_stress.py",),
}


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in SUITES:
        print(f"usage: {sys.argv[0]} <{'|'.join(SUITES)}>", file=sys.stderr)
        return 2

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for pattern in SUITES[sys.argv[1]]:
        suite.addTests(loader.discover("tests/e2e", pattern=pattern))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
