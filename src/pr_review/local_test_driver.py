"""Load the operator's test harness before adding trusted PR code to sys.path."""

import os
import sys


def main() -> None:
    runner = sys.argv[1]
    arguments = sys.argv[2:]
    if runner == "pytest":
        import pytest

        sys.path.insert(0, os.getcwd())
        raise SystemExit(pytest.main(arguments))
    if runner == "unittest":
        import unittest

        sys.path.insert(0, os.getcwd())
        unittest.main(module=None, argv=["unittest", *arguments])
        return
    raise SystemExit("Unsupported test harness")


if __name__ == "__main__":
    main()
