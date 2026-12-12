"""Trusted subprocess bootstrap. Limits are guardrails, not a security sandbox."""

import json
import os
import resource
import sys


def main() -> None:
    limits = json.loads(sys.argv[1])
    resource.setrlimit(resource.RLIMIT_CPU, (limits["cpu"], limits["cpu"]))
    resource.setrlimit(resource.RLIMIT_FSIZE, (limits["file_bytes"], limits["file_bytes"]))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (limits["memory_bytes"], limits["memory_bytes"]))
    command = sys.argv[2:]
    os.execve(command[0], command, dict(os.environ))


if __name__ == "__main__":
    main()
