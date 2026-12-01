#!/usr/bin/env python3
"""Collect the test executables of a cargo build from its JSON messages.

stdin: `cargo <build> --message-format=json[-render-diagnostics]` output.
argv[1]: the file to write one executable path per line (sorted, unique).

Only `compiler-artifact` messages with `profile.test == true` count — the
test harnesses cargo built. The plain bins and libraries cargo built along
the way (CARGO_BIN_EXE_* targets included) carry `profile.test == false`
and are skipped. Lines that are not cargo messages (the cross toolchain
talking on stdout) pass through to stderr untouched.

Usage: cargo zigbuild --tests --message-format=json ... | python3 collect_test_executables.py LIST
"""

from __future__ import annotations

import json
import sys


def main() -> int:
    list_path = sys.argv[1]
    executables: set[str] = set()
    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            message = json.loads(stripped)
        except json.JSONDecodeError:
            print(stripped, file=sys.stderr)
            continue
        if (
            message.get("reason") == "compiler-artifact"
            and message.get("profile", {}).get("test") is True
            and message.get("executable")
        ):
            executables.add(message["executable"])
    with open(list_path, "w", encoding="utf-8") as out:
        for exe in sorted(executables):
            out.write(exe + "\n")
    print(f"==> {len(executables)} test executable(s) built", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
