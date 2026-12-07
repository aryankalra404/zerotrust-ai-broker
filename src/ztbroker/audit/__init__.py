"""`ztbroker-audit`: verify, export and view the broker's audit log (sandbox/docs/audit-contract.md).

SCAFFOLD: the commands exist so the CLI wiring and Makefile targets work; the integrity scheme is not
implemented yet, so `verify` deliberately fails (exit 2) rather than pretending a log is intact.
"""

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ztbroker-audit", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in [
        ("verify", "exit 0 if the log is intact, non-zero and the first bad record otherwise"),
        ("export", "export the log as SIEM-ready JSON"),
        ("view", "print a human-readable view of the log"),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("log", help="path to the audit log (JSON Lines)")
    args = parser.parse_args(argv)
    print(f"ztbroker-audit {args.command}: not implemented yet", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
