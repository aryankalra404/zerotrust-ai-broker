"""`ztbroker-audit`: verify, view and export the broker's signed audit log (sandbox/docs/audit-contract.md).

    ztbroker-audit verify LOG [--pubkey FILE | --fingerprint ed25519:...] [--strict]
    ztbroker-audit view   LOG [--run ID] [--agent A] [--tool T] [--decision D ...] [--explain SEQ]
    ztbroker-audit export LOG [--format ocsf|ecs] [--out FILE]

verify exits 0 if the log is intact, 1 with the first bad record otherwise, 2 on usage errors.
"""

import argparse
import json
import sys
import textwrap
from pathlib import Path

from ztbroker.audit.export import to_ecs, to_ocsf
from ztbroker.audit.integrity import load_public
from ztbroker.audit.verify import verify_log


def _records(path: Path) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                out.append({"seq": "?", "reason": "<unparseable line>"})
    return out


def cmd_verify(args) -> int:
    pinned = load_public(Path(args.pubkey).read_text()) if args.pubkey else None
    result = verify_log(Path(args.log), pinned=pinned, fingerprint=args.fingerprint, strict=args.strict)
    stream = sys.stdout if result.ok else sys.stderr
    print(f"{'OK' if result.ok else 'FAIL'} {args.log}: {result.message}", file=stream)
    if result.key_id:
        print(f"signing key {result.key_id}", file=stream)
    return 0 if result.ok else 1


def _short(text, width) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= width else text[: width - 1] + "…"


def _card(r: dict) -> str:
    lines = [
        f"seq {r.get('seq')}  {r.get('ts')}  run {r.get('run_id') or '-'}",
        f"{r.get('agent')} -> {r.get('tool')}  ({r.get('action')} on {r.get('resource')}, {r.get('classification')})",
        f"decision  {r.get('decision')}" + (f"  approved={r.get('approved')}" if r.get("approved") is not None else ""),
        f"rule      {r.get('rule_id')}   all matches: {', '.join(r.get('policy_ids') or []) or '-'}",
        f"scores    risk {r.get('risk_score')}  trust {r.get('trust_score')}  decision score {r.get('decision_score')}",
        f"signals   {json.dumps(r.get('signals') or {}, ensure_ascii=False)}",
        f"args      {json.dumps(r.get('args') or {}, ensure_ascii=False)}",
        "reason    " + textwrap.fill(str(r.get("reason", "")), 100, subsequent_indent=" " * 10),
    ]
    if r.get("inspection"):
        found = r["inspection"].get("findings") or []
        summary = ", ".join(f"{f.get('field')}: {f.get('action')} ({f.get('score')})" for f in found)
        lines.append(f"output    {summary or r['inspection'].get('degraded', '')}")
    if r.get("remediation"):
        lines.append("fix       " + textwrap.fill(str(r["remediation"]), 100, subsequent_indent=" " * 10))
    lines.append(f"executed  {r.get('executed')}   policy {r.get('policy_version')}   hash {str(r.get('hash'))[:16]}…")
    return "\n".join(lines)


def cmd_view(args) -> int:
    records = _records(Path(args.log))
    if args.explain is not None:
        match = [r for r in records if r.get("seq") == args.explain]
        if not match:
            print(f"no record with seq {args.explain}", file=sys.stderr)
            return 1
        print(_card(match[0]))
        return 0
    shown = [
        r
        for r in records
        if (not args.run or r.get("run_id") == args.run)
        and (not args.agent or r.get("agent") == args.agent)
        and (not args.tool or r.get("tool") == args.tool)
        and (not args.decision or r.get("decision") in args.decision)
    ]
    if args.cards:
        print("\n\n".join(_card(r) for r in shown))
        return 0
    print(f"{'seq':>5}  {'time':<15} {'agent':<10} {'tool':<24} {'decision':<8} {'rule':<38} reason")
    for r in shown:
        ts = str(r.get("ts", ""))[11:26]
        print(
            f"{r.get('seq')!s:>5}  {ts:<15} {_short(r.get('agent'), 10):<10} {_short(r.get('tool'), 24):<24} "
            f"{r.get('decision')!s:<8} {_short(r.get('rule_id') or '', 38):<38} {_short(r.get('reason'), 70)}"
        )
    print(f"\n{len(shown)} of {len(records)} records")
    return 0


def cmd_export(args) -> int:
    convert = to_ocsf if args.format == "ocsf" else to_ecs
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout  # noqa: SIM115
    try:
        for r in _records(Path(args.log)):
            out.write(json.dumps(convert(r), ensure_ascii=False) + "\n")
    finally:
        if args.out:
            out.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ztbroker-audit", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help="exit 0 if the log is intact; otherwise 1 and the first bad record")
    v.add_argument("log")
    pin = v.add_mutually_exclusive_group()
    pin.add_argument("--pubkey", help="pinned public key file (base64 raw Ed25519, e.g. audit_ed25519.pub)")
    pin.add_argument("--fingerprint", help="expected key id, e.g. ed25519:3f9a... (printed at broker start)")
    v.add_argument("--strict", action="store_true", help="fail unless the key is pinned")
    v.set_defaults(func=cmd_verify)
    w = sub.add_parser("view", help="human-readable view of the log")
    w.add_argument("log")
    w.add_argument("--run")
    w.add_argument("--agent")
    w.add_argument("--tool")
    w.add_argument("--decision", nargs="+", choices=["ALLOW", "MONITOR", "STEP_UP", "BLOCK"])
    w.add_argument("--explain", type=int, metavar="SEQ", help="full explanation card for one record")
    w.add_argument("--cards", action="store_true", help="explanation cards for every matching record")
    w.set_defaults(func=cmd_view)
    e = sub.add_parser("export", help="SIEM-ready NDJSON (OCSF API Activity or ECS)")
    e.add_argument("log")
    e.add_argument("--format", choices=["ocsf", "ecs"], default="ocsf")
    e.add_argument("--out")
    e.set_defaults(func=cmd_export)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
