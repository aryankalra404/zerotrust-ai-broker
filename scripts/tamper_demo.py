"""Tamper demo for the SOC dashboard: rewrite one audit record the way an insider would, then put it back.

    uv run python scripts/tamper_demo.py [--log audit/audit.jsonl] [--seq N]     # tamper
    uv run python scripts/tamper_demo.py --restore                              # undo

Picks a BLOCK record (or the one given) and changes its decision to ALLOW, i.e. "hide the attack". Only the value
changes; hash and sig stay, exactly like the judges' tamper test. The original line is saved next to the log
(`<log>.tamper-backup`) so --restore can put it back byte for byte. Never run this against evidence you need.
"""

import argparse
import json
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log", default="audit/audit.jsonl")
    parser.add_argument("--seq", type=int, help="record to modify (default: a BLOCK in the middle of the log)")
    parser.add_argument("--restore", action="store_true")
    args = parser.parse_args(argv)
    log = Path(args.log)
    backup = log.with_name(log.name + ".tamper-backup")
    lines = log.read_bytes().split(b"\n")
    if args.restore:
        if not backup.exists():
            print(f"nothing to restore ({backup.name} not found)", file=sys.stderr)
            return 1
        saved = json.loads(backup.read_text())
        lines[saved["index"]] = saved["line"].encode()
        log.write_bytes(b"\n".join(lines))
        backup.unlink()
        print(f"restored seq {saved['index']} in {log}")
        return 0
    if backup.exists():
        print(f"already tampered ({backup.name} exists); run with --restore first", file=sys.stderr)
        return 1
    records = [json.loads(x) for x in lines if x.strip()]
    if args.seq is not None:
        index = args.seq
    else:
        blocks = [r["seq"] for r in records if r.get("decision") == "BLOCK" and r.get("event") == "tool_call"]
        if not blocks:
            print("no BLOCK record to tamper with; pass --seq", file=sys.stderr)
            return 1
        index = blocks[len(blocks) // 2]
    record = records[index]
    backup.write_text(json.dumps({"index": index, "line": lines[index].decode()}))
    before = record.get("decision")
    record["decision"] = "ALLOW" if before != "ALLOW" else "BLOCK"
    lines[index] = json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode()
    log.write_bytes(b"\n".join(lines))
    print(f"seq {index}: decision {before} -> {record['decision']} ({record.get('agent')} {record.get('tool')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
