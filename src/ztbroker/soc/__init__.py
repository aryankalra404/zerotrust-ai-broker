"""`ztbroker-dashboard`: the real-time SOC console for the broker's signed audit log (ADR 0017).

    ztbroker-dashboard [--log audit/audit.jsonl] [--host 127.0.0.1] [--port 8300]
                       [--pubkey FILE | --fingerprint ed25519:...]

A separate, read-only process: it tails the audit log (default `$ZTB_AUDIT_LOG`), verifies it as it grows and
streams decisions to the browser over server-sent events. It never calls the broker, the tool server, the approver
or the admin API, and never reads agent tokens. If no key is given it pins `$ZTB_KEY_DIR/audit_ed25519.pub` when
that public key exists, else it trusts the key in the log's first record.
"""

import argparse
import os
import sys
from pathlib import Path

from ztbroker import config
from ztbroker.audit.integrity import KEY_FILE, load_public
from ztbroker.soc.feed import LogFeed
from ztbroker.soc.server import Hub, serve


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ztbroker-dashboard", description=__doc__.splitlines()[0])
    parser.add_argument("--log", default=str(config.audit_log_path()), help="audit log (default $ZTB_AUDIT_LOG)")
    parser.add_argument("--host", default=os.environ.get("ZTB_DASHBOARD_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("ZTB_DASHBOARD_PORT", "8300")))
    pin = parser.add_mutually_exclusive_group()
    pin.add_argument("--pubkey", help="pinned public key file (base64 raw Ed25519)")
    pin.add_argument("--fingerprint", help="expected key id, e.g. ed25519:3f9a...")
    parser.add_argument("--no-pin", action="store_true", help="do not pin the key from $ZTB_KEY_DIR")
    args = parser.parse_args(argv)

    pinned, source = None, ""
    pub_file = Path(args.pubkey) if args.pubkey else config.key_dir() / f"{KEY_FILE}.pub"
    if args.pubkey or (not args.no_pin and not args.fingerprint and pub_file.is_file()):
        pinned, source = load_public(pub_file.read_text()), f"pinned: {pub_file}"
    elif args.fingerprint:
        source = f"fingerprint {args.fingerprint}"
    feed = LogFeed(Path(args.log), pinned=pinned, fingerprint=args.fingerprint, key_source=source)
    hub = Hub(feed, {"pinned": pinned, "fingerprint": args.fingerprint})
    httpd = serve(hub, args.host, args.port)
    print(f"ztbroker-dashboard http://{args.host}:{args.port}/  log {args.log}  key {source or 'from log_start'}",
          flush=True)  # fmt: skip
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        hub.stop()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
