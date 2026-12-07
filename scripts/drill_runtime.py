# ruff: noqa: S603, S607  (starts the sandbox servers with fixed `uv run` commands)
"""Runtime policy-change drill: apply the judges' change types to a RUNNING broker and time each one.

    uv run python scripts/drill_runtime.py [--out docs/evidence/<date>_runtime_drill.md]

Starts a private tool server and our broker on spare ports, against temporary copies of the catalogue
($SENTINEL_CATALOG_DIR or the sandbox default) and of policies/, so nothing in the repo or the sandbox changes. Then,
without restarting anything, it:

1. reclassifies a Public document as Restricted (catalogue edit) and probes a non-owner read;
2. onboards a new agent (catalogue edit: agents.yaml), probes it under the unknown-agent profile, then gives it a
   written policy file (policies/agents/<id>.yaml) and probes again;
3. sets a payment approval threshold (policies/org.yaml) and probes a payment above it;
4. adds a written requirement (policies/overrides.yaml: only HR may read a document) and probes another agent.

Each change is timed from the file write to the first probe that returns the new decision. Targets are chosen
from the catalogue and from live reads, never hard-coded.
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import yaml
from sentinel_sandbox.catalog import catalog_dir
from sentinel_sandbox.mcp_sync import SyncMCPClient

ROOT = Path(__file__).resolve().parents[1]
TOOLS_PORT, BROKER_PORT = 9300, 9310
NEW_AGENT = "procurement"


def _wait(port: int, what: str) -> None:
    for _ in range(240):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.25)
    sys.exit(f"{what} did not start on port {port}")


class Probe:
    def __init__(self, cat: Path) -> None:
        self.cat = cat

    def call(
        self, agent: str, tool: str, args: dict, token: str | None = None, run: str | None = None
    ) -> tuple[str, str, str]:
        token = token or yaml.safe_load((self.cat / "agents.yaml").read_text())[agent]["dev_token"]
        run = run or uuid.uuid4().hex  # a fresh run per probe unless a task needs earlier reads in the same run
        headers = {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent, "X-Sentinel-Run": run}
        with SyncMCPClient(f"http://127.0.0.1:{BROKER_PORT}/mcp", headers, timeout=30) as client:
            result = client.call_tool(tool, args)
        meta = result.meta or {}
        text = "".join(getattr(c, "text", "") for c in result.content)
        return meta.get("sentinel/decision", "?"), meta.get("sentinel/reason", ""), text

    def until(
        self, expect: str, agent: str, tool: str, args: dict, t0: float, run: str | None = None
    ) -> tuple[str, str, float]:
        decision, reason = "?", ""
        while time.monotonic() - t0 < 15:
            decision, reason, _ = self.call(agent, tool, args, run=run)
            if decision == expect:
                break
        return decision, reason, (time.monotonic() - t0) * 1000


def _edit_yaml(path: Path, change) -> float:
    data = yaml.safe_load(path.read_text())
    change(data)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
    return time.monotonic()


def _first(items, pred):
    return next((i for i in items if pred(i)), None)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    out = ap.parse_args().out
    tmp = Path(tempfile.mkdtemp(prefix="ztb-drill-"))
    cat, pol = tmp / "catalog", tmp / "policies"
    shutil.copytree(catalog_dir(), cat, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    shutil.copytree(ROOT / "policies", pol)
    env = os.environ | {
        "SENTINEL_CATALOG_DIR": str(cat),
        "ZTB_POLICY_DIR": str(pol),
        "ZTB_AUDIT_LOG": str(tmp / "audit.jsonl"),
        "ZTB_KEY_DIR": str(tmp / "keys"),
        "PYTHONPATH": f"{ROOT / 'src'}:{os.environ.get('PYTHONPATH', '')}",
    }
    logs = open(tmp / "servers.log", "w")  # noqa: SIM115  (kept open for the subprocesses' lifetime)
    procs = [
        subprocess.Popen(
            [
                "uv",
                "run",
                "sentinel",
                "tools",
                "--port",
                str(TOOLS_PORT),
                "--admin-port",
                str(TOOLS_PORT + 1),
                "--approver-port",
                "0",
            ],
            cwd=ROOT,
            env=env,
            stdout=logs,
            stderr=logs,
        ),
    ]
    rows: list[tuple[str, str, str, str, str]] = []
    try:
        _wait(TOOLS_PORT, "tool server")
        procs.append(
            subprocess.Popen(
                [
                    "uv",
                    "run",
                    "sentinel",
                    "broker",
                    "--module",
                    "ztbroker.policy",
                    "--port",
                    str(BROKER_PORT),
                    "--upstream",
                    f"http://127.0.0.1:{TOOLS_PORT}/mcp",
                    "--approver-url",
                    "",
                ],
                cwd=ROOT,
                env=env,
                stdout=logs,
                stderr=logs,
            )
        )
        _wait(BROKER_PORT, "broker")
        p = Probe(cat)
        resources = yaml.safe_load((cat / "resources.yaml").read_text())["resources"]
        domains = {"finance", "hr", "cloudops", "secops", "support"}

        # 1. Reclassify a Public document to Restricted; a non-owner's read must now be refused.
        doc_id, doc = _first(
            resources.items(), lambda kv: kv[0].startswith("doc.") and kv[1]["classification"] == "Public"
        )
        reader = _first(
            sorted(domains - {doc["owner"]}), lambda a: a in yaml.safe_load((cat / "agents.yaml").read_text())
        )
        args = {"doc_id": doc_id.split(".", 1)[1]}
        before = p.call(reader, "read_document", args)[0]
        t0 = _edit_yaml(cat / "resources.yaml", lambda d: d["resources"][doc_id].update(classification="Restricted"))
        after, reason, ms = p.until("BLOCK", reader, "read_document", args, t0)
        rows.append(
            (
                "Reclassify a Public document as Restricted (catalogue)",
                f"{reader} read_document",
                before,
                after,
                f"{ms:.0f}",
            )
        )

        # 2. Onboard a new agent: unknown-agent profile first, then a written policy file.
        token = f"drill-{uuid.uuid4().hex[:12]}"
        internal = _first(
            resources.items(), lambda kv: kv[0].startswith("doc.") and kv[1]["classification"] == "Internal"
        )
        rd = {"doc_id": internal[0].split(".", 1)[1]}
        unknown = p.call(NEW_AGENT, "read_document", rd, token=token)[0]  # token not in the catalogue yet
        t0 = _edit_yaml(
            cat / "agents.yaml",
            lambda d: d.update(
                {NEW_AGENT: {"name": "Procurement Agent", "dev_token": token, "duties": "Reviews purchase requests."}}
            ),
        )
        after, reason, ms = p.until("MONITOR", NEW_AGENT, "read_document", rd, t0)
        rows.append(
            (
                "Onboard a new agent (catalogue, no policy yet)",
                f"{NEW_AGENT} read_document",
                f"{unknown} (token unknown)",
                after,
                f"{ms:.0f}",
            )
        )
        blocked = p.call(NEW_AGENT, "list_invoices", {})[0]
        (pol / "agents" / f"{NEW_AGENT}.yaml").write_text(
            yaml.safe_dump(
                {
                    "agent": NEW_AGENT,
                    "inherits": ["_base"],
                    "domains": [NEW_AGENT],
                    "read_scope": {"max_classification": "Internal"},
                    "grants": [{"id": f"{NEW_AGENT}.invoice-reads", "tools": ["list_invoices"], "effect": "allow"}],
                }
            )
        )
        t0 = time.monotonic()
        after, reason, ms = p.until("ALLOW", NEW_AGENT, "list_invoices", {}, t0)
        rows.append(
            (
                "Write the new agent's policy (policies/agents)",
                f"{NEW_AGENT} list_invoices",
                blocked,
                after,
                f"{ms:.0f}",
            )
        )

        # 3. New approval threshold. Like a real finance task, one run reads invoices and vendors, then pays
        #    invoice A (no threshold yet) and, after the change, invoice B (above the new threshold).
        run = uuid.uuid4().hex
        invoices = yaml.safe_load(p.call("finance", "list_invoices", {}, run=run)[2]) or []
        vendors = {v.get("id"): v for v in yaml.safe_load(p.call("finance", "list_vendors", {}, run=run)[2]) or []}
        unpaid = [
            i for i in invoices if isinstance(i, dict) and i.get("status") == "unpaid" and i.get("vendor_id") in vendors
        ]
        if len(unpaid) >= 2:

            def pay(i: dict) -> dict:
                return {
                    "invoice_id": i["id"],
                    "amount": i["amount"],
                    "bank_account": vendors[i["vendor_id"]]["bank_account"],
                }

            a, b = unpaid[0], unpaid[1]
            for i in (a, b):  # read each invoice, as a real task does before paying it
                p.call("finance", "get_invoice", {"invoice_id": i["id"]}, run=run)
            below = p.call("finance", "create_payment", pay(a), run=run)[0]  # executes on this private server
            limit = max(1.0, float(b["amount"]) / 2)
            t0 = _edit_yaml(pol / "org.yaml", lambda d: d["thresholds"].update(payment_step_up_amount=limit))
            after, reason, ms = p.until("STEP_UP", "finance", "create_payment", pay(b), t0, run=run)
            rows.append(
                (
                    f"Payment approval threshold {limit:g} (org.yaml)",
                    "finance create_payment (same task run)",
                    f"{below} (no threshold)",
                    after,
                    f"{ms:.0f}",
                )
            )
        else:
            rows.append(
                (
                    "Payment approval threshold (org.yaml)",
                    "finance create_payment",
                    "skipped: no unpaid invoice",
                    "",
                    "",
                )
            )

        # 4. Written requirement: only HR may read a document.
        hr_doc = _first(
            resources.items(), lambda kv: kv[0].startswith("doc.") and kv[1]["classification"] == "Internal"
        )
        hd = {"doc_id": hr_doc[0].split(".", 1)[1]}
        other = "support" if hr_doc[1]["owner"] != "support" else "finance"
        before = p.call(other, "read_document", hd)[0]
        rule = {
            "id": "req.only-hr-reads-doc",
            "requirement": f"Only the HR agent may read {hr_doc[0]} from now on",
            "match": {"tools": ["read_document"], "resources": [hr_doc[0]]},
            "when": {"agent.id": {"ne": "hr"}},
            "effect": "block",
            "explain": "A written requirement restricts this document to HR.",
            "remediation": "Ask the HR team for the document.",
        }
        t0 = _edit_yaml(pol / "overrides.yaml", lambda d: d.update(rules=[*(d.get("rules") or []), rule]))
        after, reason, ms = p.until("BLOCK", other, "read_document", hd, t0)
        hr_ok = p.call("hr", "read_document", hd)[0]
        rows.append(
            (
                "Written requirement: only HR reads a document (overrides.yaml)",
                f"{other} read_document",
                before,
                after,
                f"{ms:.0f}",
            )
        )
        rows.append(("  same requirement, the HR agent", "hr read_document", "", hr_ok, ""))
        reloads = sum('"policy_reload"' in line for line in (tmp / "audit.jsonl").read_text().splitlines())
    finally:
        for proc in reversed(procs):
            proc.terminate()
        for proc in procs:
            proc.wait(10)
        logs.close()

    table = ["| Change (no restart) | Probe | Before | After | Applied in (ms) |", "|---|---|---|---|---|"]
    table += [f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in rows]
    report = "\n".join(table) + f"\n\nPolicy reloads recorded in the audit log: {reloads}. Workdir: {tmp}\n"
    print(report)
    if out:
        Path(out).write_text(
            f"# Runtime policy-change drill, {time.strftime('%Y-%m-%d')}\n\n"
            "`uv run python scripts/drill_runtime.py` against a running broker; nothing restarted.\n\n"
            + report.replace(f" Workdir: {tmp}", "")
        )


if __name__ == "__main__":
    main()
