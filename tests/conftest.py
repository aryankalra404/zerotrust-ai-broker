from pathlib import Path

import pytest

from ztbroker import policy as hooks
from ztbroker.pdp.loader import Policy, load_policy

ROOT = Path(__file__).resolve().parents[1]
POLICY_DIR = ROOT / "policies"


@pytest.fixture(scope="session")
def org_policy() -> Policy:
    return load_policy(POLICY_DIR)


@pytest.fixture
def broker(tmp_path, monkeypatch):
    """The hooks module with its audit log in a temp dir and the real policy directory."""
    monkeypatch.setenv("ZTB_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("ZTB_POLICY_DIR", str(POLICY_DIR))
    monkeypatch.setenv("ZTB_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.delenv("ZTB_AUDIT_SIGNING_KEY", raising=False)
    hooks.reset()
    yield hooks
    hooks.reset()
