from __future__ import annotations

import os
import re
import secrets
import shutil
import threading
from pathlib import Path

import ansible_runner
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

ANSIBLE_DIR = Path(os.environ.get("ANSIBLE_DIR", "/ansible"))
INVENTORY = os.environ.get("ANSIBLE_INVENTORY", str(ANSIBLE_DIR / "inventory" / "lab.ini"))
VAULT_PASS_FILE = os.environ.get("VAULT_PASS_FILE", "/run/secrets/vault_pass")
RUN_DIR = Path(os.environ.get("RUN_DIR", "/tmp/runner"))
TOKEN = os.environ.get("RESPONDER_TOKEN", "")
TIMEOUT_S = int(os.environ.get("RUN_TIMEOUT_S", "240"))

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")

ALLOWED: dict[str, set[str]] = {
    "ir_disable_account.yml": {"target_host", "target_user"},
    "ir_enable_account.yml": {"target_host", "target_user"},
    "ir_verify_account_disabled.yml": {"target_host", "target_user"},
    "ir_remove_local_admin.yml": {"target_host", "target_user"},
    "ir_verify_not_admin.yml": {"target_host", "target_user"},
    "ir_collect_triage.yml": {"target_host"},
}

app = FastAPI(title="responder", docs_url=None, redoc_url=None)
_lock = threading.Lock()


class RunRequest(BaseModel):
    playbook: str
    run_id: str = Field(max_length=80)
    extravars: dict[str, str] = Field(default_factory=dict)


def auth(authorization: str = Header(default="")) -> None:
    if not TOKEN or not secrets.compare_digest(authorization.encode(), f"Bearer {TOKEN}".encode()):
        raise HTTPException(401, "unauthorized")


def run_dir(run_id: str) -> Path:
    if not RUN_ID.fullmatch(run_id):
        raise HTTPException(400, "bad run_id")
    base = RUN_DIR.resolve()
    path = (base / run_id).resolve()
    if path.parent != base:
        raise HTTPException(400, "bad run_id")
    return path


@app.get("/health")
def health():
    return {"ok": True, "inventory": Path(INVENTORY).exists(), "playbooks": sorted(ALLOWED)}


@app.post("/run", dependencies=[Depends(auth)])
def run(req: RunRequest):
    required = ALLOWED.get(req.playbook)
    if required is None:
        raise HTTPException(403, f"playbook {req.playbook!r} is not allowlisted")
    private = run_dir(req.run_id)
    extravars = {k: v for k, v in req.extravars.items() if k in required and v}
    missing = required - set(extravars)
    if missing:
        raise HTTPException(400, f"missing variables {sorted(missing)}")
    for k, v in extravars.items():
        if not NAME.fullmatch(v):
            raise HTTPException(400, f"invalid value for {k}")
    cmdline = f"--limit {extravars['target_host']}"
    if Path(VAULT_PASS_FILE).exists():
        cmdline += f" --vault-password-file {VAULT_PASS_FILE}"
    with _lock:
        shutil.rmtree(private, ignore_errors=True)
        r = ansible_runner.run(private_data_dir=str(private), project_dir=str(ANSIBLE_DIR / "playbooks"),
                               playbook=req.playbook, inventory=INVENTORY, extravars=extravars, cmdline=cmdline,
                               quiet=True, timeout=TIMEOUT_S, envvars={"ANSIBLE_CONFIG": str(ANSIBLE_DIR / "ansible.cfg")})
        stdout = r.stdout.read() if r.stdout else ""
    return {"status": r.status, "rc": r.rc, "playbook": req.playbook, "stdout_tail": stdout[-3000:]}
