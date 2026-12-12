import pytest

pytest.importorskip("fastapi")
pytest.importorskip("ansible_runner")

import importlib.util
from pathlib import Path

from fastapi import HTTPException

spec = importlib.util.spec_from_file_location("responder_app", Path(__file__).resolve().parents[1] / "app.py")
responder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(responder)


@pytest.mark.parametrize("run_id", ["..", ".", "../x", "a/b", "", "x" * 81, "exe-1\n", "-rf"])
def test_bad_run_ids_rejected(run_id):
    with pytest.raises(HTTPException):
        responder.run_dir(run_id)


def test_good_run_id_stays_inside_run_dir():
    path = responder.run_dir("exe-0a1b2c3d4e5f-exec")
    assert path.parent == responder.RUN_DIR.resolve()


@pytest.mark.parametrize("value,ok", [("win-victim01", True), ("jdoe", True), ("jdoe\n", False), ("a b", False),
                                      ("-x", False), ("x" * 65, False)])
def test_extravar_names(value, ok):
    assert bool(responder.NAME.fullmatch(value)) is ok


def test_auth_rejects_non_ascii(monkeypatch):
    monkeypatch.setattr(responder, "TOKEN", "secret")
    with pytest.raises(HTTPException):
        responder.auth("Bearer sécret")
    responder.auth("Bearer secret")
