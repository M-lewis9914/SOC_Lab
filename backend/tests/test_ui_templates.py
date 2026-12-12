import base64
from pathlib import Path
from types import SimpleNamespace

from jinja2 import Environment, FileSystemLoader

from conftest import feed
from app.api.views import incident_detail, incident_summary

TEMPLATES = Path(__file__).resolve().parents[1] / "app" / "ui" / "templates"
env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=True)


def container(stack):
    return SimpleNamespace(stack=stack, executor_modes={"opnsense": "dry-run", "responder": "dry-run",
                                                        "shuffle": "log", "wazuh_ar": "dry-run"})


def render(name, **ctx):
    base = dict(request=None, me={"user": "boss", "role": "approver", "csrf": "t"}, settings=None,
                executors={}, paused=False)
    return env.get_template(name).render(**{**base, **ctx})


def test_console_pages_render_and_escape(stack, ev):
    payload = base64.b64encode("net user x y /add".encode("utf-16-le")).decode()
    feed(stack, [ev(i, channel="security", event_id="4625", user="jdoe", src_ip="10.30.0.5", logon_type="3") for i in range(6)]
         + [ev(10, channel="security", event_id="4624", user="jdoe", src_ip="10.30.0.5", logon_type="3"),
            ev(20, channel="sysmon", event_id="1", user="jdoe", process="C:\\powershell.exe",
               parent_process="C:\\Windows\\System32\\wsmprovhost.exe",
               command_line=f"powershell -enc {payload} <img src=x onerror=alert(1)>")])
    c = container(stack)
    inc = stack.repo.list_incidents()[0]
    block = next(a for a in stack.repo.actions.values() if a.action_id == "block_ip_perimeter")
    stack.response.approve(block.id, "boss", "approver", "attacker")
    feed(stack, [])

    queue = render("incidents.html", rows=[incident_summary(c, i) for i in stack.repo.list_incidents()])
    assert inc.title.split(":")[0] in queue and "Incident queue" in queue
    page = render("incident.html", d=incident_detail(c, inc.id))
    assert "<img src=x onerror" not in page and "&lt;img src=x onerror" in page
    assert "Attack timeline" in page and "decoded" in page and "net user x y /add" in page
    assert "DRY RUN" in page and "verified" in page and "Approve" in page
    assert "AI unavailable" in page
    audit = render("audit.html", entries=stack.repo.list_audit())
    assert "approved" in audit
