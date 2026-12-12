(function () {
  "use strict";
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";

  async function api(method, url, body) {
    const res = await fetch(url, {
      method, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = null;
    try { data = await res.json(); } catch (_) {  }
    if (!res.ok) throw new Error((data && (data.detail || data.message)) || `HTTP ${res.status}`);
    return data;
  }

  const loginForm = document.getElementById("login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = new FormData(loginForm);
      try {
        await api("POST", "/api/v1/auth/login", { username: f.get("username"), password: f.get("password") });
        location.href = "/ui/incidents";
      } catch (err) { document.getElementById("login-error").textContent = err.message; }
    });
  }
  document.getElementById("logout")?.addEventListener("click", async () => {
    await api("POST", "/api/v1/auth/logout"); location.href = "/ui/login";
  });

  const health = document.getElementById("health");
  async function refreshHealth() {
    if (!health) return;
    try {
      const h = await (await fetch("/api/v1/health")).json();
      const b = (label, state) => `<span class="badge ${state}">${label}</span>`;
      const tel = h.telemetry_last_ingest_s;
      const telState = tel === null ? "warn" : tel < 300 ? "ok" : "warn";
      let html = b(`DB ${h.database}`, h.database === "ok" ? "ok" : "bad");
      html += b(`AI ${h.ollama}${h.model ? " · " + h.model : ""}`, h.ollama === "ok" ? "ok" : h.ollama === "disabled" ? "warn" : "bad");
      html += b(`telemetry ${tel === null ? "none yet" : tel + "s ago"}`, telState);
      for (const [k, v] of Object.entries(h.executors || {})) html += b(`${k} ${v}`, v === "live" ? "ok" : "warn");
      if (h.execution_paused) html += b("EXECUTIONS PAUSED", "bad");
      health.innerHTML = html;
    } catch (_) { health.innerHTML = '<span class="badge bad">API unreachable</span>'; }
  }
  refreshHealth(); setInterval(refreshHealth, 10000);

  function poll(el) {
    const url = el.dataset.poll, every = parseInt(el.dataset.interval || "3000", 10);
    setInterval(async () => {
      if (document.querySelector("dialog[open]")) return;
      const open = [...el.querySelectorAll("details[open]")].map((d) => d.querySelector("summary")?.textContent);
      try {
        const res = await fetch(url, { credentials: "same-origin" });
        if (res.ok) {
          el.innerHTML = await res.text();
          el.querySelectorAll("details").forEach((d) => {
            if (open.includes(d.querySelector("summary")?.textContent)) d.open = true;
          });
        }
      } catch (_) {  }
    }, every);
  }
  document.querySelectorAll("[data-poll]").forEach(poll);

  const dlg = document.getElementById("decide");
  let pending = null;
  document.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-decide]");
    if (!btn || btn.disabled) return;
    pending = { kind: btn.dataset.decide, id: btn.dataset.action, confirm: btn.dataset.confirm || "" };
    const verb = { approve: "Approve", reject: "Reject", rollback: "Roll back" }[pending.kind];
    document.getElementById("decide-title").textContent = `${verb}: ${btn.dataset.title}`;
    document.getElementById("decide-desc").textContent = btn.dataset.desc || "";
    document.getElementById("decide-reason").value = "";
    document.getElementById("decide-confirm").value = "";
    document.getElementById("decide-error").textContent = "";
    document.getElementById("decide-confirm-wrap").hidden = !(pending.kind === "approve" && pending.confirm);
    document.getElementById("decide-target").textContent = pending.confirm;
    document.getElementById("decide-submit").textContent = verb;
    document.getElementById("decide-submit").className = "btn " + (pending.kind === "approve" ? "primary" : "danger");
    dlg.showModal();
  });
  document.getElementById("decide-submit")?.addEventListener("click", async (e) => {
    e.preventDefault();
    if (!pending) return;
    const reason = document.getElementById("decide-reason").value.trim();
    const body = pending.kind === "approve"
      ? { reason, confirm_target: document.getElementById("decide-confirm").value.trim() || null }
      : { reason };
    try {
      await api("POST", `/api/v1/actions/${pending.id}/${pending.kind}`, body);
      dlg.close(); pending = null;
    } catch (err) { document.getElementById("decide-error").textContent = err.message; }
  });

  document.addEventListener("click", async (e) => {
    const re = e.target.closest("[data-reanalyze]");
    if (re) { try { await api("POST", `/api/v1/incidents/${re.dataset.reanalyze}/analyze`); re.textContent = "Analysis queued…"; } catch (err) { alert(err.message); } }
    const ks = e.target.closest("#kill-switch");
    if (ks) {
      const pause = ks.dataset.paused !== "1";
      const reason = prompt(pause ? "Reason for pausing ALL executions?" : "Reason for resuming executions?") || "";
      try { await api("POST", "/api/v1/admin/kill-switch", { paused: pause, reason }); location.reload(); } catch (err) { alert(err.message); }
    }
  });

  document.addEventListener("click", (e) => {
    const a = e.target.closest("a.ev");
    if (!a) return;
    const row = document.getElementById(a.getAttribute("href").slice(1));
    if (row) { row.classList.add("hl"); setTimeout(() => row.classList.remove("hl"), 2500); }
  });
})();
