# SOC_Lab
A SOC home lab. It detects attacks in Windows and network logs, groups them into
incidents, has a local LLM suggest responses, and only carries out an action after a person approves it.

## Requirements

- Docker with Compose
- Python 3.11+
- `make`
-  Ollama for AI analysis (without it you get a basic built-in summary)

## Setup

```bash
git clone https://github.com/Macentire12/SOC_Lab
cd SOC_Lab
make setup
```

`make setup` creates `.env` and the other local config files. Then fill in `.env`:

1. **Secrets.** Generate one with `openssl rand -hex 32` for each of `POSTGRES_PASSWORD`,
   `GRAFANA_DB_PASSWORD`, `GRAFANA_ADMIN_PASSWORD`, `SESSION_SECRET`, `INGEST_TOKEN` and
   `RESPONDER_TOKEN`.
2. **Console users.** Run `make hash-password` once per user (passwords need 12+ characters) and add
   them to `USERS_JSON`. Use one `approver` and one `analyst`:
   ```
   USERS_JSON='{"alice":{"role":"approver","password_hash":"scrypt:..."},"bob":{"role":"analyst","password_hash":"scrypt:..."}}'
   ```
3. **API token.** Run `make token`. Put the printed JSON entry in `API_TOKENS_JSON` and keep the token
   itself for scripts:
   ```bash
   export SOC_API_TOKEN=<token>
   ```
4. **Ollama.** Set `OLLAMA_URL` and `OLLAMA_MODEL`. Use `qwen2.5:3b` without a GPU,
   `qwen2.5:7b` with one. Set `AI_ENABLED=false` to skip it.

## Running it

```bash
make up            # start backend, responder, Postgres and Grafana
make up-ollama     # same, plus Ollama in a container
make logs          # follow backend and responder logs
make down          # stop everything
```

| Service | Address |
|---|---|
| SOC console | http://localhost:8000/ui |
| API docs | http://localhost:8000/docs |
| Grafana | http://localhost:3000 (admin / `GRAFANA_ADMIN_PASSWORD`) |

## Trying it without the lab

Replay a recorded attack:

```bash
make demo-replay S=S4
```

Scenarios: `S1`–`S10` are attacks, `B1`–`B6` are normal activity that shouldn't be flagged as attacks.
S4 is the full chain (scan, password guessing, logon, encoded PowerShell, new admin account) and S9
tries prompt injection against the AI.

## Using the console

1. Log in at http://localhost:8000/ui.
2. **Incidents** lists every incident. Open one to see the timeline, the evidence, and the AI
   summary with its cited events.
3. Under **Response actions**, each proposal has **Approve** and **Reject**:
   - Analysts can approve low-risk actions. Medium and high-risk actions need an approver.
   - Medium and high-risk actions need a written reason.
   - High-risk actions (disabling or demoting an account) also need you to type the target to confirm.
4. After approval the action runs within a few seconds, and its status changes to **verified** once
   the change is confirmed. Approvers can undo reversible actions with **Roll back**. Firewall blocks
   are removed automatically after 24 hours.
5. **Report (Markdown)** opens the incident report. **Re-run AI analysis** asks the model again.
6. Approvers can stop all actions with **Pause all executions** in the header.
7. **Audit** shows every decision with who made it and why.

Close an incident through the API (statuses: `open`, `investigating`, `contained`, `resolved`,
`false_positive`):

```bash
curl -X POST http://localhost:8000/api/v1/incidents/<incident-id>/status \
  -H "Authorization: Bearer $SOC_API_TOKEN" -H "Content-Type: application/json" \
  -d '{"status": "resolved", "reason": "contained and password reset"}'
```

Proposals on a resolved or false-positive incident can no longer be approved.

## Connecting real systems

Any executor left blank in `.env` runs as a **dry run**: it goes through every step but changes
nothing, and is labelled DRY RUN in the console and reports.

| Action | Settings in `.env` |
|---|---|
| Block IP on the firewall | `OPNSENSE_URL`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, `OPNSENSE_ALIAS`, and the OPNsense CA in `certs/opnsense-ca.pem` |
| Disable account, remove from admins, collect triage | `RESPONDER_TOKEN`, plus the Ansible inventory and vault |
| Block IP on the host | `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, `WAZUH_AGENT_IDS_JSON` |
| Notify | `SHUFFLE_WEBHOOK_URL` |
| VirusTotal lookups | `VIRUSTOTAL_API_KEY` |

Assets in `PROTECTED_CIDRS`, `PROTECTED_IPS`, `PROTECTED_HOSTS` and `PROTECTED_ACCOUNTS` can never be
targeted.

## Full lab

The lab is a Windows victim, a Linux sensor running Suricata, a Kali attacker, OPNsense and a Wazuh
manager on one machine with 32 GB of RAM (Ubuntu 24.04).

```bash
make onebox-host        # KVM, Docker, drivers, Ansible
make onebox-networks    # lab network bridges and firewall rules
make onebox-ollama      # Ollama on the host
make onebox-vms         # create the VMs (VM=all|opnsense|wazuh|victim|sensor|kali, ISO_DIR=~/isos)
make lab                # configure the VMs (fill in ansible/inventory/lab.ini and vault.yml first)
make preflight          # check every component is up
```

Then run attacks from Kali and reset between runs:

```bash
make demo-attack S=S4   # KALI=user@10.30.0.5
make demo-reset         # undo scenario changes and clear incidents
make snapshot-save      # snapshot every VM (NAME=demo-ready)
make snapshot-revert
```

## ML model 

```bash
make train-ml-image
```

Copy the `ML_MODEL_SHA256=...` line it prints into `.env` and restart with `make up`. The model isn't
loaded without a matching hash.

## Tests

```bash
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
make test              # backend tests
make lint
make eval              # replay all 16 scenarios and score them
make eval-ai           # same, using the real Ollama model
```

Responder tests: `pip install -r responder/requirements.txt`, then `make test-responder`.

