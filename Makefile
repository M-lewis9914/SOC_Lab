SHELL := /bin/bash
SOC_URL ?= http://localhost:8000
S ?= S4
PY ?= python3

.PHONY: help setup hash-password token up up-ollama down logs preflight test test-responder lint fixtures \
	train-ml train-ml-image eval eval-ai eval-db lock dashboards grafana lab demo-reset demo-attack demo-replay
help:
	@grep -E '^[a-zA-Z_-]+:' $(MAKEFILE_LIST) | cut -d: -f1 | sort

setup:
	@test -f .env || (cp .env.example .env && echo "created .env - fill it in")
	@test -f ansible/inventory/lab.ini || cp ansible/inventory/lab.ini.example ansible/inventory/lab.ini
	@test -f ansible/inventory/group_vars/all/vault.yml || cp ansible/inventory/group_vars/all/vault.yml.example ansible/inventory/group_vars/all/vault.yml
	@test -f scenarios/lab.env || cp scenarios/lab.env.example scenarios/lab.env
	@mkdir -p secrets && test -f secrets/vault_pass || (openssl rand -hex 24 > secrets/vault_pass && chmod 600 secrets/vault_pass)

hash-password:
	cd backend && $(PY) -m app.core.security

token:
	$(PY) scripts/make_token.py cli approver

up:
	docker compose up -d --build

up-ollama:
	docker compose --profile ollama up -d --build
	docker compose exec ollama ollama pull $${OLLAMA_MODEL:-qwen2.5:7b}

down:
	docker compose down

logs:
	docker compose logs -f backend responder

preflight:
	$(PY) scripts/preflight.py $(SOC_URL)

test:
	cd backend && $(PY) -m pytest

lint:
	ruff check .

test-responder:
	$(PY) -m pytest responder/tests -q

fixtures:
	$(PY) scenarios/build_fixtures.py

train-ml:
	cd backend && $(PY) -m app.ml.train --synthetic --out models/ml_exec_001.joblib

train-ml-image:
	docker compose build backend
	docker run --rm -u $$(id -u) -v $(CURDIR)/backend/models:/app/models soc-lab-backend python -m app.ml.train --synthetic --out /app/models/ml_exec_001.joblib

eval:
	$(PY) eval/run_eval.py $(if $(wildcard backend/models/ml_exec_001.joblib),--ml-model backend/models/ml_exec_001.joblib,)

eval-ai:
	$(PY) eval/run_eval.py --ai-url $${OLLAMA_URL:-http://localhost:11434} --ai-model $${OLLAMA_MODEL:-qwen2.5:7b} --runs 5

eval-db:
	$(PY) eval/run_eval.py --db-url postgresql+psycopg://soc:$${POSTGRES_PASSWORD}@127.0.0.1:5432/soc

lock:
	cd backend && pip-compile --generate-hashes -o requirements.lock requirements.txt

dashboards:
	$(PY) grafana/build_dashboards.py

grafana:
	cd terraform/grafana && terraform init -input=false && terraform apply -auto-approve -var "grafana_auth=$${GRAFANA_AUTH}"

lab:
	cd ansible && ansible-playbook playbooks/site.yml --vault-password-file ../secrets/vault_pass

onebox-host:
	bash scripts/onebox/install-host.sh

onebox-networks:
	sudo bash scripts/onebox/setup-networks.sh

onebox-ollama:
	bash scripts/onebox/install-ollama.sh

onebox-bench:
	$(PY) scripts/onebox/ollama_benchmark.py $${MODELS:-qwen2.5:3b qwen2.5:7b}

onebox-vms:
	ISO_DIR=$${ISO_DIR:-$$HOME/isos} bash scripts/onebox/create-vms.sh $${VM:-all}

snapshot-save:
	bash scripts/onebox/lab-snapshots.sh save $${NAME:-demo-ready}

snapshot-revert:
	bash scripts/onebox/lab-snapshots.sh revert $${NAME:-demo-ready}

demo-reset:
	cd ansible && ansible-playbook playbooks/lab_reset.yml --vault-password-file ../secrets/vault_pass
	$(PY) scripts/reset_demo.py $(SOC_URL)

demo-attack:
	ssh -t $${KALI:-kali@10.30.0.5} "cd ~/SOC_Lab/scenarios && ./$(S)/attack.sh"

demo-replay:
	$(PY) scripts/replay.py $(S) $(SOC_URL)
