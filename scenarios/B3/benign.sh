#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ../lab.env 2>/dev/null || { echo "copy scenarios/lab.env.example to scenarios/lab.env"; exit 1; }
ansible-playbook -i "$ANSIBLE_DIR/inventory/lab.ini" --vault-password-file ../../secrets/vault_pass "$ANSIBLE_DIR/playbooks/benign_provision_user.yml"
