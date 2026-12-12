#!/usr/bin/env bash
set -euo pipefail
models=("$@"); [[ ${#models[@]} -eq 0 ]] && models=(qwen2.5:3b qwen2.5:7b)

if ! command -v ollama >/dev/null; then
  echo "== installing Ollama (official script)"
  curl -fsSL https://ollama.com/install.sh -o /tmp/ollama-install.sh
  sh /tmp/ollama-install.sh
fi

echo "== service settings"
sudo usermod -aG render,video ollama || true
sudo mkdir -p /etc/systemd/system/ollama.service.d
sudo tee /etc/systemd/system/ollama.service.d/lab.conf >/dev/null <<'CONF'
[Service]
Environment="OLLAMA_HOST=0.0.0.0:11434"
Environment="OLLAMA_KEEP_ALIVE=24h"
Environment="OLLAMA_VULKAN=1"
Environment="OLLAMA_NUM_PARALLEL=1"
CONF
sudo systemctl daemon-reload
sudo systemctl restart ollama
sleep 3
sudo systemctl is-active --quiet lab-firewall && sudo systemctl restart lab-firewall || \
  echo "WARNING: lab-firewall service not active yet: run setup-networks.sh so port 11434 is not open to your LAN"

echo "== pulling models"
for m in "${models[@]}"; do ollama pull "$m"; done

echo "== what did Ollama detect? (look for Vulkan / Intel, or 'CPU')"
journalctl -u ollama --no-pager -n 200 | grep -iE "vulkan|gpu|inference compute|cpu" | tail -8 || true
echo
echo "Next: make onebox-bench   (measures real S4 analysis time for each model)"
