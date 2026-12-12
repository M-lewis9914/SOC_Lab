#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] && { echo "run as your normal user (it uses sudo)"; exit 1; }

echo "== CPU virtualization"
if ! grep -qE 'vmx|svm' /proc/cpuinfo; then
  echo "VT-x is not visible: enable Intel Virtualization Technology (and VT-d) in the Dell BIOS (F2 at boot)"; exit 1
fi

echo "== Ubuntu $(. /etc/os-release && echo "$VERSION_ID") detected (written for 24.04 and 26.04)"
echo "== required packages"
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  qemu-kvm libvirt-daemon-system libvirt-clients virtinst virt-manager \
  docker.io docker-compose-v2 \
  mesa-vulkan-drivers \
  python3-venv python3-pip make git jq curl openssl iptables unzip bzip2 \
  pipx sshpass

echo "== optional packages (a missing one only prints a warning)"
for p in vulkan-tools intel-gpu-tools ovmf swtpm-tools; do
  sudo apt-get install -y --no-install-recommends "$p" >/dev/null 2>&1 && echo "  installed $p" || echo "  WARNING: could not install $p (fine to skip)"
done

if [[ -f /etc/docker/daemon.json ]] && grep -q nftables /etc/docker/daemon.json; then
  echo "WARNING: Docker is set to the nftables firewall backend. This lab expects Docker's default (iptables)."
  echo "         Remove the firewall-backend line from /etc/docker/daemon.json, then: sudo systemctl restart docker"
fi

echo "== groups (log out and back in afterwards)"
sudo usermod -aG libvirt,kvm,docker "$USER"

echo "== Ansible (pipx, isolated) + Windows support"
pipx install --include-deps ansible-core || true
pipx inject ansible-core pywinrm || true
pipx ensurepath

echo "== Python venv for tests / eval / scripts"
cd "$(dirname "$0")/../.."
python3 -m venv .venv
.venv/bin/pip install -q -r backend/requirements.txt -r backend/requirements-dev.txt
echo
echo "Done. Next:"
echo "  1. log out and back in (docker/libvirt groups)"
echo "  2. source .venv/bin/activate && make test"
echo "  3. sudo bash scripts/onebox/setup-networks.sh"
echo "  4. bash scripts/onebox/install-ollama.sh"
