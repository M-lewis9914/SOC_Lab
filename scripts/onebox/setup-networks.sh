#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -ne 0 ]] && { echo "run with sudo"; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"

mode="${LAB_NET_MODE:-}"
if [[ -z "$mode" ]]; then
  if systemctl is-active --quiet NetworkManager; then mode=nm; else mode=netplan; fi
fi
echo "== creating lab bridges with: $mode"

if [[ "$mode" == nm ]]; then
  add_bridge() {
    local br="$1"; shift
    if ! nmcli -t -f NAME con show | grep -qx "$br"; then
      nmcli con add type bridge ifname "$br" con-name "$br" bridge.stp no ipv6.method disabled \
        connection.autoconnect yes "$@" >/dev/null
    else
      nmcli con mod "$br" "$@"
    fi
    nmcli con up "$br" >/dev/null || true
  }
  add_bridge br-mgmt ipv4.method manual ipv4.addresses 10.10.0.20/24 ipv4.never-default yes \
    ipv4.routes "10.20.0.0/24 10.10.0.1, 10.30.0.0/24 10.10.0.1"
  add_bridge br-victim ipv4.method disabled
  add_bridge br-attack ipv4.method disabled
else
  install -m 600 "$here/lab-bridges.yaml" /etc/netplan/60-lab-bridges.yaml
  echo "applying netplan (your connection may blip for a second)"
  netplan apply
fi

install -m 755 "$here/lab-firewall.sh" /usr/local/sbin/lab-firewall.sh
install -m 644 "$here/lab-firewall.service" /etc/systemd/system/lab-firewall.service
systemctl daemon-reload
systemctl enable --now lab-firewall.service

virsh net-autostart default >/dev/null 2>&1 || true
virsh net-start default >/dev/null 2>&1 || true

echo
ip -br addr show br-mgmt br-victim br-attack
if ip -br addr show br-mgmt | grep -q 10.10.0.20; then
  echo "OK: br-mgmt has 10.10.0.20"
else
  echo "PROBLEM: br-mgmt has no 10.10.0.20 address. Try again with the other method:"
  echo "  sudo env LAB_NET_MODE=$([[ $mode == nm ]] && echo netplan || echo nm) bash scripts/onebox/setup-networks.sh"
fi
echo "(The 10.20/10.30 routes appear once OPNsense is running; 'ip route' shows them.)"
