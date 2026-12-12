#!/usr/bin/env bash
set -euo pipefail
add() { iptables -C "$@" 2>/dev/null || iptables -I "$@"; }

if [[ -f /etc/docker/daemon.json ]] && grep -q nftables /etc/docker/daemon.json; then
  echo "Docker uses its nftables backend: there is no DOCKER-USER chain and no default DROP policy,"
  echo "so the bridge rules below are not needed. Only the Ollama port restriction is applied."
  add INPUT -p tcp --dport 11434 ! -i lo ! -s 172.16.0.0/12 -j DROP
  exit 0
fi

iptables -L DOCKER-USER -n >/dev/null 2>&1 || iptables -N DOCKER-USER
for br in br-mgmt br-victim br-attack; do
  add DOCKER-USER -i "$br" -o "$br" -j ACCEPT
done
add DOCKER-USER -i virbr0 -j ACCEPT
add DOCKER-USER -o virbr0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
add DOCKER-USER -o br-mgmt -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

add INPUT -p tcp --dport 11434 ! -i lo ! -s 172.16.0.0/12 -j DROP
echo "lab firewall rules in place"
