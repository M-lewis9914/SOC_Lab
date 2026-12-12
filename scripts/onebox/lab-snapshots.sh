#!/usr/bin/env bash
set -euo pipefail
VMS=(${LAB_VMS:-opnsense wazuh-mgr win-victim01 lnx-web01 kali})
cmd="${1:-list}"; name="${2:-demo-ready}"
for vm in "${VMS[@]}"; do
  virsh -c qemu:///system dominfo "$vm" >/dev/null 2>&1 || { echo "skip $vm (not defined)"; continue; }
  case "$cmd" in
    save)
      virsh -c qemu:///system snapshot-delete "$vm" "$name" >/dev/null 2>&1 || true
      virsh -c qemu:///system snapshot-create-as "$vm" "$name" --description "lab snapshot $(date -Is)" --atomic
      ;;
    revert) virsh -c qemu:///system snapshot-revert "$vm" "$name" --running ;;
    list)   echo "== $vm"; virsh -c qemu:///system snapshot-list "$vm" ;;
    *) echo "usage: $0 save|revert|list [name]"; exit 1 ;;
  esac
done
