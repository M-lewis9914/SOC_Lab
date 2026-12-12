#!/usr/bin/env bash
set -euo pipefail
ISO_DIR="${ISO_DIR:-$HOME/isos}"
WAZUH_RAM="${WAZUH_RAM:-2048}"

variant() {
  if osinfo-query os "short-id=$1" 2>/dev/null | grep -q " $1 "; then echo "$1"; else echo generic; fi
}
need() { [[ -f "$ISO_DIR/$1" ]] || { echo "missing $ISO_DIR/$1"; exit 1; }; }
exists() { virsh dominfo "$1" >/dev/null 2>&1 && { echo "$1 already exists, skipping"; return 0; }; return 1; }
common=(--connect qemu:///system --cpu host-passthrough --graphics spice --noautoconsole --autostart)

opnsense() {
  exists opnsense && return; need opnsense.iso
  virt-install "${common[@]}" --name opnsense --memory 1024 --vcpus 2 --osinfo "$(variant freebsd14.0)" \
    --cdrom "$ISO_DIR/opnsense.iso" --disk size=16,bus=virtio \
    --network network=default,model=virtio --network bridge=br-mgmt,model=virtio \
    --network bridge=br-victim,model=virtio --network bridge=br-attack,model=virtio
}
wazuh() {
  exists wazuh-mgr && return; need ubuntu.iso
  virt-install "${common[@]}" --name wazuh-mgr --memory "$WAZUH_RAM" --vcpus 2 --osinfo "$(variant ubuntu24.04)" \
    --cdrom "$ISO_DIR/ubuntu.iso" --disk size=50,bus=virtio --network bridge=br-mgmt,model=virtio
}
victim() {
  exists win-victim01 && return; need winserver.iso
  virt-install "${common[@]}" --name win-victim01 --memory 4096 --vcpus 4 --osinfo "$(variant win2k22)" \
    --cdrom "$ISO_DIR/winserver.iso" --disk size=64,bus=sata --network bridge=br-victim,model=e1000e
}
sensor() {
  exists lnx-web01 && return; need ubuntu.iso
  virt-install "${common[@]}" --name lnx-web01 --memory 1536 --vcpus 2 --osinfo "$(variant ubuntu24.04)" \
    --cdrom "$ISO_DIR/ubuntu.iso" --disk size=20,bus=virtio --network bridge=br-victim,model=virtio
}
kali() {
  exists kali && return; need kali.iso
  virt-install "${common[@]}" --name kali --memory 2048 --vcpus 2 --osinfo "$(variant debiantesting)" \
    --cdrom "$ISO_DIR/kali.iso" --disk size=40,bus=virtio --network bridge=br-attack,model=virtio
}

targets=("$@"); [[ ${#targets[@]} -eq 0 || "${targets[0]}" == all ]] && targets=(opnsense wazuh victim sensor kali)
for t in "${targets[@]}"; do
  case "$t" in opnsense|wazuh|victim|sensor|kali) "$t" ;; *) echo "unknown VM '$t'"; exit 1 ;; esac
done
echo
echo "Open virt-manager to finish each installer. Static IPs to use:"
echo "  opnsense     WAN dhcp (vtnet0) | MGMT 10.10.0.1/24 (vtnet1) | VICTIM 10.20.0.1/24 (vtnet2) | ATTACK 10.30.0.1/24 (vtnet3)"
echo "  wazuh-mgr    10.10.0.10/24 gw 10.10.0.1 dns 10.10.0.1"
echo "  win-victim01 10.20.0.10/24 gw 10.20.0.1 dns 10.20.0.1"
echo "  lnx-web01    10.20.0.20/24 gw 10.20.0.1 dns 10.20.0.1"
echo "  kali         10.30.0.5/24  gw 10.30.0.1 dns 10.30.0.1"
