#!/usr/bin/env bash
# Build a portable VirtualBox (.ova) appliance running Rocky Linux 9 + Yoda + DavRODS + irods-ng.
# Designed to run on macOS VirtualBox (both Apple Silicon arm64 via VirtualBox 7.1+ and Intel x86_64)
# as well as Linux hosts with VirtualBox installed.
#
# Usage:
#   ./packaging/virtualbox/build-yoda-ova.sh [--arch arm64|x86_64] [--ram 4096] [--cpus 2]
#       [--ref <irods-ng git ref>] [--timeout-min 60] [--dry-run]
#
# The guest is provisioned by provision-rocky9.sh (via cloud-init), which builds irods-ng from
# the given git ref (default: main) and installs a ready-to-use Yoda with demo users.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WORKDIR="${WORKDIR:-$REPO_ROOT/dist/vbox-build}"
OUTDIR="${OUTDIR:-$REPO_ROOT/dist}"

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  arm64|aarch64) DEFAULT_ARCH="arm64" ;;
  x86_64|amd64)  DEFAULT_ARCH="x86_64" ;;
  *) echo "Unsupported host arch: $HOST_ARCH"; exit 1 ;;
esac

ARCH="$DEFAULT_ARCH"
VM_NAME="yoda-irods-ng-rocky9"
RAM_MB=4096
CPUS=2
DISK_MB=20480
SSH_PORT=2222
SSH_USER="yoda"
SSH_PASS="yoda"
OSTYPE_OVERRIDE=""
DRY_RUN=0
IRODS_NG_REPO="${IRODS_NG_REPO:-https://github.com/rwiermerstudio/irods-ng.git}"
IRODS_NG_REF="${IRODS_NG_REF:-main}"
# First boot builds irods-ng from source (Rust) and sets up Yoda; allow plenty of time.
TIMEOUT_MIN="${TIMEOUT_MIN:-60}"

while [ $# -gt 0 ]; do
  case "$1" in
    --arch)     ARCH="$2"; shift 2 ;;
    --name)     VM_NAME="$2"; shift 2 ;;
    --ostype)   OSTYPE_OVERRIDE="$2"; shift 2 ;;
    --ram)      RAM_MB="$2"; shift 2 ;;
    --cpus)     CPUS="$2"; shift 2 ;;
    --disk-mb)  DISK_MB="$2"; shift 2 ;;
    --ssh-port) SSH_PORT="$2"; shift 2 ;;
    --repo)     IRODS_NG_REPO="$2"; shift 2 ;;
    --ref)      IRODS_NG_REF="$2"; shift 2 ;;
    --timeout-min) TIMEOUT_MIN="$2"; shift 2 ;;
    --dry-run)  DRY_RUN=1; shift ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) echo "Unknown flag: $1"; exit 1 ;;
  esac
done

case "$ARCH" in
  arm64|aarch64)
    ROCKY_ARCH="aarch64"
    OSTYPE_CANDIDATES="RedHat9_arm64 Oracle9_arm64 RedHat_arm64 Oracle_arm64 Linux_arm64 Fedora_arm64 Debian_arm64 Ubuntu_arm64"
    VBOX_GFX="vmsvga"
    OVA_FILE="$OUTDIR/${VM_NAME}-arm64.ova"
    ;;
  x86_64|amd64)
    ROCKY_ARCH="x86_64"
    OSTYPE_CANDIDATES="RedHat9_64 RedHat_64 Oracle9_64 Linux_64"
    VBOX_GFX="vmsvga"
    OVA_FILE="$OUTDIR/${VM_NAME}-x86_64.ova"
    ;;
  *)
    echo "Error: --arch must be arm64 or x86_64 (got '$ARCH')"
    exit 1
    ;;
esac

resolve_vbox_ostype() {
  if [ -n "$OSTYPE_OVERRIDE" ]; then
    echo "$OSTYPE_OVERRIDE"
    return 0
  fi
  local available
  # VirtualBox 7.2+ prints "ID / Description: <ID> -- <Desc>"; <= 7.1 prints "ID: <ID>"
  available="$(VBoxManage list ostypes 2>/dev/null | awk '/^ID \/ Description:/{print $4} /^ID:/{print $2}')"
  for cand in $OSTYPE_CANDIDATES; do
    if echo "$available" | grep -qx "$cand"; then
      echo "$cand"
      return 0
    fi
  done
  # Fallback: first matching Linux/RedHat/Oracle/Fedora/Debian/Ubuntu ostype for the target arch
  local pat="_64$"
  [ "$ROCKY_ARCH" = "aarch64" ] && pat="arm64|ARM64"
  local match
  match="$(echo "$available" | grep -E "$pat" | grep -iE 'redhat|oracle|rocky|fedora|linux|debian|ubuntu' | head -n 1 || true)"
  if [ -n "$match" ]; then
    echo "$match"
    return 0
  fi
  echo "Error: could not find a compatible VirtualBox guest OS type for $ARCH." >&2
  echo "Run 'VBoxManage list ostypes | grep -i arm' and pass --ostype <ID>." >&2
  exit 1
}

ROCKY_URL="https://dl.rockylinux.org/pub/rocky/9/images/${ROCKY_ARCH}/Rocky-9-GenericCloud-Base.latest.${ROCKY_ARCH}.qcow2"
QCOW2_PATH="$WORKDIR/rocky9-${ROCKY_ARCH}.qcow2"
RAW_PATH="$WORKDIR/rocky9-${ROCKY_ARCH}.raw"
VDI_PATH="$WORKDIR/${VM_NAME}-${ROCKY_ARCH}.vdi"
SEED_DIR="$WORKDIR/seed"
SEED_ISO="$WORKDIR/cidata.iso"

mkdir -p "$WORKDIR" "$OUTDIR" "$SEED_DIR"

echo "=== Building VirtualBox OVA for macOS ($ARCH) ==="
echo "  VM Name:  $VM_NAME"
echo "  Output:   $OVA_FILE"
echo "  Image:    $ROCKY_URL"

# 1. Generate cloud-init NoCloud seed (meta-data + user-data embedding provision-rocky9.sh)
PROVISION_B64="$(base64 < "$SCRIPT_DIR/provision-rocky9.sh" | tr -d '\n')"

# Throw-away SSH key used only by this build to watch provisioning; removed before export.
BUILD_KEY="$WORKDIR/build_ssh_key"
rm -f "$BUILD_KEY" "$BUILD_KEY.pub"
ssh-keygen -q -t ed25519 -N '' -C yoda-ova-build -f "$BUILD_KEY"
BUILD_PUBKEY="$(cat "$BUILD_KEY.pub")"

cat >"$SEED_DIR/meta-data" <<EOF
instance-id: ${VM_NAME}-${ROCKY_ARCH}
local-hostname: yoda-irods-ng
EOF

cat >"$SEED_DIR/user-data" <<EOF
#cloud-config
hostname: yoda-irods-ng
ssh_pwauth: true
disable_root: false
users:
  - name: ${SSH_USER}
    gecos: Yoda Appliance Admin
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: wheel
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: ${SSH_PASS}
    ssh_authorized_keys:
      - ${BUILD_PUBKEY}
write_files:
  - path: /usr/local/sbin/provision-rocky9.sh
    permissions: '0755'
    encoding: b64
    content: ${PROVISION_B64}
runcmd:
  - [ env, "IRODS_NG_REPO=${IRODS_NG_REPO}", "IRODS_NG_REF=${IRODS_NG_REF}", /usr/local/sbin/provision-rocky9.sh ]
EOF

echo "[1/6] Creating cloud-init seed ISO ($SEED_ISO)..."
rm -f "$SEED_ISO"
if [ "$HOST_OS" = "Darwin" ]; then
  hdiutil makehybrid -o "$SEED_ISO" -hfs -joliet -iso -default-volume-name cidata "$SEED_DIR" >/dev/null
elif command -v genisoimage >/dev/null 2>&1; then
  genisoimage -output "$SEED_ISO" -volid cidata -joliet -rock "$SEED_DIR/user-data" "$SEED_DIR/meta-data" >/dev/null 2>&1
elif command -v mkisofs >/dev/null 2>&1; then
  mkisofs -output "$SEED_ISO" -volid cidata -joliet -rock "$SEED_DIR/user-data" "$SEED_DIR/meta-data" >/dev/null 2>&1
elif command -v xorriso >/dev/null 2>&1; then
  xorriso -as mkisofs -o "$SEED_ISO" -V cidata -J -R "$SEED_DIR/user-data" "$SEED_DIR/meta-data" >/dev/null 2>&1
else
  echo "Error: need hdiutil (macOS), genisoimage, mkisofs, or xorriso to create cidata.iso"
  exit 1
fi

if [ "$DRY_RUN" = "1" ]; then
  echo "[DRY-RUN] Generated $SEED_DIR/user-data, $SEED_DIR/meta-data, and $SEED_ISO"
  echo "[DRY-RUN] Skipping Rocky Linux download, VBoxManage VM creation, and OVA export."
  exit 0
fi

# Check required host tools
for tool in VBoxManage curl qemu-img; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Error: '$tool' not found on PATH."
    if [ "$HOST_OS" = "Darwin" ]; then
      echo "  Install on macOS: brew install --cask virtualbox && brew install qemu"
    fi
    exit 1
  fi
done

VBOX_OSTYPE="$(resolve_vbox_ostype)"

# 2. Download Rocky Linux 9 GenericCloud qcow2 & convert to VDI
if [ ! -f "$QCOW2_PATH" ]; then
  echo "[2/6] Downloading Rocky Linux 9 (${ROCKY_ARCH}) cloud image..."
  curl -fL --progress-bar "$ROCKY_URL" -o "$QCOW2_PATH"
else
  echo "[2/6] Reusing cached $QCOW2_PATH"
fi

# Clean up any leftover VM or registered media from a previous run
VBoxManage controlvm "$VM_NAME" poweroff 2>/dev/null || true
VBoxManage unregistervm "$VM_NAME" --delete 2>/dev/null || true
VBoxManage closemedium disk "$VDI_PATH" --delete 2>/dev/null || true
VBoxManage closemedium dvd "$SEED_ISO" 2>/dev/null || true

echo "[3/6] Converting qcow2 -> VDI (${DISK_MB} MiB)..."
rm -f "$RAW_PATH" "$VDI_PATH"
qemu-img convert -f qcow2 -O raw "$QCOW2_PATH" "$RAW_PATH"
qemu-img resize -f raw "$RAW_PATH" "${DISK_MB}M"
VBoxManage convertfromraw "$RAW_PATH" "$VDI_PATH" --format VDI
rm -f "$RAW_PATH"

# 3. Create & configure VirtualBox VM (macOS Apple Silicon & Intel compatible)
echo "[4/6] Creating VirtualBox VM '$VM_NAME' (ostype=$VBOX_OSTYPE)..."

CREATEVM_ARGS=(--name "$VM_NAME" --ostype "$VBOX_OSTYPE" --default --register)
if [ "$ROCKY_ARCH" = "aarch64" ]; then
  CREATEVM_ARGS+=(--platform-architecture=arm)
fi
VBoxManage createvm "${CREATEVM_ARGS[@]}"
VBoxManage modifyvm "$VM_NAME" \
  --memory "$RAM_MB" \
  --cpus "$CPUS" \
  --firmware efi \
  --graphicscontroller "$VBOX_GFX" \
  --vram 32 \
  --audio-enabled off \
  --rtcuseutc on \
  --nic1 nat \
  --natpf1 "ssh,tcp,127.0.0.1,${SSH_PORT},,22" \
  --natpf1 "yoda-portal,tcp,127.0.0.1,8443,,443" \
  --natpf1 "davrods,tcp,127.0.0.1,8446,,8446" \
  --natpf1 "irods,tcp,127.0.0.1,1247,,1247" \
  --natpf1 "rods-ctrl,tcp,127.0.0.1,8080,,8080"

# Reuse default storage controller created by --default (prefer VirtioSCSI or SATA), or create one
STORAGE_CTL="$(VBoxManage showvminfo "$VM_NAME" --machinereadable \
  | awk -F= '/^storagecontrollername[0-9]+=/{gsub(/"/, "", $2); print $2}' \
  | grep -iE 'virtio|sata' | head -n 1 || true)"
if [ -z "$STORAGE_CTL" ]; then
  STORAGE_CTL="$(VBoxManage showvminfo "$VM_NAME" --machinereadable \
    | awk -F= '/^storagecontrollername0=/{gsub(/"/, "", $2); print $2}')"
fi
if [ -z "$STORAGE_CTL" ]; then
  STORAGE_CTL="SATA"
  VBoxManage storagectl "$VM_NAME" --name "$STORAGE_CTL" --add sata --controller IntelAhci --portcount 2
fi
VBoxManage storageattach "$VM_NAME" --storagectl "$STORAGE_CTL" --port 0 --device 0 --type hdd --medium "$VDI_PATH"
VBoxManage storageattach "$VM_NAME" --storagectl "$STORAGE_CTL" --port 1 --device 0 --type dvddrive --medium "$SEED_ISO"

# 4. Boot VM headless & wait for cloud-init provisioning to finish
echo "[5/6] Booting VM headless and waiting for Rocky Linux 9 provisioning..."
VBoxManage startvm "$VM_NAME" --type headless

echo "      Waiting for /var/lib/irods-ng/provisioned in the guest (up to ${TIMEOUT_MIN} min)..."
guest() {
  ssh -i "$BUILD_KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o LogLevel=ERROR -o ConnectTimeout=5 -p "$SSH_PORT" "${SSH_USER}@127.0.0.1" "$@"
}
START_TS="$(date +%s)"
DEADLINE=$(( START_TS + TIMEOUT_MIN * 60 ))
LAST_LOG=$START_TS
while true; do
  NOW="$(date +%s)"
  if [ "$NOW" -ge "$DEADLINE" ]; then
    echo "Error: timed out waiting for guest provisioning (${TIMEOUT_MIN} min)."
    guest sudo tail -n 40 /var/log/irods-ng-provision.log 2>/dev/null || true
    exit 1
  fi
  STATE="$(guest 'if test -f /var/lib/irods-ng/provision-failed; then echo failed; elif test -f /var/lib/irods-ng/provisioned; then echo done; fi' 2>/dev/null || true)"
  if [ "$STATE" = "done" ]; then
    echo "      Guest provisioning complete!"
    break
  elif [ "$STATE" = "failed" ]; then
    echo "Error: guest provisioning failed. Last lines of /var/log/irods-ng-provision.log:"
    guest sudo tail -n 60 /var/log/irods-ng-provision.log || true
    exit 1
  fi
  if [ $(( NOW - LAST_LOG )) -ge 60 ]; then
    STEP="$(guest "sudo grep '^=== ' /var/log/irods-ng-provision.log | tail -n 1" 2>/dev/null || true)"
    echo "      ... still provisioning ($(( (NOW - START_TS) / 60 ))m $(( (NOW - START_TS) % 60 ))s elapsed) ${STEP}"
    LAST_LOG=$NOW
  fi
  sleep 10
done

# Remove the build key from the guest so the exported appliance does not trust it.
guest "sed -i '/yoda-ova-build/d' ~/.ssh/authorized_keys" || true
rm -f "$BUILD_KEY" "$BUILD_KEY.pub"

# 5. Clean shutdown, detach cloud-init ISO, and export portable OVA
echo "[6/6] Shutting down VM and exporting OVA -> $OVA_FILE ..."
VBoxManage controlvm "$VM_NAME" acpipowerbutton 2>/dev/null || true
for _ in $(seq 1 30); do
  VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q 'VMState="poweroff"' && break
  sleep 2
done
if ! VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q 'VMState="poweroff"'; then
  echo "      ACPI shutdown timed out — forcing VM poweroff..."
  VBoxManage controlvm "$VM_NAME" poweroff 2>/dev/null || true
  for _ in $(seq 1 15); do
    VBoxManage showvminfo "$VM_NAME" --machinereadable | grep -q 'VMState="poweroff"' && break
    sleep 1
  done
fi
VBoxManage storageattach "$VM_NAME" --storagectl "$STORAGE_CTL" --port 1 --device 0 --type dvddrive --medium none 2>/dev/null || true

rm -f "$OVA_FILE"
VBoxManage export "$VM_NAME" --ovf20 -o "$OVA_FILE" \
  --vsys 0 \
  --product "Yoda + DavRODS + irods-ng (Rocky Linux 9)" \
  --vendor "irods-ng" \
  --description "Rocky Linux 9 VirtualBox appliance running Yoda Portal, DavRODS WebDAV, and irods-ng."

shasum -a 256 "$OVA_FILE" > "${OVA_FILE}.sha256"
echo "=== DONE ==="
echo "  OVA:      $OVA_FILE"
echo "  SHA-256:  $(cat "${OVA_FILE}.sha256")"
echo ""
echo "Import into macOS VirtualBox:"
echo "  File -> Import Appliance -> $OVA_FILE"
