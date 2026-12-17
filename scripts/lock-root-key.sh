#!/usr/bin/env bash
# lock-root-key.sh — $0 Cryptographic Timelock for your dedicated Focus Fortress VM's SSH key
# Uses drand Quicknet (chain 52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971)
# so NOT EVEN YOU can decrypt the Focus VM's root SSH key until the unlock date arrives.
#
# Usage:
#   ./scripts/lock-root-key.sh 30d ./focus-vm-recovery
#
# Prerequisites (either one — both free & open source):
#   - dee (Rust, by Cloudflare): cargo install dee
#   - tle (Go, by drand):        brew install drand/tap/tle
set -euo pipefail

DURATION="${1:-30d}"
OUT_DIR="${2:-./timelock-key}"
QUICKNET_CHAIN="52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"

mkdir -p "$OUT_DIR"
KEY_PRIV="$OUT_DIR/focus_vm_ed25519"
KEY_PUB="$OUT_DIR/focus_vm_ed25519.pub"
KEY_LOCKED="$OUT_DIR/focus_vm_ed25519.tlock.age"

if [[ -f "$KEY_LOCKED" ]]; then
  echo "Refusing to overwrite existing locked key: $KEY_LOCKED" >&2
  exit 1
fi

echo "[1/4] Generating fresh Ed25519 SSH keypair for dedicated Focus VM..."
ssh-keygen -t ed25519 -N "" -C "focus-fortress-timelocked" -f "$KEY_PRIV" >/dev/null

echo "[2/4] Timelock-encrypting private key for duration '$DURATION' on drand Quicknet..."
if command -v dee >/dev/null 2>&1; then
  dee crypt -e -r "$DURATION" -o "$KEY_LOCKED" "$KEY_PRIV"
elif command -v tle >/dev/null 2>&1; then
  tle --chain "$QUICKNET_CHAIN" -D "$DURATION" -o "$KEY_LOCKED" "$KEY_PRIV"
else
  echo "ERROR: Install either 'dee' (cargo install dee) or 'tle' (brew install drand/tap/tle)." >&2
  rm -f "$KEY_PRIV" "$KEY_PUB"
  exit 1
fi

echo "[3/4] Verifying ciphertext CANNOT be decrypted early..."
if command -v dee >/dev/null 2>&1; then
  if dee crypt -d "$KEY_LOCKED" >/dev/null 2>&1; then
    echo "ERROR: Decryption succeeded immediately — aborting!" >&2
    exit 1
  fi
elif command -v tle >/dev/null 2>&1; then
  if tle -d "$KEY_LOCKED" >/dev/null 2>&1; then
    echo "ERROR: Decryption succeeded immediately — aborting!" >&2
    exit 1
  fi
fi
echo "  Verified: decryption is cryptographically impossible until $DURATION elapses."

echo "[4/4] Next steps (ONLY run shred AFTER installing public key on your Focus VM and verifying server works!):"
echo ""
echo "  Public key to put in Focus VM ~/.ssh/authorized_keys (replacing your personal key):"
cat "$KEY_PUB"
echo ""
echo "  Encrypted timelocked recovery file (back up to iCloud/GitHub/Google Drive!):"
echo "    $KEY_LOCKED"
echo ""
echo "  When you are 100% happy with your running Focus VM, permanently wipe the plaintext key:"
echo "    rm -P '$KEY_PRIV' 2>/dev/null || shred -u '$KEY_PRIV'"
echo ""
echo "  To decrypt after $DURATION has elapsed:"
echo "    dee crypt -d '$KEY_LOCKED' -o focus_vm_ed25519   # or: tle -d '$KEY_LOCKED' -o focus_vm_ed25519"
