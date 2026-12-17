#!/usr/bin/env bash
# install-vm.sh — One-command installer for your dedicated $0 Oracle Cloud Always-Free Focus VM
# Run as root (sudo ./deploy/install-vm.sh) on the Focus VM after copying the focus-fortress folder.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DEST="/opt/focus-fortress"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

id -u fortress >/dev/null 2>&1 || useradd --system --home-dir "$DEST" --shell /usr/sbin/nologin fortress

mkdir -p "$DEST"/{config,data,pki}
cp "$SRC_DIR/target/release/focus-fortress" "$DEST/focus-fortress"
chmod 755 "$DEST/focus-fortress"

if [[ ! -f "$DEST/config/policy.toml" ]]; then
  if [[ -f "$SRC_DIR/config/policy.toml" ]]; then
    cp "$SRC_DIR/config/policy.toml" "$DEST/config/policy.toml"
  else
    cp "$SRC_DIR/config/policy.example.toml" "$DEST/config/policy.toml"
  fi
fi

if [[ ! -f "$DEST/fortress.env" ]]; then
  TOK=$(openssl rand -hex 24)
  echo "FORTRESS_ADMIN_TOKEN=$TOK" > "$DEST/fortress.env"
  chmod 600 "$DEST/fortress.env"
  echo "Generated admin token in $DEST/fortress.env (save this to your password manager!):"
  echo "  $TOK"
fi

chown -R fortress:fortress "$DEST"
cp "$SRC_DIR/deploy/focus-fortress.service" /etc/systemd/system/focus-fortress.service
systemctl daemon-reload
systemctl enable focus-fortress.service

echo ""
echo "Installed to $DEST."
echo "Next steps:"
echo "  1. Edit $DEST/config/policy.toml (set server_hostname + your 5 Mac desktop apps)."
echo "  2. Put your free Apple APNs Push Cert in $DEST/pki/apns.pem and $DEST/pki/apns.key."
echo "  3. Generate profiles: $DEST/focus-fortress generate-profiles --config $DEST/config/policy.toml --host <your-host> --apns-topic <topic> --pki-dir $DEST/pki --out $DEST/generated-profiles"
echo "  4. Start server: systemctl start focus-fortress && systemctl status focus-fortress"
echo "  5. Point Cloudflare Tunnel hostname -> http://127.0.0.1:8443"
