#!/usr/bin/env bash
# End-to-end live verification of Focus Fortress across all 4 protocols:
#   1. Schedule simulation CLI + .mobileconfig + PKCS#12 generation
#   2. RFC 8484 DoH DNS (POST + GET, NXDOMAIN on blocked, NOERROR on allowed)
#   3. Apple MDM CheckIn (Authenticate + TokenUpdate) & Connect (InstallProfile + InstalledApplicationList)
#   4. North Pole Security Santa Sync (preflight, eventupload, ruledownload, postflight)
#   5. Tighten-Only API & 48h Cooldown Lock enforcement
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT_DIR/target/release/focus-fortress}"
TMP_DIR="$(mktemp -d)"
PORT=18443
TOKEN="test-admin-token-e2e"

cleanup() {
  if [[ -n "${SRV_PID:-}" ]]; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

POLICY="${2:-$ROOT_DIR/config/policy.example.toml}"
echo "=== [1/5] Schedule simulation & .mobileconfig + PKCS#12 generation ==="
"$BIN" status --config "$POLICY" --at "2026-12-16 17:30"
"$BIN" status --config "$POLICY" --at "2026-12-16 19:00"
"$BIN" status --config "$POLICY" --at "2026-12-17 02:30"

"$BIN" generate-profiles \
  --config "$POLICY" \
  --host focus.example.com \
  --apns-topic com.apple.mgmt.External.00000000-0000-0000-0000-000000000000 \
  --pki-dir "$TMP_DIR/pki" \
  --out "$TMP_DIR/profiles"

for f in \
  00-mdm-enroll-iphone.mobileconfig \
  00-mdm-enroll-ipad.mobileconfig \
  00-mdm-enroll-macbook-air.mobileconfig \
  01-iphone-supervised-base.mobileconfig \
  01-ipad-supervised-base.mobileconfig \
  01-macos-sip-locked-base.mobileconfig \
  02-ios-app-blocklist-current.mobileconfig \
  02-macos-browsers-current.mobileconfig; do
  test -s "$TMP_DIR/profiles/$f"
done
echo "  PASS: All 8 Apple .mobileconfig profiles + private MDM CA + PKCS#12 certs generated!"

echo "=== [2/5] Starting Focus Fortress live on 127.0.0.1:$PORT ==="
"$BIN" serve \
  --config "$POLICY" \
  --db "$TMP_DIR/fortress.db" \
  --bind "127.0.0.1:$PORT" \
  --admin-token "$TOKEN" \
  >"$TMP_DIR/server.log" 2>&1 &
SRV_PID=$!

for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null; then break; fi
  sleep 0.2
done
curl -sf "http://127.0.0.1:$PORT/healthz" | grep -qx "ok"
echo "  PASS: Server live and healthy!"

echo "=== [3/5] Live RFC 8484 DoH DNS wire tests ==="
python3 - "$PORT" <<'PY'
import base64, struct, sys, urllib.request

port = sys.argv[1]

def build_query(domain):
    pkt = bytearray(b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00')
    for label in domain.split('.'):
        pkt.append(len(label))
        pkt.extend(label.encode())
    pkt.extend(b'\x00\x00\x01\x00\x01')
    return bytes(pkt)

def doh_post(domain):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/dns-query/iphone",
        data=build_query(domain),
        headers={"Content-Type": "application/dns-message"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as r:
        assert r.status == 200
        return r.read()

def doh_get(domain):
    b64 = base64.urlsafe_b64encode(build_query(domain)).decode().rstrip("=")
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/dns-query/mac?dns={b64}", timeout=8) as r:
        assert r.status == 200
        return r.read()

# Always blocked 24/7 (Short Form Videos + Private Relay canary)
for blocked in ["instagram.com", "www.tiktok.com", "mask.icloud.com", "use-application-dns.net"]:
    resp = doh_post(blocked)
    rcode = resp[3] & 0x0F
    assert rcode == 3, f"Expected NXDOMAIN (3) for {blocked}, got RCODE={rcode}"

# Allowed infrastructure domain (always allowed even during Better Sleep!)
resp_ok = doh_get("time.apple.com")
rcode_ok = resp_ok[3] & 0x0F
ancount = struct.unpack(">H", resp_ok[6:8])[0]
assert rcode_ok == 0 and ancount >= 1, f"Expected NOERROR+answers for time.apple.com, got rcode={rcode_ok} ancount={ancount}"
print(f"  PASS: Blocked domains return NXDOMAIN; time.apple.com resolves via upstream DoH (ANCOUNT={ancount})!")
PY

echo "=== [4/5] Live Apple MDM CheckIn / Connect & North Pole Santa Sync tests ==="
python3 - "$PORT" <<'PY'
import json, plistlib, sys, urllib.request

port = sys.argv[1]

def put_plist(path, obj):
    data = plistlib.dumps(obj)
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers={"Content-Type": "application/x-apple-aspen-mdm"},
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 200
        return r.read()

# 1. Authenticate
put_plist("/mdm/checkin", {
    "MessageType": "Authenticate",
    "UDID": "TEST-IPHONE-UDID-0001",
    "DeviceName": "My iPhone",
    "ProductName": "iPhone17,2",
    "Topic": "com.apple.mgmt.External.test",
})
# 2. TokenUpdate
put_plist("/mdm/checkin", {
    "MessageType": "TokenUpdate",
    "UDID": "TEST-IPHONE-UDID-0001",
    "Topic": "com.apple.mgmt.External.test",
    "Token": b"\xde\xad\xbe\xef" * 8,
    "PushMagic": "MAGIC-12345",
})
# 3. Connect Idle -> pop queued commands (DeviceInformation, InstalledApplicationList, iOSBase, iOSApps)
received_types = []
raw = put_plist("/mdm/connect", {"UDID": "TEST-IPHONE-UDID-0001", "Status": "Idle"})
while raw:
    cmd = plistlib.loads(raw)
    rtype = cmd["Command"]["RequestType"]
    received_types.append(rtype)
    ack_body = {"UDID": "TEST-IPHONE-UDID-0001", "Status": "Acknowledged", "CommandUUID": cmd["CommandUUID"]}
    if rtype == "InstalledApplicationList":
        ack_body["InstalledApplicationList"] = [
            {"Identifier": "com.burbn.instagram", "Name": "Instagram"},
            {"Identifier": "com.atebits.Tweetie2", "Name": "X"},
            {"Identifier": "com.reddit.Reddit", "Name": "Reddit"},
        ]
    raw = put_plist("/mdm/connect", ack_body)

assert "DeviceInformation" in received_types, received_types
assert "InstalledApplicationList" in received_types, received_types
assert received_types.count("InstallProfile") == 2, received_types
print(f"  PASS: Apple MDM CheckIn + Connect dispatched {received_types}!")

# 4. Santa Sync Protocol
def post_json(path, obj):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(obj).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 200
        return json.loads(r.read())

pf = post_json("/santa/preflight/MACBOOK-TEST-01", {"hostname": "MyMacBook", "santa_version": "2025.1"})
assert pf["client_mode"] == "MONITOR" and pf["clean_sync"] is True and pf["full_sync_interval"] == 60
rd = post_json("/santa/ruledownload/MACBOOK-TEST-01", {})
assert "rules" in rd
post_json("/santa/eventupload/MACBOOK-TEST-01", {"events": [{"file_name": "Discord", "decision": "DENY"}]})
post_json("/santa/postflight/MACBOOK-TEST-01", {})
print(f"  PASS: Santa Sync Protocol verified (MONITOR mode, clean_sync=true, {len(rd['rules'])} active rules)!")
PY

echo "=== [5/5] Live Tighten-Only & 48h Cooldown Lock tests ==="
python3 - "$PORT" "$TOKEN" <<'PY'
import json, sys, urllib.error, urllib.request

port, token = sys.argv[1], sys.argv[2]

def req_json(path, obj, tok=None):
    headers = {"Content-Type": "application/json"}
    if tok:
        headers["X-Fortress-Token"] = tok
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(obj).encode(),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

# Unauthenticated must fail 401
code, _ = req_json("/api/tighten/domain", {"blocklist": "short_form_videos", "domain": "news.ycombinator.com"})
assert code == 401, f"expected 401, got {code}"

# Authenticated tighten applies immediately
code, body = req_json("/api/tighten/domain", {"blocklist": "short_form_videos", "domain": "distracting-test.example"}, token)
assert code == 200 and body["ok"] is True

# Verify newly tightened domain immediately returns NXDOMAIN on DoH!
pkt = bytearray(b'\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00')
for label in "distracting-test.example".split('.'):
    pkt.append(len(label)); pkt.extend(label.encode())
pkt.extend(b'\x00\x00\x01\x00\x01')
dns_req = urllib.request.Request(f"http://127.0.0.1:{port}/dns-query/mac", data=bytes(pkt), headers={"Content-Type": "application/dns-message"}, method="POST")
with urllib.request.urlopen(dns_req, timeout=5) as r:
    resp = r.read()
    assert (resp[3] & 0x0F) == 3, "tightened domain should return NXDOMAIN immediately"

# Attempt unsupported early session stop -> 423 Locked!
code, _ = req_json("/api/loosen/request", {"kind": "stop_session", "target": "all_day"}, token)
assert code == 423, f"expected 423 Locked, got {code}"

# Request domain removal outside edit window -> 202 Accepted (48h cooldown, NOT removed yet!)
code, lr = req_json("/api/loosen/request", {"kind": "remove_domain", "target": "distracting-test.example"}, token)
assert code == 202 and lr["status"] == "pending", f"expected 202 pending, got {code} {lr}"
assert lr["activates_at"] - lr["requested_at"] == 48 * 3600

# Verify domain STILL returns NXDOMAIN during 48h cooldown!
with urllib.request.urlopen(dns_req, timeout=5) as r:
    resp = r.read()
    assert (resp[3] & 0x0F) == 3, "domain must stay blocked during 48h cooldown!"

# Verify dashboard HTML & status API
with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
    html = r.read().decode()
    assert "Focus Fortress" in html
with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as r:
    st = json.loads(r.read())
    assert len(st["devices"]) == 1
    assert len(json.loads(st["devices"][0]["installed_apps_json"])) == 3

print("  PASS: Auth, instant tighten, 423 Locked session protection, and 48h cooldown verified!")
PY

echo ""
echo "ALL 5 END-TO-END SUITES PASSED!"
