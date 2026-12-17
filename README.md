# Focus Fortress ($0 Pure Self-Hosted)

A single-binary Rust server that replaces paid focus blockers (Freedom.to, Tech Lockdown, Cold Turkey) with **OS-kernel-level, bypass-proof enforcement** across **iPhone, iPad, macOS, and Windows** for **$0/month, $0 upfront**.

## What It Replaces & Why It's Unbypassable
| Layer | Device | Mechanism | Why You Can't Toggle It Off |
|---|---|---|---|
| **Supervised Encrypted DoH DNS** | iPhone, iPad, macOS | `com.apple.dnsSettings.managed` (`ProhibitDisablement=true`) + `/dns-query` | Toggle removed in iOS Settings; protected by SIP on macOS (`sudo profiles remove` fails). Clamps scheduled-domain TTLs to 30s & blocks iCloud Private Relay / browser DoH canaries. |
| **Scheduled iOS App Vanishing** | iPhone, iPad | Native Apple MDM (`PUT /mdm/checkin`, `/mdm/connect` + APNs HTTP/2 push) | Pushes `blockedAppBundleIDs` on schedule so distracting apps vanish during focus hours and reappear during your dedicated free window (logins/data intact). `allowVPNCreation=false`, `forceAutomaticDateAndTime=true`. |
| **macOS Desktop Apps** | macOS | Open-source North Pole Security **Santa** (`POST /santa/*`) | Locked via MDM `NonRemovableSystemExtensions` (`sudo kill` / `systemextensionsctl uninstall` fails!). Runs in `MONITOR` mode so dev tools (Rust/Cargo/VS Code) work normally while blocked desktop apps are strictly denied during focus sessions. |
| **Sub-Path URL Blocking** | macOS, Windows | Managed Browser `URLBlocklist` (`youtube.com/shorts*`, etc.) + `DnsOverHttpsMode=off` | SIP-locked MDM profile on macOS; HKLM Group Policy on Windows. |
| **Zero Self-Bypass Control Plane** | Cloud VM | Tighten-only dashboard (`48h` cooldown / narrow weekly edit window) + `drand` Quicknet timelocked SSH key | You can always tighten immediately; loosening waits 48 hours, and even the Focus VM's root SSH key is cryptographically un-decryptable until the target date. |

## Quick Start
```bash
# Copy the example policy and customize your blocklists & schedules
cp config/policy.example.toml config/policy.toml

# Run unit tests
cargo test

# Simulate any timestamp against your schedules
cargo run -- status --config config/policy.example.toml --at "2026-12-17 17:30"
cargo run -- status --config config/policy.example.toml --at "2026-12-17 19:00"
cargo run -- status --config config/policy.example.toml --at "2026-12-17 02:30"

# Generate all Apple .mobileconfig profiles (iPhone, iPad, macOS + PKCS#12 MDM enrollment)
cargo run -- generate-profiles \
  --config config/policy.toml \
  --host focus.yourdomain.com \
  --apns-topic com.apple.mgmt.External.<your-uid> \
  --out ./generated-profiles

# Run the unified server
cargo run --release -- serve --config config/policy.toml --bind 127.0.0.1:8443
```

See [deploy/ENROLLMENT_GUIDE.md](deploy/ENROLLMENT_GUIDE.md) for the step-by-step Always-Free Cloud VM, Apple APNs Push Cert, macOS (zero wipe), iPhone/iPad Supervised Mode, and `drand` timelock setup.
