# Focus Fortress ($0 Pure Self-Hosted) — Enrollment & Hardening Guide

Total ongoing cost: **$0/month, $0 upfront** (cancel Freedom Premium once verified).

## Architecture Overview
One lean Rust binary (`focus-fortress`) runs on a **dedicated Oracle Cloud Always-Free VM** behind **Cloudflare Tunnel** (`https://focus.<yourdomain>`) and speaks all 4 protocols:
1. **Scheduled Encrypted DoH DNS** (`/dns-query/{device}`): Enforces recurring focus schedules in your IANA timezone, blocks Apple Private Relay + browser DoH canaries, clamps scheduled-domain TTLs to **30s**, and always preserves Apple APNs/MDM infra during full-internet blackout windows.
2. **Native Apple MDM Server** (`/mdm/checkin`, `/mdm/connect` + APNs HTTP/2 Push): Dynamically pushes/removes `blockedAppBundleIDs` on Supervised iPhone & iPad so distracting apps vanish during focus hours and reappear during your dedicated free window (logins/data 100% preserved).
3. **Open-Source Santa Sync Server** (`/santa/*`): Syncs with free **North Pole Security Santa** on macOS (locked via MDM `NonRemovableSystemExtensions` so even `sudo` cannot kill or uninstall it!) to block local desktop apps during scheduled sessions while keeping dev tools working.
4. **Tighten-Only Control Plane** (`/` & `/api/*`): Add domains/apps or start locked ad-hoc sessions anytime; removing anything requires the narrow weekly edit window or a mandatory **48-hour cooldown**.

---

## Step 1: Dedicated Free Cloud Host + HTTPS Tunnel (~10 min)
> **Important for zero self-bypass:** Deploy on a **separate Oracle Cloud Always-Free VM** (NOT your daily dev VM where you keep root SSH), so locking the Focus VM's SSH key never interferes with your work!

1. Copy `config/policy.example.toml` to `config/policy.toml` and customize your blocklists and schedules.
2. Copy the compiled `focus-fortress` binary + `config/policy.toml` to `/opt/focus-fortress/` on the Focus VM.
3. Point a Cloudflare Tunnel hostname (`focus.<yourdomain>`) to `http://127.0.0.1:8443`:
   - In Cloudflare Dashboard → Security → WAF, add a **Skip** rule for hostname `focus.<yourdomain>` so Cloudflare Bot Fight Mode never challenges Apple's `mdmclient` / `profiled` / `santasyncservice` agents.
4. Set `server_hostname = "focus.<yourdomain>"` in `config/policy.toml`.

---

## Step 2: Free Apple MDM APNs Push Certificate (~3 min)
Apple requires a free MDM Push Certificate (renewed once per year) to wake iPhone/iPad/Mac over cellular/Wi-Fi at schedule boundaries:
1. Create a free Apple MDM Push CSR (e.g., via your Apple Developer account or `mdmcert.download` free signed vendor CSR).
2. Upload the CSR at **[identity.apple.com/pushcert](https://identity.apple.com/pushcert)** (free with your Apple ID) and download `MDM_..._Certificate.pem`.
3. Place `apns.pem` and `apns.key` in `/opt/focus-fortress/pki/` and verify the topic:
   ```bash
   ./focus-fortress verify-apns --cert pki/apns.pem
   # Output: APNs MDM Topic: com.apple.mgmt.External.xxxxxxxx-xxxx-...
   ```
4. Generate all signed device identities & `.mobileconfig` profiles in one command:
   ```bash
   ./focus-fortress generate-profiles \
     --config config/policy.toml \
     --host focus.<yourdomain> \
     --apns-topic com.apple.mgmt.External.xxxxxxxx \
     --out ./generated-profiles
   ```

---

## Step 3: macOS — Zero Wipe (~10 min)
1. Extract exact Santa identifiers for your local Mac desktop apps:
   ```bash
   ./scripts/mac-inspect-apps.sh /Applications/Discord.app ...
   ```
   Paste the output into `config/policy.toml` under `[blocklists.desktop_apps]`.
2. Install free open-source **North Pole Security Santa** (`https://github.com/northpolesec/santa/releases`, `.pkg` installer).
3. Double-click `00-mdm-enroll-macbook-air.mobileconfig` → **System Settings → General → Device Management** → Install & Approve.
4. Your Focus Server automatically pushes:
   - `01-macos-sip-locked-base` (SIP-protected DoH DNS + `NonRemovableSystemExtensions` locking Santa + Chrome/Brave/Edge `DnsOverHttpsMode=off` + `youtube.com/shorts*` permanent block)
   - `02-macos-browsers-current` (scheduled URL blocklist)
5. Verify: `sudo profiles remove -identifier dev.focusfortress.macos.base` **fails** (protected by SIP!), and `santactl status` shows synced `MONITOR` mode.

---

## Step 4: iPhone & iPad — Supervised Mode (~45 min one-time)
Apple requires Supervised Mode to disable VPN/DNS/Screen Time toggles at the OS level:
1. Back up your iPhone (and iPad) via **Finder** (encrypted local backup) or **iCloud** first!
2. Open free **Apple Configurator** (Mac App Store) on your Mac and connect your iPhone/iPad via USB.
3. Click **Prepare** → **Manual Configuration**:
   - Check **Supervise devices**
   - Uncheck *Allow devices to pair with other computers* (optional extra hardening)
   - Add your Focus Fortress MDM enrollment profile (`00-mdm-enroll-iphone.mobileconfig`) or install it right after Setup Assistant completes.
4. Restore your backup/iCloud data. Once connected, your Focus Server automatically pushes:
   - Non-removable DoH DNS (`ProhibitDisablement = true`, works on Wi-Fi + 5G/LTE)
   - `allowVPNCreation = false`, `forceAutomaticDateAndTime = true`, `allowCloudPrivateRelay = false`, `allowEraseContentAndSettings = false`
   - `InstalledApplicationList` → open your Focus Fortress dashboard to see **every exact Bundle ID** on your iPhone/iPad and add apps to your blocklist in 1 click!
   - Dynamic `blockedAppBundleIDs` → blocked apps automatically vanish during focus sessions and return during your free window!

---

## Step 5: Lock the Focus VM's Root Key for $0 (Zero Self-Bypass)
Once everything is verified working for 24 hours:
```bash
./scripts/lock-root-key.sh 30d ./timelock-key
```
1. Put `timelock-key/focus_vm_ed25519.pub` into the Focus VM's `~/.ssh/authorized_keys` (removing your everyday SSH key).
2. Back up `timelock-key/focus_vm_ed25519.tlock.age` to iCloud Drive / GitHub / Google Drive.
3. Shred the plaintext `timelock-key/focus_vm_ed25519` private key.
4. Even if you change your mind at 2 AM, **it is cryptographically impossible** to decrypt the SSH key until the drand Quicknet round arrives 30 days later!
