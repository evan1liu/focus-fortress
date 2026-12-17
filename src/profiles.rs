use crate::policy::{EffectiveState, PolicyConfig};
use anyhow::{Context, Result};
use plist::{Dictionary, Value};
use std::collections::BTreeSet;
use std::path::Path;
use uuid::Uuid;

pub const IOS_BASE_PROFILE_ID: &str = "dev.focusfortress.ios.base";
pub const IOS_APPS_PROFILE_ID: &str = "dev.focusfortress.ios.apps";
pub const MACOS_BASE_PROFILE_ID: &str = "dev.focusfortress.macos.base";
pub const MACOS_BROWSER_PROFILE_ID: &str = "dev.focusfortress.macos.browsers";
pub const MDM_ENROLL_PROFILE_ID: &str = "dev.focusfortress.mdm.enroll";

fn dict_to_xml(dict: &Dictionary) -> Result<String> {
    let mut buf = Vec::new();
    plist::to_writer_xml(&mut buf, &Value::Dictionary(dict.clone()))
        .context("failed to serialize Apple plist XML")?;
    Ok(String::from_utf8(buf)?)
}

fn base_profile(identifier: &str, display_name: &str, desc: &str, non_removable: bool) -> Dictionary {
    let mut d = Dictionary::new();
    d.insert("PayloadType".into(), Value::String("Configuration".into()));
    d.insert("PayloadVersion".into(), Value::Integer(1.into()));
    d.insert("PayloadIdentifier".into(), Value::String(identifier.into()));
    d.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
    d.insert("PayloadDisplayName".into(), Value::String(display_name.into()));
    d.insert("PayloadDescription".into(), Value::String(desc.into()));
    d.insert("PayloadOrganization".into(), Value::String("Focus Fortress".into()));
    d.insert("PayloadRemovalDisallowed".into(), Value::Boolean(non_removable));
    d
}

fn dns_settings_payload(doh_url: &str, identifier: &str) -> Value {
    let mut dns_settings = Dictionary::new();
    dns_settings.insert("DNSProtocol".into(), Value::String("HTTPS".into()));
    dns_settings.insert("ServerURL".into(), Value::String(doh_url.into()));

    let mut connect_rule = Dictionary::new();
    connect_rule.insert("Action".into(), Value::String("Connect".into()));

    let mut p = Dictionary::new();
    p.insert("PayloadType".into(), Value::String("com.apple.dnsSettings.managed".into()));
    p.insert("PayloadVersion".into(), Value::Integer(1.into()));
    p.insert("PayloadIdentifier".into(), Value::String(identifier.into()));
    p.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
    p.insert("PayloadDisplayName".into(), Value::String("Focus Fortress Encrypted DNS".into()));
    p.insert("ProhibitDisablement".into(), Value::Boolean(true));
    p.insert("DNSSettings".into(), Value::Dictionary(dns_settings));
    p.insert("OnDemandRules".into(), Value::Array(vec![Value::Dictionary(connect_rule)]));
    Value::Dictionary(p)
}

/// Supervised iOS / iPadOS hardened base profile:
/// - Non-removable encrypted DoH DNS across Wi-Fi + 5G/LTE (`ProhibitDisablement = true`)
/// - Blocks creating/enabling third-party VPNs (`allowVPNCreation = false`)
/// - Locks automatic date & time (`forceAutomaticDateAndTime = true`)
/// - Disables iCloud Private Relay (`allowCloudPrivateRelay = false`)
/// - Disables "Erase All Content & Settings" in Settings (`allowEraseContentAndSettings = false`)
pub fn build_ios_base_profile(host: &str, device_tag: &str) -> Result<String> {
    let doh_url = format!("https://{}/dns-query/{}", host, device_tag);

    let mut restrict = Dictionary::new();
    restrict.insert("PayloadType".into(), Value::String("com.apple.applicationaccess".into()));
    restrict.insert("PayloadVersion".into(), Value::Integer(1.into()));
    restrict.insert(
        "PayloadIdentifier".into(),
        Value::String(format!("{}.restrictions", IOS_BASE_PROFILE_ID)),
    );
    restrict.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
    restrict.insert(
        "PayloadDisplayName".into(),
        Value::String("Focus Fortress Anti-Bypass Restrictions".into()),
    );
    restrict.insert("allowVPNCreation".into(), Value::Boolean(false));
    restrict.insert("forceAutomaticDateAndTime".into(), Value::Boolean(true));
    restrict.insert("allowEraseContentAndSettings".into(), Value::Boolean(false));
    restrict.insert("allowCloudPrivateRelay".into(), Value::Boolean(false));
    restrict.insert("allowSafari".into(), Value::Boolean(true));

    let mut root = base_profile(
        IOS_BASE_PROFILE_ID,
        "Focus Fortress — iOS Base Lockdown",
        "Supervised encrypted DoH DNS + anti-bypass OS restrictions (non-removable).",
        true,
    );
    root.insert(
        "PayloadContent".into(),
        Value::Array(vec![
            dns_settings_payload(&doh_url, &format!("{}.dns", IOS_BASE_PROFILE_ID)),
            Value::Dictionary(restrict),
        ]),
    );
    dict_to_xml(&root)
}

/// Dynamic Supervised iOS / iPadOS scheduled app-blocking profile (`blockedAppBundleIDs`).
/// Uses a fixed `PayloadIdentifier` so every MDM `InstallProfile` atomically replaces
/// the previous blocklist with zero downtime — hiding blocked apps without deleting data.
pub fn build_ios_app_block_profile(bundle_ids: &BTreeSet<String>) -> Result<String> {
    let mut restrict = Dictionary::new();
    restrict.insert("PayloadType".into(), Value::String("com.apple.applicationaccess".into()));
    restrict.insert("PayloadVersion".into(), Value::Integer(1.into()));
    restrict.insert(
        "PayloadIdentifier".into(),
        Value::String(format!("{}.bundleids", IOS_APPS_PROFILE_ID)),
    );
    restrict.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
    restrict.insert(
        "PayloadDisplayName".into(),
        Value::String("Focus Fortress Scheduled App Block".into()),
    );
    restrict.insert(
        "blockedAppBundleIDs".into(),
        Value::Array(bundle_ids.iter().cloned().map(Value::String).collect()),
    );

    let mut root = base_profile(
        IOS_APPS_PROFILE_ID,
        "Focus Fortress — Scheduled iOS App Restrictions",
        "Dynamically updated by Focus Fortress MDM schedule engine.",
        true,
    );
    root.insert("PayloadContent".into(), Value::Array(vec![Value::Dictionary(restrict)]));
    dict_to_xml(&root)
}

/// macOS SIP-locked base profile:
/// - Non-removable encrypted DoH DNS (`ProhibitDisablement = true`)
/// - System Extension approval + `NonRemovableSystemExtensions` for North Pole Security Santa
/// - Managed Santa preferences (`SyncBaseURL`, `ClientMode = 1` [MONITOR: enforces explicit blocks while keeping Rust/Cargo/dev tools working!])
/// - Managed Chrome/Brave/Edge `DnsOverHttpsMode = off` + always-on `URLBlocklist` (`youtube.com/shorts*`, etc.)
pub fn build_macos_base_profile(policy: &PolicyConfig, host: &str) -> Result<String> {
    let doh_url = format!("https://{}/dns-query/mac", host);
    let santa_url = format!("https://{}/santa", host);

    // 1. System Extension Policy (NonRemovableSystemExtensions for Santa)
    let mut allowed_exts = Dictionary::new();
    allowed_exts.insert(
        policy.santa_team_id.clone(),
        Value::Array(vec![Value::String(policy.santa_extension_bundle_id.clone())]),
    );
    let mut non_removable_exts = Dictionary::new();
    non_removable_exts.insert(
        policy.santa_team_id.clone(),
        Value::Array(vec![Value::String(policy.santa_extension_bundle_id.clone())]),
    );

    let mut sysext = Dictionary::new();
    sysext.insert("PayloadType".into(), Value::String("com.apple.system-extension-policy".into()));
    sysext.insert("PayloadVersion".into(), Value::Integer(1.into()));
    sysext.insert("PayloadIdentifier".into(), Value::String(format!("{}.sysext", MACOS_BASE_PROFILE_ID)));
    sysext.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
    sysext.insert("PayloadDisplayName".into(), Value::String("Santa Non-Removable System Extension".into()));
    sysext.insert("AllowUserOverrides".into(), Value::Boolean(false));
    sysext.insert("AllowedSystemExtensions".into(), Value::Dictionary(allowed_exts));
    sysext.insert("NonRemovableSystemExtensions".into(), Value::Dictionary(non_removable_exts.clone()));
    sysext.insert("NonRemovableFromUISystemExtensions".into(), Value::Dictionary(non_removable_exts));

    // 2. Managed Santa Preferences (`com.northpolesec.santa`)
    let mut santa_prefs = Dictionary::new();
    santa_prefs.insert("PayloadType".into(), Value::String("com.northpolesec.santa".into()));
    santa_prefs.insert("PayloadVersion".into(), Value::Integer(1.into()));
    santa_prefs.insert("PayloadIdentifier".into(), Value::String(format!("{}.santa", MACOS_BASE_PROFILE_ID)));
    santa_prefs.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
    santa_prefs.insert("PayloadDisplayName".into(), Value::String("Focus Fortress Santa Configuration".into()));
    santa_prefs.insert("SyncBaseURL".into(), Value::String(santa_url));
    // ClientMode 1 = MONITOR: blocks every explicit BLOCKLIST rule while allowing all dev binaries!
    santa_prefs.insert("ClientMode".into(), Value::Integer(1.into()));
    santa_prefs.insert("FullSyncInterval".into(), Value::Integer(60.into()));
    santa_prefs.insert("EnableBundles".into(), Value::Boolean(true));
    santa_prefs.insert("FailClosed".into(), Value::Boolean(false));

    // 3. Managed Browser DoH disablement (force Chrome/Brave/Edge to use our SIP-locked system DoH)
    let mut browser_payloads = Vec::new();
    for (domain, label) in [
        ("com.google.Chrome", "Chrome Anti-Bypass Policy"),
        ("com.brave.Browser", "Brave Anti-Bypass Policy"),
        ("com.microsoft.edgemac", "Edge Anti-Bypass Policy"),
    ] {
        let mut bp = Dictionary::new();
        bp.insert("PayloadType".into(), Value::String(domain.into()));
        bp.insert("PayloadVersion".into(), Value::Integer(1.into()));
        bp.insert(
            "PayloadIdentifier".into(),
            Value::String(format!("{}.browser.{}", MACOS_BASE_PROFILE_ID, domain)),
        );
        bp.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
        bp.insert("PayloadDisplayName".into(), Value::String(label.into()));
        // Prevent browser's internal DoH from bypassing our locked OS DoH!
        bp.insert("DnsOverHttpsMode".into(), Value::String("off".into()));
        // Permanent 24/7 URL-path blocks (e.g. youtube.com/shorts*)
        let permanent_patterns: Vec<Value> = policy
            .blocklists
            .get("short_form_videos")
            .map(|b| b.url_patterns.iter().cloned().map(Value::String).collect())
            .unwrap_or_default();
        if !permanent_patterns.is_empty() {
            bp.insert("URLBlocklist".into(), Value::Array(permanent_patterns));
        }
        browser_payloads.push(Value::Dictionary(bp));
    }

    let mut content = vec![
        dns_settings_payload(&doh_url, &format!("{}.dns", MACOS_BASE_PROFILE_ID)),
        Value::Dictionary(sysext),
        Value::Dictionary(santa_prefs),
    ];
    content.extend(browser_payloads);

    let mut root = base_profile(
        MACOS_BASE_PROFILE_ID,
        "Focus Fortress — macOS SIP-Locked Base",
        "SIP-protected DoH DNS + Non-Removable North Pole Security Santa + Browser Policy.",
        true,
    );
    root.insert("PayloadScope".into(), Value::String("System".into()));
    root.insert("PayloadContent".into(), Value::Array(content));
    dict_to_xml(&root)
}

/// Dynamic macOS browser URLBlocklist profile (pushed on schedule changes via MDM).
pub fn build_macos_browser_profile(eff: &EffectiveState) -> Result<String> {
    let patterns: Vec<Value> = eff
        .blocked_url_patterns
        .iter()
        .cloned()
        .map(Value::String)
        .collect();

    let mut content = Vec::new();
    for (domain, label) in [
        ("com.google.Chrome", "Chrome Scheduled URLBlocklist"),
        ("com.brave.Browser", "Brave Scheduled URLBlocklist"),
        ("com.microsoft.edgemac", "Edge Scheduled URLBlocklist"),
    ] {
        let mut bp = Dictionary::new();
        bp.insert("PayloadType".into(), Value::String(domain.into()));
        bp.insert("PayloadVersion".into(), Value::Integer(1.into()));
        bp.insert(
            "PayloadIdentifier".into(),
            Value::String(format!("{}.{}", MACOS_BROWSER_PROFILE_ID, domain)),
        );
        bp.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
        bp.insert("PayloadDisplayName".into(), Value::String(label.into()));
        bp.insert("DnsOverHttpsMode".into(), Value::String("off".into()));
        bp.insert("URLBlocklist".into(), Value::Array(patterns.clone()));
        content.push(Value::Dictionary(bp));
    }

    let mut root = base_profile(
        MACOS_BROWSER_PROFILE_ID,
        "Focus Fortress — macOS Scheduled URL Blocklist",
        "Dynamically updated browser URLBlocklist (supports subpaths like youtube.com/shorts*).",
        true,
    );
    root.insert("PayloadScope".into(), Value::String("System".into()));
    root.insert("PayloadContent".into(), Value::Array(content));
    dict_to_xml(&root)
}

/// Generates an Apple MDM Enrollment `.mobileconfig` with embedded PKCS#12 device identity
/// and `SignMessage = true` so it works cleanly over standard HTTPS / Cloudflare Tunnel.
pub fn build_mdm_enrollment_profile(
    host: &str,
    apns_topic: &str,
    p12_bytes: &[u8],
    p12_password: &str,
    device_label: &str,
) -> Result<String> {
    let cert_uuid = Uuid::new_v4().to_string().to_uppercase();

    let mut pkcs12 = Dictionary::new();
    pkcs12.insert("PayloadType".into(), Value::String("com.apple.security.pkcs12".into()));
    pkcs12.insert("PayloadVersion".into(), Value::Integer(1.into()));
    pkcs12.insert(
        "PayloadIdentifier".into(),
        Value::String(format!("{}.identity.{}", MDM_ENROLL_PROFILE_ID, device_label)),
    );
    pkcs12.insert("PayloadUUID".into(), Value::String(cert_uuid.clone()));
    pkcs12.insert(
        "PayloadDisplayName".into(),
        Value::String(format!("Focus Fortress Identity ({})", device_label)),
    );
    pkcs12.insert("PayloadCertificateFileName".into(), Value::String(format!("{}.p12", device_label)));
    pkcs12.insert("Password".into(), Value::String(p12_password.into()));
    pkcs12.insert("PayloadContent".into(), Value::Data(p12_bytes.to_vec()));

    let mut mdm = Dictionary::new();
    mdm.insert("PayloadType".into(), Value::String("com.apple.mdm".into()));
    mdm.insert("PayloadVersion".into(), Value::Integer(1.into()));
    mdm.insert(
        "PayloadIdentifier".into(),
        Value::String(format!("{}.mdm", MDM_ENROLL_PROFILE_ID)),
    );
    mdm.insert("PayloadUUID".into(), Value::String(Uuid::new_v4().to_string().to_uppercase()));
    mdm.insert("PayloadDisplayName".into(), Value::String("Focus Fortress MDM".into()));
    mdm.insert("ServerURL".into(), Value::String(format!("https://{}/mdm/connect", host)));
    mdm.insert("CheckInURL".into(), Value::String(format!("https://{}/mdm/checkin", host)));
    mdm.insert("Topic".into(), Value::String(apns_topic.into()));
    mdm.insert("SignMessage".into(), Value::Boolean(true));
    mdm.insert("CheckOutWhenRemoved".into(), Value::Boolean(true));
    mdm.insert("IdentityCertificateUUID".into(), Value::String(cert_uuid));
    mdm.insert("AccessRights".into(), Value::Integer(8191.into()));
    mdm.insert(
        "ServerCapabilities".into(),
        Value::Array(vec![Value::String("com.apple.mdm.per-user-connections".into())]),
    );

    let mut root = base_profile(
        MDM_ENROLL_PROFILE_ID,
        &format!("Focus Fortress MDM Enrollment ({})", device_label),
        "Enrolls this device into your personal $0 Focus Fortress MDM server.",
        true,
    );
    root.insert(
        "PayloadContent".into(),
        Value::Array(vec![Value::Dictionary(pkcs12), Value::Dictionary(mdm)]),
    );
    dict_to_xml(&root)
}

/// Wraps an XML `.mobileconfig` inside an Apple MDM `InstallProfile` command plist.
pub fn build_install_profile_command(command_uuid: &str, profile_xml: &str) -> Result<String> {
    let mut cmd = Dictionary::new();
    cmd.insert("RequestType".into(), Value::String("InstallProfile".into()));
    cmd.insert("Payload".into(), Value::Data(profile_xml.as_bytes().to_vec()));

    let mut root = Dictionary::new();
    root.insert("CommandUUID".into(), Value::String(command_uuid.into()));
    root.insert("Command".into(), Value::Dictionary(cmd));
    dict_to_xml(&root)
}

/// Builds an Apple MDM `InstalledApplicationList` command plist to auto-discover
/// every exact app Bundle ID installed on your enrolled iPhone / iPad.
pub fn build_installed_apps_command(command_uuid: &str) -> Result<String> {
    let mut cmd = Dictionary::new();
    cmd.insert("RequestType".into(), Value::String("InstalledApplicationList".into()));
    cmd.insert("ManagedAppsOnly".into(), Value::Boolean(false));

    let mut root = Dictionary::new();
    root.insert("CommandUUID".into(), Value::String(command_uuid.into()));
    root.insert("Command".into(), Value::Dictionary(cmd));
    dict_to_xml(&root)
}

/// Builds an Apple MDM `DeviceInformation` command plist.
pub fn build_device_info_command(command_uuid: &str) -> Result<String> {
    let mut cmd = Dictionary::new();
    cmd.insert("RequestType".into(), Value::String("DeviceInformation".into()));
    cmd.insert(
        "Queries".into(),
        Value::Array(
            ["DeviceName", "OSVersion", "ModelName", "ProductName", "IsSupervised"]
                .into_iter()
                .map(|s| Value::String(s.into()))
                .collect(),
        ),
    );

    let mut root = Dictionary::new();
    root.insert("CommandUUID".into(), Value::String(command_uuid.into()));
    root.insert("Command".into(), Value::Dictionary(cmd));
    dict_to_xml(&root)
}

/// Generates a local private CA (if missing) and a per-device PKCS#12 certificate via `openssl`.
pub fn generate_device_p12(ca_dir: &Path, device_name: &str, password: &str) -> Result<Vec<u8>> {
    use std::process::Command;
    std::fs::create_dir_all(ca_dir)?;
    let ca_key = ca_dir.join("ca.key");
    let ca_crt = ca_dir.join("ca.crt");

    if !ca_key.exists() || !ca_crt.exists() {
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "3650",
                "-subj",
                "/CN=Focus Fortress Private MDM CA",
                "-keyout",
            ])
            .arg(&ca_key)
            .arg("-out")
            .arg(&ca_crt)
            .status()
            .context("failed to run openssl to create MDM CA")?;
        anyhow::ensure!(status.success(), "openssl CA generation failed");
    }

    let dev_key = ca_dir.join(format!("{}.key", device_name));
    let dev_csr = ca_dir.join(format!("{}.csr", device_name));
    let dev_crt = ca_dir.join(format!("{}.crt", device_name));
    let dev_p12 = ca_dir.join(format!("{}.p12", device_name));

    let s1 = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN=focus-fortress-{}", device_name),
            "-keyout",
        ])
        .arg(&dev_key)
        .arg("-out")
        .arg(&dev_csr)
        .status()?;
    anyhow::ensure!(s1.success(), "openssl device CSR failed");

    let s2 = Command::new("openssl")
        .args(["x509", "-req", "-days", "1825", "-CAcreateserial", "-in"])
        .arg(&dev_csr)
        .arg("-CA")
        .arg(&ca_crt)
        .arg("-CAkey")
        .arg(&ca_key)
        .arg("-out")
        .arg(&dev_crt)
        .status()?;
    anyhow::ensure!(s2.success(), "openssl device cert signing failed");

    let s3 = Command::new("openssl")
        .args(["pkcs12", "-export", "-legacy", "-in"])
        .arg(&dev_crt)
        .arg("-inkey")
        .arg(&dev_key)
        .arg("-certfile")
        .arg(&ca_crt)
        .arg("-passout")
        .arg(format!("pass:{}", password))
        .arg("-out")
        .arg(&dev_p12)
        .status();
    // Fallback without -legacy on older OpenSSL 1.1
    let ok = match s3 {
        Ok(st) if st.success() => true,
        _ => Command::new("openssl")
            .args(["pkcs12", "-export", "-in"])
            .arg(&dev_crt)
            .arg("-inkey")
            .arg(&dev_key)
            .arg("-certfile")
            .arg(&ca_crt)
            .arg("-passout")
            .arg(format!("pass:{}", password))
            .arg("-out")
            .arg(&dev_p12)
            .status()?
            .success(),
    };
    anyhow::ensure!(ok, "openssl pkcs12 export failed");

    Ok(std::fs::read(&dev_p12)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::RuntimeOverrides;
    use chrono::Utc;

    #[test]
    fn test_profiles_are_valid_apple_xml_plists() {
        let p = PolicyConfig::load(Path::new("config/policy.example.toml")).unwrap();
        let eff = p.evaluate(Utc::now(), &RuntimeOverrides::default());

        let ios_base = build_ios_base_profile("focus.example.com", "iphone").unwrap();
        let v1: Value = plist::from_bytes(ios_base.as_bytes()).unwrap();
        assert!(ios_base.contains("ProhibitDisablement"));
        assert!(ios_base.contains("allowVPNCreation"));
        assert!(ios_base.contains("PayloadRemovalDisallowed"));
        assert!(v1.as_dictionary().is_some());

        let ios_apps = build_ios_app_block_profile(&eff.blocked_ios_bundle_ids).unwrap();
        let v2: Value = plist::from_bytes(ios_apps.as_bytes()).unwrap();
        assert!(ios_apps.contains("blockedAppBundleIDs"));
        assert!(v2.as_dictionary().is_some());

        let mac_base = build_macos_base_profile(&p, "focus.example.com").unwrap();
        let v3: Value = plist::from_bytes(mac_base.as_bytes()).unwrap();
        assert!(mac_base.contains("NonRemovableSystemExtensions"));
        assert!(mac_base.contains("ZMCG7MLDV9"));
        assert!(mac_base.contains("youtube.com/shorts*"));
        assert!(v3.as_dictionary().is_some());

        let cmd = build_install_profile_command("CMD-123", &ios_apps).unwrap();
        let v4: Value = plist::from_bytes(cmd.as_bytes()).unwrap();
        assert!(cmd.contains("InstallProfile"));
        assert!(v4.as_dictionary().is_some());
    }
}
