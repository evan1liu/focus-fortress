use crate::AppState;
use crate::db::DeviceRecord;
use crate::policy::EffectiveState;
use crate::profiles;
use anyhow::{Context, Result, anyhow};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use plist::Value;
use serde::Serialize;
use std::path::Path;
use std::process::{Command, Stdio};
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Clone)]
pub struct ApnsClient {
    http: reqwest::Client,
    topic: String,
}

impl ApnsClient {
    /// Builds an HTTP/2 mTLS APNs client from a combined PEM (cert + private key) or separate cert/key PEMs.
    pub fn from_pem_files(cert_path: &Path, key_path: &Path, topic: String) -> Result<Self> {
        let mut combined = std::fs::read(cert_path)
            .with_context(|| format!("failed to read APNs cert {}", cert_path.display()))?;
        combined.push(b'\n');
        combined.extend(
            std::fs::read(key_path)
                .with_context(|| format!("failed to read APNs key {}", key_path.display()))?,
        );
        let identity = reqwest::Identity::from_pem(&combined)
            .context("failed to parse APNs PEM identity (cert + key)")?;
        let http = reqwest::Client::builder()
            .http2_prior_knowledge()
            .identity(identity)
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .context("failed to build APNs HTTP/2 client")?;
        Ok(Self { http, topic })
    }

    pub async fn wake_device(&self, token_hex: &str, push_magic: &str, topic_override: &str) -> Result<()> {
        if token_hex.is_empty() || push_magic.is_empty() {
            return Err(anyhow!("missing APNs token or PushMagic"));
        }
        let topic = if topic_override.is_empty() {
            self.topic.as_str()
        } else {
            topic_override
        };
        let url = format!("https://api.push.apple.com/3/device/{}", token_hex);
        let body = serde_json::json!({ "mdm": push_magic });
        let resp = self
            .http
            .post(&url)
            .header("apns-topic", topic)
            .header("apns-push-type", "mdm")
            .header("apns-priority", "10")
            .json(&body)
            .send()
            .await
            .context("APNs HTTP/2 request failed")?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            Err(anyhow!("APNs rejected push ({}): {}", status, text))
        }
    }
}

/// Extracts the `com.apple.mgmt.*` APNs topic UID from an Apple Push Certificate PEM via `openssl`.
pub fn extract_apns_topic(cert_path: &Path) -> Result<String> {
    let out = Command::new("openssl")
        .args(["x509", "-noout", "-subject", "-in"])
        .arg(cert_path)
        .output()
        .context("failed to run openssl x509")?;
    anyhow::ensure!(out.status.success(), "openssl x509 failed on APNs cert");
    let subj = String::from_utf8_lossy(&out.stdout);
    for token in subj.split([',', '/', ' ', '\n']) {
        let t = token.trim();
        if let Some(uid) = t.strip_prefix("UID=") {
            return Ok(uid.trim().to_string());
        }
        if let Some(uid) = t.strip_prefix("userId=") {
            return Ok(uid.trim().to_string());
        }
    }
    Err(anyhow!(
        "could not find UID=com.apple.mgmt.* in certificate subject: {}",
        subj.trim()
    ))
}

/// Verifies Apple's `Mdm-Signature` CMS header against our private MDM CA when configured.
fn verify_mdm_signature(ca_cert: Option<&Path>, headers: &HeaderMap, body: &[u8]) -> Result<()> {
    let Some(ca) = ca_cert else {
        return Ok(());
    };
    let sig_b64 = headers
        .get("mdm-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("missing Mdm-Signature header"))?;
    let sig_der = STANDARD
        .decode(sig_b64.trim())
        .context("invalid base64 in Mdm-Signature")?;

    let tmp_dir = std::env::temp_dir();
    let id = Uuid::new_v4();
    let sig_file = tmp_dir.join(format!("ff-sig-{}.der", id));
    let data_file = tmp_dir.join(format!("ff-data-{}.bin", id));
    std::fs::write(&sig_file, &sig_der)?;
    std::fs::write(&data_file, body)?;

    let status = Command::new("openssl")
        .args(["cms", "-verify", "-inform", "DER", "-binary", "-noverify"])
        .arg("-in")
        .arg(&sig_file)
        .arg("-content")
        .arg(&data_file)
        .arg("-CAfile")
        .arg(ca)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let _ = std::fs::remove_file(&sig_file);
    let _ = std::fs::remove_file(&data_file);

    match status {
        Ok(s) if s.success() => Ok(()),
        _ => Err(anyhow!("Mdm-Signature cryptographic verification failed")),
    }
}

/// Apple MDM Check-In endpoint (`PUT /mdm/checkin`): handles `Authenticate`, `TokenUpdate`, `CheckOut`.
pub async fn mdm_checkin(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if let Err(e) = verify_mdm_signature(state.mdm_ca_cert.as_deref(), &headers, &body) {
        warn!("rejected unsigned/invalid MDM checkin: {}", e);
        return (StatusCode::UNAUTHORIZED, "invalid Mdm-Signature").into_response();
    }

    let val: Value = match plist::from_bytes(&body) {
        Ok(v) => v,
        Err(e) => {
            warn!("malformed MDM checkin plist: {}", e);
            return (StatusCode::BAD_REQUEST, "invalid plist").into_response();
        }
    };
    let Some(dict) = val.as_dictionary() else {
        return (StatusCode::BAD_REQUEST, "expected plist dict").into_response();
    };

    let msg_type = dict
        .get("MessageType")
        .and_then(|v| v.as_string())
        .unwrap_or("");
    let udid = dict.get("UDID").and_then(|v| v.as_string()).unwrap_or("");
    let topic = dict.get("Topic").and_then(|v| v.as_string()).unwrap_or("");

    if udid.is_empty() {
        return (StatusCode::BAD_REQUEST, "missing UDID").into_response();
    }

    match msg_type {
        "Authenticate" => {
            let device_name = dict
                .get("DeviceName")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            let product = dict
                .get("ProductName")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            let platform = infer_platform(product, device_name);
            info!("MDM Authenticate: udid={} name={} platform={}", udid, device_name, platform);
            let _ = state
                .store
                .upsert_device_authenticate(udid, device_name, platform, topic);
            state
                .store
                .record_event("mdm_checkin", udid, &format!("Authenticate ({}, {})", device_name, platform));
        }
        "TokenUpdate" => {
            let push_magic = dict
                .get("PushMagic")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            let token_hex = dict
                .get("Token")
                .and_then(|v| v.as_data())
                .map(hex::encode)
                .unwrap_or_default();
            info!("MDM TokenUpdate: udid={} push_magic_len={}", udid, push_magic.len());
            let _ = state
                .store
                .upsert_device_token(udid, topic, &token_hex, push_magic);
            state
                .store
                .record_event("mdm_checkin", udid, "TokenUpdate (push token registered)");

            // Queue initial discovery & enforcement profiles right away!
            if let Ok(Some(dev)) = state.store.get_device(udid) {
                let overrides = state.store.load_overrides().unwrap_or_default();
                let eff = state.policy.evaluate(Utc::now(), &overrides);
                let _ = enqueue_initial_enrollment_commands(&state, &dev, &eff);
            }
        }
        "CheckOut" => {
            warn!("MDM CheckOut received for udid={}", udid);
            state
                .store
                .record_event("mdm_checkout", udid, "Device sent CheckOut (unenrolled)");
        }
        other => {
            info!("MDM CheckIn message type '{}' for {}", other, udid);
        }
    }

    let empty_plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict/></plist>";
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        "application/x-apple-aspen-mdm".parse().unwrap(),
    );
    (StatusCode::OK, resp_headers, empty_plist).into_response()
}

/// Apple MDM ServerURL endpoint (`PUT /mdm/connect`): pops queued commands and processes responses.
pub async fn mdm_connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if let Err(e) = verify_mdm_signature(state.mdm_ca_cert.as_deref(), &headers, &body) {
        warn!("rejected unsigned/invalid MDM connect: {}", e);
        return (StatusCode::UNAUTHORIZED, "invalid Mdm-Signature").into_response();
    }

    let val: Value = match plist::from_bytes(&body) {
        Ok(v) => v,
        Err(e) => {
            warn!("malformed MDM connect plist: {}", e);
            return (StatusCode::BAD_REQUEST, "invalid plist").into_response();
        }
    };
    let Some(dict) = val.as_dictionary() else {
        return (StatusCode::BAD_REQUEST, "expected plist dict").into_response();
    };

    let udid = dict.get("UDID").and_then(|v| v.as_string()).unwrap_or("");
    let status = dict
        .get("Status")
        .and_then(|v| v.as_string())
        .unwrap_or("Idle");
    let cmd_uuid = dict
        .get("CommandUUID")
        .and_then(|v| v.as_string())
        .unwrap_or("");

    if udid.is_empty() {
        return (StatusCode::BAD_REQUEST, "missing UDID").into_response();
    }

    if !cmd_uuid.is_empty() {
        let raw_xml = String::from_utf8_lossy(&body).to_string();
        let _ = state.store.ack_mdm_command(cmd_uuid, status, &raw_xml);
        state
            .store
            .record_event("mdm_ack", udid, &format!("{} -> {}", cmd_uuid, status));

        // Parse DeviceInformation response if present
        if let Some(qresp) = dict.get("QueryResponses").and_then(|v| v.as_dictionary()) {
            let name = qresp
                .get("DeviceName")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            let product = qresp
                .get("ProductName")
                .and_then(|v| v.as_string())
                .unwrap_or("");
            let platform = infer_platform(product, name);
            let _ = state.store.upsert_device_authenticate(udid, name, platform, "");
        }

        // Parse InstalledApplicationList response so the admin sees every exact iOS Bundle ID!
        if let Some(apps_arr) = dict
            .get("InstalledApplicationList")
            .and_then(|v| v.as_array())
        {
            #[derive(Serialize)]
            struct AppEntry {
                identifier: String,
                name: String,
            }
            let mut apps = Vec::new();
            for item in apps_arr {
                if let Some(ad) = item.as_dictionary() {
                    let identifier = ad
                        .get("Identifier")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .to_string();
                    let name = ad
                        .get("Name")
                        .and_then(|v| v.as_string())
                        .unwrap_or("")
                        .to_string();
                    if !identifier.is_empty() {
                        apps.push(AppEntry { identifier, name });
                    }
                }
            }
            apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
            if let Ok(json) = serde_json::to_string(&apps) {
                let _ = state.store.update_device_installed_apps(udid, &json);
                info!("MDM discovered {} installed apps on {}", apps.len(), udid);
            }
        }
    }

    if status == "NotNow" {
        return (StatusCode::OK, "").into_response();
    }

    // Pop next queued command for this device
    match state.store.pop_next_mdm_command(udid) {
        Ok(Some(cmd)) => {
            info!("MDM dispatching {} ({}) to {}", cmd.command_type, cmd.command_uuid, udid);
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(
                header::CONTENT_TYPE,
                "application/x-apple-aspen-mdm".parse().unwrap(),
            );
            (StatusCode::OK, resp_headers, cmd.payload_plist).into_response()
        }
        Ok(None) => (StatusCode::OK, "").into_response(),
        Err(e) => {
            error!("MDM command queue error for {}: {}", udid, e);
            (StatusCode::INTERNAL_SERVER_ERROR, "queue error").into_response()
        }
    }
}

fn infer_platform(product: &str, name: &str) -> &'static str {
    let p = format!("{} {}", product, name).to_ascii_lowercase();
    if p.contains("mac") {
        "macOS"
    } else if p.contains("ipad") {
        "iPadOS"
    } else {
        "iOS"
    }
}

pub fn enqueue_initial_enrollment_commands(
    state: &AppState,
    dev: &DeviceRecord,
    eff: &EffectiveState,
) -> Result<()> {
    // 1. DeviceInformation
    let id1 = Uuid::new_v4().to_string().to_uppercase();
    state.store.queue_mdm_command(
        &dev.udid,
        &id1,
        "DeviceInformation",
        &profiles::build_device_info_command(&id1)?,
    )?;

    // 2. InstalledApplicationList (discovers all exact iOS bundle IDs!)
    let id2 = Uuid::new_v4().to_string().to_uppercase();
    state.store.queue_mdm_command(
        &dev.udid,
        &id2,
        "InstalledApplicationList",
        &profiles::build_installed_apps_command(&id2)?,
    )?;

    // 3. Hardened base profile + current dynamic schedule profile
    let host = &state.policy.server_hostname;
    if dev.platform == "macOS" {
        let base_xml = profiles::build_macos_base_profile(&state.policy, host)?;
        let id3 = Uuid::new_v4().to_string().to_uppercase();
        state.store.queue_mdm_command(
            &dev.udid,
            &id3,
            "InstallProfile:macOSBase",
            &profiles::build_install_profile_command(&id3, &base_xml)?,
        )?;

        let browser_xml = profiles::build_macos_browser_profile(eff)?;
        let id4 = Uuid::new_v4().to_string().to_uppercase();
        state.store.queue_mdm_command(
            &dev.udid,
            &id4,
            "InstallProfile:macOSBrowsers",
            &profiles::build_install_profile_command(&id4, &browser_xml)?,
        )?;
        state
            .store
            .update_device_policy_hash(&dev.udid, &eff.overall_policy_hash)?;
    } else {
        let tag = if dev.platform == "iPadOS" { "ipad" } else { "iphone" };
        let base_xml = profiles::build_ios_base_profile(host, tag)?;
        let id3 = Uuid::new_v4().to_string().to_uppercase();
        state.store.queue_mdm_command(
            &dev.udid,
            &id3,
            "InstallProfile:iOSBase",
            &profiles::build_install_profile_command(&id3, &base_xml)?,
        )?;

        let apps_xml = profiles::build_ios_app_block_profile(&eff.blocked_ios_bundle_ids)?;
        let id4 = Uuid::new_v4().to_string().to_uppercase();
        state.store.queue_mdm_command(
            &dev.udid,
            &id4,
            "InstallProfile:iOSApps",
            &profiles::build_install_profile_command(&id4, &apps_xml)?,
        )?;
        state
            .store
            .update_device_policy_hash(&dev.udid, &eff.ios_policy_hash)?;
    }
    Ok(())
}

/// Queues updated dynamic profiles for every enrolled device whose policy hash changed,
/// then sends APNs HTTP/2 wake-up pushes so iPhone/iPad/Mac update immediately.
pub async fn reconcile_all_devices(state: &AppState, force: bool) -> Result<usize> {
    let overrides = state.store.load_overrides().unwrap_or_default();
    let eff = state.policy.evaluate(Utc::now(), &overrides);
    let devices = state.store.list_devices()?;
    let mut pushed = 0usize;

    for dev in devices {
        let target_hash = if dev.platform == "macOS" {
            &eff.overall_policy_hash
        } else {
            &eff.ios_policy_hash
        };

        if !force && dev.last_policy_hash == *target_hash {
            continue;
        }

        let cmd_uuid = Uuid::new_v4().to_string().to_uppercase();
        if dev.platform == "macOS" {
            let xml = profiles::build_macos_browser_profile(&eff)?;
            let cmd = profiles::build_install_profile_command(&cmd_uuid, &xml)?;
            state
                .store
                .queue_mdm_command(&dev.udid, &cmd_uuid, "InstallProfile:macOSBrowsers", &cmd)?;
        } else {
            let xml = profiles::build_ios_app_block_profile(&eff.blocked_ios_bundle_ids)?;
            let cmd = profiles::build_install_profile_command(&cmd_uuid, &xml)?;
            state
                .store
                .queue_mdm_command(&dev.udid, &cmd_uuid, "InstallProfile:iOSApps", &cmd)?;
        }
        state
            .store
            .update_device_policy_hash(&dev.udid, target_hash)?;
        state.store.record_event(
            "mdm_reconcile",
            &dev.udid,
            &format!("Queued dynamic profile update (hash={})", target_hash),
        );

        if let Some(ref apns) = state.apns
            && !dev.token_hex.is_empty()
            && !dev.push_magic.is_empty()
        {
            match apns
                .wake_device(&dev.token_hex, &dev.push_magic, &dev.topic)
                .await
            {
                Ok(()) => info!("APNs wake sent to {} ({})", dev.name, dev.udid),
                Err(e) => warn!("APNs wake failed for {}: {}", dev.udid, e),
            }
        }
        pushed += 1;
    }

    Ok(pushed)
}

/// Background reconciler loop: checks every 15 seconds for schedule transitions
/// and pushes updated MDM profiles + APNs wake-ups automatically.
pub async fn run_reconciler_loop(state: AppState) {
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(15));
    loop {
        ticker.tick().await;
        if let Err(e) = reconcile_all_devices(&state, false).await {
            error!("reconciler error: {}", e);
        }
    }
}
