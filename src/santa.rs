use crate::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::info;

#[derive(Debug, Deserialize)]
pub struct PreflightRequest {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub serial_num: String,
    #[serde(default)]
    pub santa_version: String,
    #[serde(default)]
    pub client_mode: String,
    #[serde(default)]
    pub request_clean_sync: bool,
}

#[derive(Debug, Serialize)]
pub struct PreflightResponse {
    /// MONITOR mode enforces EVERY explicit BLOCKLIST rule while allowing unknown
    /// dev binaries (Rust/Cargo/VS Code/Node) to run normally without breaking coding!
    pub client_mode: String,
    pub batch_size: u32,
    pub full_sync_interval: u32,
    pub clean_sync: bool,
    pub enable_bundles: bool,
    pub enable_transitive_rules: bool,
    pub sync_type: String,
}

#[derive(Debug, Serialize)]
pub struct SantaRule {
    pub identifier: String,
    pub policy: String,
    pub rule_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub custom_msg: String,
}

#[derive(Debug, Serialize)]
pub struct RuleDownloadResponse {
    pub rules: Vec<SantaRule>,
}

/// `POST /santa/preflight/{machine_id}`
/// Always requests `clean_sync: true` (tiny rule list <50 entries!) so the instant a
/// focus window ends (e.g. 12:00 PM CST when Good Morning finishes), Santa cleanly
/// wipes the old BLOCKLIST rules and restores your desktop apps within 60 seconds!
pub async fn santa_preflight(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
    Json(req): Json<PreflightRequest>,
) -> impl IntoResponse {
    info!(
        "Santa preflight machine={} host={} serial={} version={} mode={} clean={}",
        machine_id, req.hostname, req.serial_num, req.santa_version, req.client_mode, req.request_clean_sync
    );
    state.store.record_event(
        "santa_sync",
        &machine_id,
        &format!("preflight ({}, {})", req.hostname, req.santa_version),
    );
    (
        StatusCode::OK,
        Json(PreflightResponse {
            client_mode: "MONITOR".to_string(),
            batch_size: 100,
            full_sync_interval: 60,
            clean_sync: true,
            enable_bundles: true,
            enable_transitive_rules: false,
            sync_type: "CLEAN".to_string(),
        }),
    )
}

/// `POST /santa/eventupload/{machine_id}`
pub async fn santa_eventupload(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    if let Some(events) = payload.get("events").and_then(|v| v.as_array()) {
        for ev in events.iter().take(20) {
            let file_name = ev
                .get("file_name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let decision = ev
                .get("decision")
                .and_then(|v| v.as_str())
                .unwrap_or("EVENT");
            state.store.record_event(
                "santa_block",
                &machine_id,
                &format!("{}: {}", decision, file_name),
            );
        }
    }
    (StatusCode::OK, Json(serde_json::json!({})))
}

/// `POST /santa/ruledownload/{machine_id}`
pub async fn santa_ruledownload(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> impl IntoResponse {
    let overrides = state.store.load_overrides().unwrap_or_default();
    let eff = state.policy.evaluate(Utc::now(), &overrides);

    let rules: Vec<SantaRule> = eff
        .blocked_santa_rules
        .iter()
        .map(|r| SantaRule {
            identifier: r.identifier.clone(),
            policy: "BLOCKLIST".to_string(),
            rule_type: r.rule_type.to_ascii_uppercase(),
            custom_msg: if r.custom_msg.is_empty() {
                "Blocked by Focus Fortress until your dedicated free window.".to_string()
            } else {
                r.custom_msg.clone()
            },
        })
        .collect();

    info!(
        "Santa ruledownload machine={} -> {} active BLOCKLIST rules",
        machine_id,
        rules.len()
    );
    (StatusCode::OK, Json(RuleDownloadResponse { rules }))
}

/// `POST /santa/postflight/{machine_id}`
pub async fn santa_postflight(
    Path(machine_id): Path<String>,
) -> impl IntoResponse {
    info!("Santa postflight complete for {}", machine_id);
    (StatusCode::OK, Json(serde_json::json!({})))
}
