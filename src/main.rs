mod dashboard;
mod db;
mod doh;
mod mdm;
mod policy;
mod profiles;
mod santa;

use anyhow::{Context, Result};
use axum::{
    Router,
    routing::{get, post, put},
};
use chrono::{NaiveDateTime, TimeZone, Utc};
use clap::{Parser, Subcommand};
use db::Store;
use mdm::ApnsClient;
use policy::{PolicyConfig, RuntimeOverrides};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub policy: Arc<PolicyConfig>,
    pub store: Store,
    pub http: reqwest::Client,
    pub apns: Option<ApnsClient>,
    pub mdm_ca_cert: Option<PathBuf>,
    pub admin_token: Option<String>,
}

#[derive(Parser)]
#[command(
    name = "focus-fortress",
    version,
    about = "$0 Pure Self-Hosted Focus Fortress: Apple MDM + Scheduled DoH DNS + Santa Sync + Tighten-Only Engine"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the unified Focus Fortress server (DoH + Apple MDM + Santa Sync + Dashboard)
    Serve {
        #[arg(long, default_value = "config/policy.toml")]
        config: PathBuf,
        #[arg(long, default_value = "data/fortress.db")]
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: String,
        #[arg(long, env = "FORTRESS_ADMIN_TOKEN")]
        admin_token: Option<String>,
        #[arg(long)]
        apns_cert: Option<PathBuf>,
        #[arg(long)]
        apns_key: Option<PathBuf>,
        #[arg(long)]
        mdm_ca_cert: Option<PathBuf>,
    },
    /// Inspect evaluated focus policy right now (or simulate any local timestamp)
    Status {
        #[arg(long, default_value = "config/policy.toml")]
        config: PathBuf,
        /// Optional simulated local time in policy timezone, e.g. "2026-12-17 17:30"
        #[arg(long)]
        at: Option<String>,
    },
    /// Generate Apple .mobileconfig profiles for iPhone, iPad, and MacBook Air
    GenerateProfiles {
        #[arg(long, default_value = "config/policy.toml")]
        config: PathBuf,
        /// Public HTTPS hostname (e.g. focus.yourdomain.com)
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "generated-profiles")]
        out: PathBuf,
        /// Optional APNs MDM Topic (e.g. com.apple.mgmt.External.xxxx) to also generate MDM enrollment profiles
        #[arg(long)]
        apns_topic: Option<String>,
        /// PKI directory for auto-generating private CA + per-device PKCS#12 certs
        #[arg(long, default_value = "pki")]
        pki_dir: PathBuf,
        /// Password embedded inside the generated PKCS#12 enrollment payloads
        #[arg(long, default_value = "focus-fortress-enroll")]
        p12_password: String,
    },
    /// Extract the com.apple.mgmt.* APNs topic from your Apple Push Certificate PEM
    VerifyApns {
        #[arg(long)]
        cert: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "focus_fortress=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Serve {
            config,
            db,
            bind,
            admin_token,
            apns_cert,
            apns_key,
            mdm_ca_cert,
        } => {
            let policy = Arc::new(PolicyConfig::load(&config)?);
            let store = Store::open(&db)?;
            let http = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(8))
                .build()?;

            let apns = match (apns_cert, apns_key) {
                (Some(cert), Some(key)) => {
                    let topic = mdm::extract_apns_topic(&cert)?;
                    info!("Loaded APNs MDM Push Certificate (topic={})", topic);
                    Some(ApnsClient::from_pem_files(&cert, &key, topic)?)
                }
                _ => {
                    warn!("APNs cert/key not provided — MDM endpoints active, APNs push wakes disabled until configured.");
                    None
                }
            };

            let token = admin_token.or_else(|| {
                let generated = Uuid::new_v4().to_string();
                warn!(
                    "No FORTRESS_ADMIN_TOKEN set — generated ephemeral session token: {}",
                    generated
                );
                Some(generated)
            });

            let state = AppState {
                policy,
                store,
                http,
                apns,
                mdm_ca_cert,
                admin_token: token,
            };

            // Spawn background MDM schedule reconciler
            tokio::spawn(mdm::run_reconciler_loop(state.clone()));

            let app = build_router(state);
            let addr: SocketAddr = bind.parse().context("invalid --bind address")?;
            info!("Focus Fortress listening on http://{}", addr);
            info!("  Dashboard : http://{}/", addr);
            info!("  DoH DNS   : http://{}/dns-query[/<device>]", addr);
            info!("  Apple MDM : PUT http://{}/mdm/checkin & /mdm/connect", addr);
            info!("  Santa Sync: POST http://{}/santa/preflight/<id>", addr);

            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app).await?;
        }
        Cmd::Status { config, at } => {
            let policy = PolicyConfig::load(&config)?;
            let utc = if let Some(s) = at {
                let naive = NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M")
                    .or_else(|_| NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S"))
                    .context("expected 'YYYY-MM-DD HH:MM'")?;
                policy
                    .tz()
                    .from_local_datetime(&naive)
                    .single()
                    .ok_or_else(|| anyhow::anyhow!("ambiguous/invalid local timestamp"))?
                    .with_timezone(&Utc)
            } else {
                Utc::now()
            };
            let eff = policy.evaluate(utc, &RuntimeOverrides::default());
            println!("Local time      : {}", eff.local_time_str);
            println!("Active sessions : {:?}", eff.active_sessions);
            println!("All websites    : {}", eff.all_websites_blocked);
            println!("Blocked domains : {}", eff.blocked_domains.len());
            println!("Blocked iOS apps: {}", eff.blocked_ios_bundle_ids.len());
            println!("Blocked Mac apps: {}", eff.blocked_santa_rules.len());
            println!("Edit window open: {}", eff.in_edit_window);
            if let Some(ref nt) = eff.next_transition_local {
                println!(
                    "Next transition : {} (in {} min)",
                    nt,
                    eff.next_transition_in_minutes.unwrap_or(0)
                );
            }
        }
        Cmd::GenerateProfiles {
            config,
            host,
            out,
            apns_topic,
            pki_dir,
            p12_password,
        } => {
            let policy = PolicyConfig::load(&config)?;
            let eff = policy.evaluate(Utc::now(), &RuntimeOverrides::default());
            std::fs::create_dir_all(&out)?;

            let iphone_base = profiles::build_ios_base_profile(&host, "iphone")?;
            std::fs::write(out.join("01-iphone-supervised-base.mobileconfig"), iphone_base)?;

            let ipad_base = profiles::build_ios_base_profile(&host, "ipad")?;
            std::fs::write(out.join("01-ipad-supervised-base.mobileconfig"), ipad_base)?;

            let ios_apps = profiles::build_ios_app_block_profile(&eff.blocked_ios_bundle_ids)?;
            std::fs::write(out.join("02-ios-app-blocklist-current.mobileconfig"), ios_apps)?;

            let mac_base = profiles::build_macos_base_profile(&policy, &host)?;
            std::fs::write(out.join("01-macos-sip-locked-base.mobileconfig"), mac_base)?;

            let mac_browsers = profiles::build_macos_browser_profile(&eff)?;
            std::fs::write(out.join("02-macos-browsers-current.mobileconfig"), mac_browsers)?;

            if let Some(topic) = apns_topic {
                for dev in ["iphone", "ipad", "macbook-air"] {
                    let p12 = profiles::generate_device_p12(&pki_dir, dev, &p12_password)?;
                    let enroll =
                        profiles::build_mdm_enrollment_profile(&host, &topic, &p12, &p12_password, dev)?;
                    std::fs::write(
                        out.join(format!("00-mdm-enroll-{}.mobileconfig", dev)),
                        enroll,
                    )?;
                }
                println!("Generated MDM enrollment profiles + private CA in {}", pki_dir.display());
            }

            println!("Generated Apple .mobileconfig profiles in {}", out.display());
        }
        Cmd::VerifyApns { cert } => {
            let topic = mdm::extract_apns_topic(&cert)?;
            println!("APNs MDM Topic: {}", topic);
        }
    }
    Ok(())
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        // Dashboard & Tighten-Only Control Plane
        .route("/", get(dashboard::dashboard_html))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/status", get(dashboard::api_status))
        .route("/api/tighten/session", post(dashboard::api_tighten_session))
        .route("/api/tighten/domain", post(dashboard::api_tighten_domain))
        .route("/api/tighten/ios-bundle", post(dashboard::api_tighten_ios_bundle))
        .route("/api/tighten/santa-rule", post(dashboard::api_tighten_santa_rule))
        .route("/api/loosen/request", post(dashboard::api_loosen_request))
        .route("/api/loosen/cancel/{id}", post(dashboard::api_loosen_cancel))
        .route("/api/mdm/discover/{udid}", post(dashboard::api_mdm_discover_apps))
        // RFC 8484 Encrypted DNS-over-HTTPS
        .route("/dns-query", get(doh::doh_get_root).post(doh::doh_post_root))
        .route(
            "/dns-query/{device}",
            get(doh::doh_get_device).post(doh::doh_post_device),
        )
        // Native Apple MDM Protocol
        .route("/mdm/checkin", put(mdm::mdm_checkin))
        .route("/mdm/connect", put(mdm::mdm_connect))
        // Open-Source North Pole Security Santa Sync Protocol
        .route("/santa/preflight/{machine_id}", post(santa::santa_preflight))
        .route("/santa/eventupload/{machine_id}", post(santa::santa_eventupload))
        .route("/santa/ruledownload/{machine_id}", post(santa::santa_ruledownload))
        .route("/santa/postflight/{machine_id}", post(santa::santa_postflight))
        .with_state(state)
}
