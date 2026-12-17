use crate::policy::{AdHocSession, RuntimeOverrides, SantaRuleSpec, normalize_domain};
use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub udid: String,
    pub name: String,
    pub platform: String,
    pub topic: String,
    pub token_hex: String,
    pub push_magic: String,
    pub last_seen: i64,
    pub last_policy_hash: String,
    pub installed_apps_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingCommand {
    pub command_uuid: String,
    pub udid: String,
    pub command_type: String,
    pub payload_plist: String,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoosenRequest {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub requested_at: i64,
    pub activates_at: i64,
    pub status: String, // pending | applied | cancelled
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub ts: i64,
    pub source: String,
    pub device: String,
    pub detail: String,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite db {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS devices (
                udid TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                platform TEXT NOT NULL DEFAULT 'iOS',
                topic TEXT NOT NULL DEFAULT '',
                token_hex TEXT NOT NULL DEFAULT '',
                push_magic TEXT NOT NULL DEFAULT '',
                last_seen INTEGER NOT NULL DEFAULT 0,
                last_policy_hash TEXT NOT NULL DEFAULT '',
                installed_apps_json TEXT NOT NULL DEFAULT '[]'
            );

            CREATE TABLE IF NOT EXISTS mdm_commands (
                command_uuid TEXT PRIMARY KEY,
                udid TEXT NOT NULL,
                command_type TEXT NOT NULL,
                payload_plist TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at INTEGER NOT NULL,
                ack_at INTEGER,
                response_plist TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_mdm_cmd_udid_status ON mdm_commands(udid, status, created_at);

            CREATE TABLE IF NOT EXISTS ad_hoc_sessions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                starts_at INTEGER NOT NULL,
                ends_at INTEGER NOT NULL,
                all_websites INTEGER NOT NULL DEFAULT 0,
                blocklists_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tighten_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,       -- domain | ios_bundle | santa_rule
                blocklist TEXT NOT NULL,
                value_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS loosen_requests (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,       -- remove_domain | remove_ios_bundle
                target TEXT NOT NULL,
                requested_at INTEGER NOT NULL,
                activates_at INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                source TEXT NOT NULL,
                device TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            ",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn record_event(&self, source: &str, device: &str, detail: &str) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO audit_events (ts, source, device, detail) VALUES (?1, ?2, ?3, ?4)",
                params![Utc::now().timestamp(), source, device, detail],
            );
            // Keep audit table lean (latest 5,000 events)
            let _ = conn.execute(
                "DELETE FROM audit_events WHERE id NOT IN (SELECT id FROM audit_events ORDER BY id DESC LIMIT 5000)",
                [],
            );
        }
    }

    pub fn recent_events(&self, limit: i64) -> Result<Vec<AuditEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, ts, source, device, detail FROM audit_events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(AuditEvent {
                id: r.get(0)?,
                ts: r.get(1)?,
                source: r.get(2)?,
                device: r.get(3)?,
                detail: r.get(4)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn upsert_device_authenticate(
        &self,
        udid: &str,
        name: &str,
        platform: &str,
        topic: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO devices (udid, name, platform, topic, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(udid) DO UPDATE SET
                name = CASE WHEN excluded.name != '' THEN excluded.name ELSE devices.name END,
                platform = CASE WHEN excluded.platform != '' THEN excluded.platform ELSE devices.platform END,
                topic = CASE WHEN excluded.topic != '' THEN excluded.topic ELSE devices.topic END,
                last_seen = excluded.last_seen",
            params![udid, name, platform, topic, now],
        )?;
        Ok(())
    }

    pub fn upsert_device_token(
        &self,
        udid: &str,
        topic: &str,
        token_hex: &str,
        push_magic: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO devices (udid, topic, token_hex, push_magic, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(udid) DO UPDATE SET
                topic = excluded.topic,
                token_hex = excluded.token_hex,
                push_magic = excluded.push_magic,
                last_seen = excluded.last_seen",
            params![udid, topic, token_hex, push_magic, now],
        )?;
        Ok(())
    }

    pub fn update_device_policy_hash(&self, udid: &str, hash: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE devices SET last_policy_hash = ?1, last_seen = ?2 WHERE udid = ?3",
            params![hash, Utc::now().timestamp(), udid],
        )?;
        Ok(())
    }

    pub fn update_device_installed_apps(&self, udid: &str, apps_json: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE devices SET installed_apps_json = ?1, last_seen = ?2 WHERE udid = ?3",
            params![apps_json, Utc::now().timestamp(), udid],
        )?;
        Ok(())
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT udid, name, platform, topic, token_hex, push_magic, last_seen, last_policy_hash, installed_apps_json FROM devices ORDER BY last_seen DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DeviceRecord {
                udid: r.get(0)?,
                name: r.get(1)?,
                platform: r.get(2)?,
                topic: r.get(3)?,
                token_hex: r.get(4)?,
                push_magic: r.get(5)?,
                last_seen: r.get(6)?,
                last_policy_hash: r.get(7)?,
                installed_apps_json: r.get(8)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn get_device(&self, udid: &str) -> Result<Option<DeviceRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT udid, name, platform, topic, token_hex, push_magic, last_seen, last_policy_hash, installed_apps_json FROM devices WHERE udid = ?1",
            params![udid],
            |r| {
                Ok(DeviceRecord {
                    udid: r.get(0)?,
                    name: r.get(1)?,
                    platform: r.get(2)?,
                    topic: r.get(3)?,
                    token_hex: r.get(4)?,
                    push_magic: r.get(5)?,
                    last_seen: r.get(6)?,
                    last_policy_hash: r.get(7)?,
                    installed_apps_json: r.get(8)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn queue_mdm_command(
        &self,
        udid: &str,
        command_uuid: &str,
        command_type: &str,
        payload_plist: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO mdm_commands (command_uuid, udid, command_type, payload_plist, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'queued', ?5)",
            params![command_uuid, udid, command_type, payload_plist, Utc::now().timestamp()],
        )?;
        Ok(())
    }

    pub fn pop_next_mdm_command(&self, udid: &str) -> Result<Option<PendingCommand>> {
        let conn = self.conn.lock().unwrap();
        let cmd = conn
            .query_row(
                "SELECT command_uuid, udid, command_type, payload_plist, status, created_at
                 FROM mdm_commands WHERE udid = ?1 AND status = 'queued'
                 ORDER BY created_at ASC LIMIT 1",
                params![udid],
                |r| {
                    Ok(PendingCommand {
                        command_uuid: r.get(0)?,
                        udid: r.get(1)?,
                        command_type: r.get(2)?,
                        payload_plist: r.get(3)?,
                        status: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                },
            )
            .optional()?;
        if let Some(ref c) = cmd {
            conn.execute(
                "UPDATE mdm_commands SET status = 'sent' WHERE command_uuid = ?1",
                params![c.command_uuid],
            )?;
        }
        Ok(cmd)
    }

    pub fn ack_mdm_command(&self, command_uuid: &str, status: &str, response_plist: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE mdm_commands SET status = ?1, ack_at = ?2, response_plist = ?3 WHERE command_uuid = ?4",
            params![status, Utc::now().timestamp(), response_plist, command_uuid],
        )?;
        Ok(())
    }

    // ========================================================================
    // TIGHTEN-ONLY MUTATIONS (Immediate) & LOOSEN QUEUE (48h Cooldown)
    // ========================================================================

    pub fn add_ad_hoc_session(
        &self,
        name: &str,
        duration_minutes: i64,
        all_websites: bool,
        blocklists: &[String],
    ) -> Result<AdHocSession> {
        let now = Utc::now().timestamp();
        let sess = AdHocSession {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            starts_at: now,
            ends_at: now + duration_minutes.max(1) * 60,
            all_websites,
            blocklists: blocklists.to_vec(),
        };
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO ad_hoc_sessions (id, name, starts_at, ends_at, all_websites, blocklists_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                sess.id,
                sess.name,
                sess.starts_at,
                sess.ends_at,
                if sess.all_websites { 1 } else { 0 },
                serde_json::to_string(&sess.blocklists)?,
            ],
        )?;
        Ok(sess)
    }

    pub fn add_tighten_domain(&self, blocklist: &str, domain: &str) -> Result<()> {
        let norm = normalize_domain(domain);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tighten_rules (kind, blocklist, value_json, created_at) VALUES ('domain', ?1, ?2, ?3)",
            params![blocklist, serde_json::to_string(&norm)?, Utc::now().timestamp()],
        )?;
        Ok(())
    }

    pub fn add_tighten_ios_bundle(&self, blocklist: &str, bundle_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tighten_rules (kind, blocklist, value_json, created_at) VALUES ('ios_bundle', ?1, ?2, ?3)",
            params![blocklist, serde_json::to_string(bundle_id.trim())?, Utc::now().timestamp()],
        )?;
        Ok(())
    }

    pub fn add_tighten_santa_rule(&self, blocklist: &str, rule: &SantaRuleSpec) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tighten_rules (kind, blocklist, value_json, created_at) VALUES ('santa_rule', ?1, ?2, ?3)",
            params![blocklist, serde_json::to_string(rule)?, Utc::now().timestamp()],
        )?;
        Ok(())
    }

    pub fn request_loosen(
        &self,
        kind: &str,
        target: &str,
        cooldown_hours: u64,
        immediate_in_edit_window: bool,
    ) -> Result<LoosenRequest> {
        let now = Utc::now().timestamp();
        let activates_at = if immediate_in_edit_window {
            now
        } else {
            now + (cooldown_hours as i64) * 3600
        };
        let status = if immediate_in_edit_window {
            "applied"
        } else {
            "pending"
        };
        let req = LoosenRequest {
            id: Uuid::new_v4().to_string(),
            kind: kind.to_string(),
            target: if kind == "remove_domain" {
                normalize_domain(target)
            } else {
                target.trim().to_string()
            },
            requested_at: now,
            activates_at,
            status: status.to_string(),
        };
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO loosen_requests (id, kind, target, requested_at, activates_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                req.id,
                req.kind,
                req.target,
                req.requested_at,
                req.activates_at,
                req.status
            ],
        )?;
        Ok(req)
    }

    pub fn cancel_loosen(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE loosen_requests SET status = 'cancelled' WHERE id = ?1 AND status = 'pending'",
            params![id],
        )?;
        Ok(n > 0)
    }

    pub fn list_loosen_requests(&self) -> Result<Vec<LoosenRequest>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, kind, target, requested_at, activates_at, status FROM loosen_requests ORDER BY requested_at DESC LIMIT 50",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LoosenRequest {
                id: r.get(0)?,
                kind: r.get(1)?,
                target: r.get(2)?,
                requested_at: r.get(3)?,
                activates_at: r.get(4)?,
                status: r.get(5)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    /// Loads current active runtime overrides (and matures any cooldown requests whose timer expired).
    pub fn load_overrides(&self) -> Result<RuntimeOverrides> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();

        // Mature pending loosen requests whose activates_at has passed
        let _ = conn.execute(
            "UPDATE loosen_requests SET status = 'applied' WHERE status = 'pending' AND activates_at <= ?1",
            params![now],
        );

        let mut active_ad_hoc_sessions = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, name, starts_at, ends_at, all_websites, blocklists_json
                 FROM ad_hoc_sessions WHERE ends_at > ?1",
            )?;
            let rows = stmt.query_map(params![now], |r| {
                let bl_json: String = r.get(5)?;
                Ok(AdHocSession {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    starts_at: r.get(2)?,
                    ends_at: r.get(3)?,
                    all_websites: r.get::<_, i64>(4)? != 0,
                    blocklists: serde_json::from_str(&bl_json).unwrap_or_default(),
                })
            })?;
            for s in rows.flatten() {
                active_ad_hoc_sessions.push(s);
            }
        }

        let mut added_domains: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut added_ios_bundles: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut added_santa_rules: BTreeMap<String, Vec<SantaRuleSpec>> = BTreeMap::new();
        {
            let mut stmt =
                conn.prepare("SELECT kind, blocklist, value_json FROM tighten_rules ORDER BY id ASC")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for (kind, bl, val_json) in rows.flatten() {
                match kind.as_str() {
                    "domain" => {
                        if let Ok(d) = serde_json::from_str::<String>(&val_json) {
                            added_domains.entry(bl).or_default().push(d);
                        }
                    }
                    "ios_bundle" => {
                        if let Ok(b) = serde_json::from_str::<String>(&val_json) {
                            added_ios_bundles.entry(bl).or_default().push(b);
                        }
                    }
                    "santa_rule" => {
                        if let Ok(sr) = serde_json::from_str::<SantaRuleSpec>(&val_json) {
                            added_santa_rules.entry(bl).or_default().push(sr);
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut removed_domains = BTreeSet::new();
        let mut removed_ios_bundles = BTreeSet::new();
        {
            let mut stmt = conn.prepare(
                "SELECT kind, target FROM loosen_requests WHERE status = 'applied'",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for (kind, target) in rows.flatten() {
                match kind.as_str() {
                    "remove_domain" => {
                        removed_domains.insert(normalize_domain(&target));
                    }
                    "remove_ios_bundle" => {
                        removed_ios_bundles.insert(target);
                    }
                    _ => {}
                }
            }
        }

        Ok(RuntimeOverrides {
            active_ad_hoc_sessions,
            added_domains,
            added_ios_bundles,
            added_santa_rules,
            removed_domains,
            removed_ios_bundles,
        })
    }
}
