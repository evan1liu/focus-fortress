use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Datelike, Duration, Timelike, Utc, Weekday};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub timezone: String,
    pub server_hostname: String,
    pub upstream_doh: String,
    pub upstream_doh_fallback: String,
    #[serde(default = "default_scheduled_ttl")]
    pub scheduled_domain_ttl_secs: u32,
    #[serde(default = "default_santa_team_id")]
    pub santa_team_id: String,
    #[serde(default = "default_santa_ext_id")]
    pub santa_extension_bundle_id: String,
    #[serde(default)]
    pub lock: LockConfig,
    #[serde(default)]
    pub anti_bypass: AntiBypassConfig,
    #[serde(default)]
    pub blocklists: BTreeMap<String, Blocklist>,
    #[serde(default)]
    pub schedules: Vec<ScheduleRule>,
}

fn default_scheduled_ttl() -> u32 {
    30
}
fn default_santa_team_id() -> String {
    "ZMCG7MLDV9".to_string()
}
fn default_santa_ext_id() -> String {
    "com.northpolesec.santa.daemon".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockConfig {
    #[serde(default = "default_cooldown_hours")]
    pub cooldown_hours: u64,
    #[serde(default)]
    pub weekly_edit_window: String,
}

fn default_cooldown_hours() -> u64 {
    48
}

impl Default for LockConfig {
    fn default() -> Self {
        Self {
            cooldown_hours: default_cooldown_hours(),
            weekly_edit_window: "Sun 16:00-16:30".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AntiBypassConfig {
    #[serde(default)]
    pub always_block_domains: Vec<String>,
    #[serde(default)]
    pub infra_allow_domains: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Blocklist {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub url_patterns: Vec<String>,
    #[serde(default)]
    pub ios_bundle_ids: Vec<String>,
    #[serde(default)]
    pub santa_rules: Vec<SantaRuleSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SantaRuleSpec {
    pub rule_type: String, // BINARY | CDHASH | CERTIFICATE | SIGNINGID | TEAMID
    pub identifier: String,
    #[serde(default)]
    pub custom_msg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleRule {
    pub id: String,
    pub name: String,
    pub days: Vec<String>,
    pub start: String,
    pub end: String,
    #[serde(default)]
    pub all_websites: bool,
    #[serde(default)]
    pub blocklists: Vec<String>,
}

/// Persisted tighten-only / matured-loosen runtime mutations stored in SQLite.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeOverrides {
    pub active_ad_hoc_sessions: Vec<AdHocSession>,
    pub added_domains: BTreeMap<String, Vec<String>>,
    pub added_ios_bundles: BTreeMap<String, Vec<String>>,
    pub added_santa_rules: BTreeMap<String, Vec<SantaRuleSpec>>,
    pub removed_domains: BTreeSet<String>,
    pub removed_ios_bundles: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdHocSession {
    pub id: String,
    pub name: String,
    pub starts_at: i64,
    pub ends_at: i64,
    pub all_websites: bool,
    pub blocklists: Vec<String>,
}

/// The evaluated enforcement state at a specific instant in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveState {
    pub evaluated_at_utc: DateTime<Utc>,
    pub local_time_str: String,
    pub timezone: String,
    pub active_sessions: Vec<String>,
    pub all_websites_blocked: bool,
    pub blocked_domains: BTreeSet<String>,
    pub blocked_url_patterns: BTreeSet<String>,
    pub blocked_ios_bundle_ids: BTreeSet<String>,
    pub blocked_santa_rules: BTreeSet<SantaRuleSpec>,
    pub all_scheduled_domains: BTreeSet<String>,
    pub infra_allow_domains: BTreeSet<String>,
    pub in_edit_window: bool,
    pub next_transition_local: Option<String>,
    pub next_transition_in_minutes: Option<i64>,
    pub ios_policy_hash: String,
    pub santa_policy_hash: String,
    pub overall_policy_hash: String,
}

impl PolicyConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy config {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML policy {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let _: Tz = self
            .timezone
            .parse()
            .map_err(|_| anyhow!("invalid IANA timezone: {}", self.timezone))?;
        for sched in &self.schedules {
            parse_hhmm(&sched.start)
                .with_context(|| format!("invalid start time in schedule {}", sched.id))?;
            parse_hhmm(&sched.end)
                .with_context(|| format!("invalid end time in schedule {}", sched.id))?;
            for d in &sched.days {
                parse_weekday(d)
                    .with_context(|| format!("invalid weekday '{}' in schedule {}", d, sched.id))?;
            }
            for bl in &sched.blocklists {
                if !self.blocklists.contains_key(bl) {
                    return Err(anyhow!(
                        "schedule '{}' references unknown blocklist '{}'",
                        sched.id,
                        bl
                    ));
                }
            }
        }
        if !self.lock.weekly_edit_window.trim().is_empty() {
            parse_weekly_window(&self.lock.weekly_edit_window)?;
        }
        Ok(())
    }

    pub fn tz(&self) -> Tz {
        self.timezone
            .parse()
            .unwrap_or(chrono_tz::America::Chicago)
    }

    pub fn evaluate(&self, now_utc: DateTime<Utc>, overrides: &RuntimeOverrides) -> EffectiveState {
        let tz = self.tz();
        let local = now_utc.with_timezone(&tz);
        let now_ts = now_utc.timestamp();

        let mut active_sessions = Vec::new();
        let mut active_blocklists = BTreeSet::new();
        let mut all_websites_blocked = false;

        for sched in &self.schedules {
            if is_schedule_active(sched, local) {
                active_sessions.push(sched.name.clone());
                if sched.all_websites {
                    all_websites_blocked = true;
                }
                for bl in &sched.blocklists {
                    active_blocklists.insert(bl.clone());
                }
            }
        }

        for sess in &overrides.active_ad_hoc_sessions {
            if now_ts >= sess.starts_at && now_ts < sess.ends_at {
                active_sessions.push(format!("{} (Locked Ad-Hoc)", sess.name));
                if sess.all_websites {
                    all_websites_blocked = true;
                }
                for bl in &sess.blocklists {
                    active_blocklists.insert(bl.clone());
                }
            }
        }

        // Collect all domains across ALL blocklists (for short TTL clamping)
        let mut all_scheduled_domains = BTreeSet::new();
        for (bl_name, bl) in &self.blocklists {
            for d in &bl.domains {
                all_scheduled_domains.insert(normalize_domain(d));
            }
            if let Some(extra) = overrides.added_domains.get(bl_name) {
                for d in extra {
                    all_scheduled_domains.insert(normalize_domain(d));
                }
            }
        }

        // Build active sets
        let mut blocked_domains = BTreeSet::new();
        for d in &self.anti_bypass.always_block_domains {
            blocked_domains.insert(normalize_domain(d));
        }

        let mut blocked_url_patterns = BTreeSet::new();
        let mut blocked_ios_bundle_ids = BTreeSet::new();
        let mut blocked_santa_rules = BTreeSet::new();

        for bl_name in &active_blocklists {
            if let Some(bl) = self.blocklists.get(bl_name) {
                for d in &bl.domains {
                    let norm = normalize_domain(d);
                    if !overrides.removed_domains.contains(&norm) {
                        blocked_domains.insert(norm);
                    }
                }
                for p in &bl.url_patterns {
                    blocked_url_patterns.insert(p.clone());
                }
                for b in &bl.ios_bundle_ids {
                    if !overrides.removed_ios_bundles.contains(b) {
                        blocked_ios_bundle_ids.insert(b.clone());
                    }
                }
                for sr in &bl.santa_rules {
                    blocked_santa_rules.insert(sr.clone());
                }
            }
            if let Some(extra_d) = overrides.added_domains.get(bl_name) {
                for d in extra_d {
                    let norm = normalize_domain(d);
                    if !overrides.removed_domains.contains(&norm) {
                        blocked_domains.insert(norm);
                    }
                }
            }
            if let Some(extra_b) = overrides.added_ios_bundles.get(bl_name) {
                for b in extra_b {
                    if !overrides.removed_ios_bundles.contains(b) {
                        blocked_ios_bundle_ids.insert(b.clone());
                    }
                }
            }
            if let Some(extra_s) = overrides.added_santa_rules.get(bl_name) {
                for sr in extra_s {
                    blocked_santa_rules.insert(sr.clone());
                }
            }
        }

        let mut infra_allow_domains = BTreeSet::new();
        for d in &self.anti_bypass.infra_allow_domains {
            infra_allow_domains.insert(normalize_domain(d));
        }
        if !self.server_hostname.trim().is_empty() {
            infra_allow_domains.insert(normalize_domain(&self.server_hostname));
        }

        let in_edit_window = is_in_weekly_window(&self.lock.weekly_edit_window, local);

        let ios_policy_hash = hash_strings(blocked_ios_bundle_ids.iter().map(|s| s.as_str()));
        let santa_policy_hash = hash_strings(
            blocked_santa_rules
                .iter()
                .map(|r| format!("{}:{}", r.rule_type, r.identifier))
                .collect::<Vec<_>>()
                .iter()
                .map(|s| s.as_str()),
        );
        let overall_policy_hash = hash_strings(
            [
                if all_websites_blocked { "ALL_WEB:1" } else { "ALL_WEB:0" },
                ios_policy_hash.as_str(),
                santa_policy_hash.as_str(),
            ]
            .into_iter()
            .chain(blocked_domains.iter().map(|s| s.as_str())),
        );

        let (next_transition_local, next_transition_in_minutes) =
            self.find_next_transition(now_utc, overrides, &overall_policy_hash);

        EffectiveState {
            evaluated_at_utc: now_utc,
            local_time_str: local.format("%Y-%m-%d %H:%M:%S %Z (%a)").to_string(),
            timezone: self.timezone.clone(),
            active_sessions,
            all_websites_blocked,
            blocked_domains,
            blocked_url_patterns,
            blocked_ios_bundle_ids,
            blocked_santa_rules,
            all_scheduled_domains,
            infra_allow_domains,
            in_edit_window,
            next_transition_local,
            next_transition_in_minutes,
            ios_policy_hash,
            santa_policy_hash,
            overall_policy_hash,
        }
    }

    /// Scans forward up to 7 days at 1-minute resolution (fast: checks schedule boundary minutes)
    /// to report the exact next policy state change to the user.
    fn find_next_transition(
        &self,
        now_utc: DateTime<Utc>,
        overrides: &RuntimeOverrides,
        current_hash: &str,
    ) -> (Option<String>, Option<i64>) {
        let tz = self.tz();
        // Collect candidate boundary offsets (all schedule starts/ends + ad-hoc ends)
        let mut candidate_mins = BTreeSet::new();
        let base_min = now_utc.timestamp() / 60;
        // Scan up to 48 hours at 5-minute stride, then narrow to exact minute
        for step in 1..=(48 * 60) {
            let probe = DateTime::<Utc>::from_timestamp((base_min + step) * 60, 0).unwrap_or(now_utc);
            let local = probe.with_timezone(&tz);
            let mins = local.hour() * 60 + local.minute();
            let is_boundary = self.schedules.iter().any(|s| {
                let st = parse_hhmm(&s.start).unwrap_or(0) % 1440;
                let en = parse_hhmm(&s.end).unwrap_or(0) % 1440;
                mins == st || mins == en
            }) || overrides
                .active_ad_hoc_sessions
                .iter()
                .any(|a| (a.ends_at / 60) == (base_min + step));

            if is_boundary {
                candidate_mins.insert(probe);
            }
        }

        for probe in candidate_mins {
            let sig = self.compute_fast_hash(probe, overrides);
            if sig != current_hash {
                let local = probe.with_timezone(&tz);
                let diff_min = (probe - now_utc).num_minutes().max(1);
                return (
                    Some(local.format("%a %H:%M %Z").to_string()),
                    Some(diff_min),
                );
            }
        }
        (None, None)
    }

    fn compute_fast_hash(&self, now_utc: DateTime<Utc>, overrides: &RuntimeOverrides) -> String {
        let tz = self.tz();
        let local = now_utc.with_timezone(&tz);
        let now_ts = now_utc.timestamp();
        let mut active_blocklists = BTreeSet::new();
        let mut all_websites_blocked = false;
        for sched in &self.schedules {
            if is_schedule_active(sched, local) {
                if sched.all_websites {
                    all_websites_blocked = true;
                }
                for bl in &sched.blocklists {
                    active_blocklists.insert(bl.as_str());
                }
            }
        }
        for sess in &overrides.active_ad_hoc_sessions {
            if now_ts >= sess.starts_at && now_ts < sess.ends_at {
                if sess.all_websites {
                    all_websites_blocked = true;
                }
                for bl in &sess.blocklists {
                    active_blocklists.insert(bl.as_str());
                }
            }
        }
        let mut blocked_domains = BTreeSet::new();
        for d in &self.anti_bypass.always_block_domains {
            blocked_domains.insert(normalize_domain(d));
        }
        let mut blocked_ios = BTreeSet::new();
        let mut blocked_santa = BTreeSet::new();
        for bl_name in active_blocklists {
            if let Some(bl) = self.blocklists.get(bl_name) {
                for d in &bl.domains {
                    let norm = normalize_domain(d);
                    if !overrides.removed_domains.contains(&norm) {
                        blocked_domains.insert(norm);
                    }
                }
                for b in &bl.ios_bundle_ids {
                    if !overrides.removed_ios_bundles.contains(b) {
                        blocked_ios.insert(b.as_str());
                    }
                }
                for sr in &bl.santa_rules {
                    blocked_santa.insert(format!("{}:{}", sr.rule_type, sr.identifier));
                }
            }
            if let Some(extra_d) = overrides.added_domains.get(bl_name) {
                for d in extra_d {
                    let norm = normalize_domain(d);
                    if !overrides.removed_domains.contains(&norm) {
                        blocked_domains.insert(norm);
                    }
                }
            }
            if let Some(extra_b) = overrides.added_ios_bundles.get(bl_name) {
                for b in extra_b {
                    if !overrides.removed_ios_bundles.contains(b) {
                        blocked_ios.insert(b.as_str());
                    }
                }
            }
            if let Some(extra_s) = overrides.added_santa_rules.get(bl_name) {
                for sr in extra_s {
                    blocked_santa.insert(format!("{}:{}", sr.rule_type, sr.identifier));
                }
            }
        }
        let ios_hash = hash_strings(blocked_ios.into_iter());
        let santa_hash = hash_strings(blocked_santa.iter().map(|s| s.as_str()));
        hash_strings(
            [
                if all_websites_blocked { "ALL_WEB:1" } else { "ALL_WEB:0" },
                ios_hash.as_str(),
                santa_hash.as_str(),
            ]
            .into_iter()
            .chain(blocked_domains.iter().map(|s| s.as_str())),
        )
    }
}

impl EffectiveState {
    /// Returns true if `qname` should be blocked by DNS right now.
    pub fn should_block_domain(&self, qname: &str) -> bool {
        let host = normalize_domain(qname);
        if host.is_empty() {
            return false;
        }
        // Infra allowlist always wins so MDM pushes & APNs never break during Better Sleep
        if domain_matches_any(&host, &self.infra_allow_domains) {
            return false;
        }
        if self.all_websites_blocked {
            return true;
        }
        domain_matches_any(&host, &self.blocked_domains)
    }

    /// Returns true if `qname` appears in any scheduled blocklist (used for TTL clamping).
    pub fn is_scheduled_domain(&self, qname: &str) -> bool {
        let host = normalize_domain(qname);
        domain_matches_any(&host, &self.all_scheduled_domains)
    }
}

pub fn normalize_domain(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn domain_matches_any(host: &str, set: &BTreeSet<String>) -> bool {
    if set.contains(host) {
        return true;
    }
    // Check parent labels: a.b.example.com -> b.example.com -> example.com
    let mut rem = host;
    while let Some(idx) = rem.find('.') {
        rem = &rem[idx + 1..];
        if set.contains(rem) {
            return true;
        }
    }
    false
}

fn hash_strings<'a>(iter: impl Iterator<Item = &'a str>) -> String {
    let mut h = Sha256::new();
    for s in iter {
        h.update(s.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())[..16].to_string()
}

pub fn parse_hhmm(s: &str) -> Result<u32> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 2 {
        return Err(anyhow!("expected HH:MM, got '{}'", s));
    }
    let h: u32 = parts[0].parse()?;
    let m: u32 = parts[1].parse()?;
    if (h == 24 && m == 0) || (h < 24 && m < 60) {
        Ok(h * 60 + m)
    } else {
        Err(anyhow!("time out of range: '{}'", s))
    }
}

pub fn parse_weekday(s: &str) -> Result<Weekday> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mon" | "monday" => Ok(Weekday::Mon),
        "tue" | "tues" | "tuesday" => Ok(Weekday::Tue),
        "wed" | "wednesday" => Ok(Weekday::Wed),
        "thu" | "thur" | "thurs" | "thursday" => Ok(Weekday::Thu),
        "fri" | "friday" => Ok(Weekday::Fri),
        "sat" | "saturday" => Ok(Weekday::Sat),
        "sun" | "sunday" => Ok(Weekday::Sun),
        _ => Err(anyhow!("unknown weekday: {}", s)),
    }
}

fn is_schedule_active(sched: &ScheduleRule, local: DateTime<Tz>) -> bool {
    let start = match parse_hhmm(&sched.start) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let end = match parse_hhmm(&sched.end) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let days: Vec<Weekday> = sched
        .days
        .iter()
        .filter_map(|d| parse_weekday(d).ok())
        .collect();

    let today = local.weekday();
    let yesterday = (local - Duration::days(1)).weekday();
    let now_min = local.hour() * 60 + local.minute();

    // 24-hour full-day schedule (00:00-24:00 or 00:00-00:00)
    if (start == 0 && end == 1440) || start == end {
        return days.contains(&today);
    }

    if start < end {
        // Same-day window: e.g. 01:00-07:00 or 06:00-12:00
        days.contains(&today) && now_min >= start && now_min < end
    } else {
        // Overnight wrap: e.g. 19:00-16:00 (or Fri/Sat 18:00-15:00)
        (days.contains(&today) && now_min >= start) || (days.contains(&yesterday) && now_min < end)
    }
}

fn parse_weekly_window(spec: &str) -> Result<(Weekday, u32, u32)> {
    let parts: Vec<&str> = spec.split_whitespace().collect();
    if parts.len() != 2 {
        return Err(anyhow!("weekly_edit_window must be 'Day HH:MM-HH:MM'"));
    }
    let day = parse_weekday(parts[0])?;
    let range: Vec<&str> = parts[1].split('-').collect();
    if range.len() != 2 {
        return Err(anyhow!("weekly_edit_window range must be 'HH:MM-HH:MM'"));
    }
    let start = parse_hhmm(range[0])?;
    let end = parse_hhmm(range[1])?;
    if start >= end {
        return Err(anyhow!("weekly_edit_window start must be before end"));
    }
    Ok((day, start, end))
}

fn is_in_weekly_window(spec: &str, local: DateTime<Tz>) -> bool {
    if spec.trim().is_empty() {
        return false;
    }
    if let Ok((day, start, end)) = parse_weekly_window(spec) {
        let mins = local.hour() * 60 + local.minute();
        local.weekday() == day && mins >= start && mins < end
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_policy() -> PolicyConfig {
        PolicyConfig::load(Path::new("config/policy.example.toml")).expect("load policy.example.toml")
    }

    fn chicago(y: i32, mo: u32, d: u32, h: u32, m: u32) -> DateTime<Utc> {
        chrono_tz::America::Chicago
            .with_ymd_and_hms(y, mo, d, h, m, 0)
            .single()
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn test_dedicated_free_window_weekday_4pm_to_7pm() {
        let p = sample_policy();
        let ov = RuntimeOverrides::default();
        // Wednesday 2026-12-16 17:00 CST (inside 4-7 PM free window)
        let st = p.evaluate(chicago(2026, 12, 16, 17, 0), &ov);
        assert!(!st.all_websites_blocked);
        // Short Form Videos STILL blocked 24/7
        assert!(st.should_block_domain("instagram.com"));
        assert!(st.should_block_domain("www.tiktok.com"));
        // Checks & X are FREE during 4-7 PM on Wednesday!
        assert!(!st.should_block_domain("x.com"));
        assert!(!st.should_block_domain("discord.com"));
        assert!(!st.should_block_domain("reddit.com"));
        // Anti-bypass Private Relay canary STILL blocked 24/7
        assert!(st.should_block_domain("mask.icloud.com"));
    }

    #[test]
    fn test_block_distractions_snaps_shut_at_7pm() {
        let p = sample_policy();
        let ov = RuntimeOverrides::default();
        // Wednesday 2026-12-16 19:00 CST
        let st = p.evaluate(chicago(2026, 12, 16, 19, 0), &ov);
        assert!(st.should_block_domain("x.com"));
        assert!(st.should_block_domain("api.x.com"));
        assert!(st.should_block_domain("reddit.com"));
        assert!(st.should_block_domain("discord.com"));
        assert!(st.blocked_ios_bundle_ids.contains("com.atebits.Tweetie2"));
        assert!(st.blocked_ios_bundle_ids.contains("com.burbn.instagram"));
        // Normal work sites allowed
        assert!(!st.should_block_domain("github.com"));
        assert!(!st.should_block_domain("crates.io"));
    }

    #[test]
    fn test_friday_block_x_trims_window_to_6pm() {
        let p = sample_policy();
        let ov = RuntimeOverrides::default();
        // Friday 2026-12-18 17:30 CST -> X allowed (4-6 PM)
        let st_free = p.evaluate(chicago(2026, 12, 18, 17, 30), &ov);
        assert!(!st_free.should_block_domain("x.com"));
        // Friday 2026-12-18 18:00 CST -> Block X kicks in! Reddit still allowed until 19:00!
        let st_x = p.evaluate(chicago(2026, 12, 18, 18, 0), &ov);
        assert!(st_x.should_block_domain("x.com"));
        assert!(!st_x.should_block_domain("reddit.com"));
        // Sunday 2026-12-20 18:30 CST -> Block X ended at 15:00 Sun, so X is FREE until 19:00!
        let st_sun = p.evaluate(chicago(2026, 12, 20, 18, 30), &ov);
        assert!(!st_sun.should_block_domain("x.com"));
    }

    #[test]
    fn test_better_sleep_blackout_preserves_apns_and_mdm() {
        let p = sample_policy();
        let ov = RuntimeOverrides::default();
        // Thursday 2026-12-17 02:30 CST -> Better Sleep active!
        let st = p.evaluate(chicago(2026, 12, 17, 2, 30), &ov);
        assert!(st.all_websites_blocked);
        assert!(st.should_block_domain("github.com"));
        assert!(st.should_block_domain("google.com"));
        // CRITICAL: Apple APNs & Focus Fortress server MUST stay allowed so 7 AM unlock arrives!
        assert!(!st.should_block_domain("courier.push.apple.com"));
        assert!(!st.should_block_domain("time.apple.com"));
        assert!(!st.should_block_domain("focus.example.com"));
        // Desktop apps (Santa rules) active during Better Sleep
        assert!(!st.blocked_santa_rules.is_empty());
    }

    #[test]
    fn test_good_morning_desktop_apps_and_checks() {
        let p = sample_policy();
        let ov = RuntimeOverrides::default();
        // Thursday 2026-12-17 09:00 CST -> Good Morning + Block Distractions + All Day
        let st = p.evaluate(chicago(2026, 12, 17, 9, 0), &ov);
        assert!(!st.all_websites_blocked);
        assert!(!st.should_block_domain("github.com"));
        assert!(st.should_block_domain("reddit.com"));
        assert!(!st.blocked_santa_rules.is_empty());
        // At 12:30 CST -> Good Morning ended, so desktop_apps unblocked while Checks stays blocked
        let st_aft = p.evaluate(chicago(2026, 12, 17, 12, 30), &ov);
        assert!(st_aft.blocked_santa_rules.is_empty());
        assert!(st_aft.should_block_domain("reddit.com"));
    }

    #[test]
    fn test_weekly_edit_window() {
        let p = sample_policy();
        let ov = RuntimeOverrides::default();
        assert!(p.evaluate(chicago(2026, 12, 20, 16, 15), &ov).in_edit_window);
        assert!(!p.evaluate(chicago(2026, 12, 20, 16, 35), &ov).in_edit_window);
        assert!(!p.evaluate(chicago(2026, 12, 16, 16, 15), &ov).in_edit_window);
    }
}
