//! Public-review admission. Only immutable IDs and times are persisted;
//! the signed body, customer names, GitHub tokens and review diffs are not.
use crate::config::Config;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const BINDING: &str = "PUBLIC_REVIEW_LEDGER";
pub const HOUR_MS: u64 = 3_600_000;
pub const DAY_MS: u64 = 24 * HOUR_MS;
pub const FUTURE_SKEW_MS: u64 = 5 * 60_000;
// Conservative spending limits, intentionally hard ceilings until reviewed.
pub const INSTALL_HOURLY: i64 = 5;
pub const INSTALL_DAILY: i64 = 25;
pub const REPO_HOURLY: i64 = 2;
pub const REPO_DAILY: i64 = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    pub app_id: u64,
    pub installation_id: u64,
    pub repository_id: u64,
    pub comment_id: u64,
    pub created_ms: u64,
}

impl Claim {
    pub fn from_signed_comment(
        cfg: &Config,
        payload: &Value,
        installation_id: u64,
        repository_id: u64,
    ) -> Option<Self> {
        let app_id = cfg.github_app_id.as_deref()?.parse::<u64>().ok()?;
        let comment_id = payload["comment"]["id"].as_u64()?;
        let created_ms = parse_created(payload["comment"]["created_at"].as_str()?)?;
        let claim = Self {
            app_id,
            installation_id,
            repository_id,
            comment_id,
            created_ms,
        };
        claim.valid_ids().then_some(claim)
    }

    pub fn valid_ids(&self) -> bool {
        self.app_id > 0 && self.installation_id > 0 && self.repository_id > 0 && self.comment_id > 0
    }

    pub fn object_name(&self) -> String {
        format!("app:{}:installation:{}", self.app_id, self.installation_id)
    }

    pub fn fresh(&self, now: u64) -> bool {
        self.valid_ids()
            && self.created_ms <= now.saturating_add(FUTURE_SKEW_MS)
            && self.created_ms > now.saturating_sub(DAY_MS)
    }
}

// GitHub emits UTC second-resolution timestamps in this field. Strict calendar
// validation is required before using our shared epoch conversion.
fn parse_created(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
        || b.iter()
            .enumerate()
            .any(|(i, c)| ![4, 7, 10, 13, 16, 19].contains(&i) && !c.is_ascii_digit())
    {
        return None;
    }
    let year: u32 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return None,
    };
    if year < 1970 || day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    crate::util::parse_iso8601_ms(s)
}

// One SQLite statement admits both the immutable comment and the quota,
// atomically. No external call or await is interposed. IDs are TEXT to avoid
// precision loss crossing the JS/Wasm boundary for GitHub 64-bit IDs.
pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS admissions (
    repository_id TEXT NOT NULL, comment_id TEXT NOT NULL,
    created_ms INTEGER NOT NULL, admitted_ms INTEGER NOT NULL,
    PRIMARY KEY (repository_id, comment_id)
)";
pub const PRUNE: &str = "DELETE FROM admissions WHERE created_ms <= ? AND admitted_ms <= ?";
pub const ADMIT: &str = "INSERT INTO admissions(repository_id,comment_id,created_ms,admitted_ms)
    SELECT ?1,?2,?3,?4
    WHERE NOT EXISTS (SELECT 1 FROM admissions WHERE repository_id=?1 AND comment_id=?2)
    AND (SELECT count(*) FROM admissions WHERE admitted_ms > ?5) < ?6
    AND (SELECT count(*) FROM admissions WHERE admitted_ms > ?7) < ?8
    AND (SELECT count(*) FROM admissions WHERE repository_id=?1 AND admitted_ms > ?5) < ?9
    AND (SELECT count(*) FROM admissions WHERE repository_id=?1 AND admitted_ms > ?7) < ?10
    RETURNING comment_id";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_timestamp_is_strict_and_replay_window_has_no_gap() {
        for bad in [
            "2026-02-29T01:00:00Z",
            "2026-12-31T24:00:00Z",
            "2026-04-31T01:00:00Z",
            "2026-12-31T01:00:00",
            "2026-12-31T01:00:60Z",
            "2026-12-31T01:00:00+00:00",
        ] {
            assert!(parse_created(bad).is_none(), "{bad}");
        }
        assert!(parse_created("2024-02-29T01:00:00Z").is_some());
        let created_ms = parse_created("2026-12-31T04:00:00Z").unwrap();
        let c = Claim {
            app_id: 91,
            installation_id: 92,
            repository_id: 93,
            comment_id: 94,
            created_ms,
        };
        assert!(c.fresh(created_ms + DAY_MS - 1));
        assert!(!c.fresh(created_ms + DAY_MS));
        assert!(c.fresh(created_ms - FUTURE_SKEW_MS));
        assert!(!c.fresh(created_ms - FUTURE_SKEW_MS - 1));
        assert_eq!(c.object_name(), "app:91:installation:92");
    }
}
