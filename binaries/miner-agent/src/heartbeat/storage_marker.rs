//! vali's heartbeat "storage not reported" marker (vali #1980).
//!
//! Every v7+ heartbeat body carries the storage keys. An agent that does
//! not report storage (`[heartbeat] emit_pools` off) still sends the
//! record-only v8/v9 parts by filling those keys with this marker:
//! `storage_config_revision` = u64::MAX beside a fixed placeholder pool
//! (`hippius_types` requires one). vali then treats the storage part like a
//! v6 heartbeat's: nothing recorded, routing unchanged.
//!
//! A vali WITHOUT #1980 would read the placeholder as a real report and
//! retire the node's real pools. So the agent sends the marker only while
//! the vali it talks to announces [`CAPABILITY`] in its heartbeat responses
//! ([`StorageMarkerCapability`]); otherwise the heartbeat stays v6. The
//! constant is mirrored here and in vali (`apps.telemetry.verifier`), not in
//! `hippius_types`, whose bytes the guest measurement KATs pin.
//!
//! This check is NOT the protection against a vali rollback; vali's
//! rollback floor (#1980) is. It is decided on the PREVIOUS response, so the
//! first heartbeat after a rollback can still carry the marker. The pusher
//! re-checks before every send and discards a marker the capability no
//! longer covers (`run_pusher_gated`), so at most one reaches the old vali.
//! It also assumes one vali version behind the Edge (vali runs a single API
//! replica); a mixed replica fleet would defeat it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hippius_types::storage_report::{DiskPoolReport, PoolClass, PoolState, StorageReport};

/// The reserved `storage_config_revision`: vali
/// `apps.telemetry.verifier.STORAGE_NOT_REPORTED_REVISION`.
pub const STORAGE_NOT_REPORTED_REVISION: u64 = u64::MAX;

/// What vali puts in `capabilities` of an accepted heartbeat response when
/// it understands the marker (vali `apps.telemetry.views.HEARTBEAT_CAPABILITIES`).
pub const CAPABILITY: &str = "heartbeat-storage-not-reported";

/// The largest response body read for the capability. vali's answer is a
/// few hundred bytes; anything larger is not looked at.
pub const MAX_RESPONSE_BYTES: usize = 4096;

/// The marker's storage part.
pub fn not_reported() -> StorageReport {
    StorageReport {
        disk_pools: vec![DiskPoolReport {
            id: "default".into(),
            class: PoolClass::Undeclared,
            total_gb: 0,
            available_gb: 0,
            budget_gb: 0,
            committed_gb: 0,
            os_disks: false,
            state: PoolState::Active,
            error: String::new(),
        }],
        dedicated_disks: Vec::new(),
        storage_config_revision: STORAGE_NOT_REPORTED_REVISION,
    }
}

/// Whether a 2xx heartbeat response body announces [`CAPABILITY`]: a JSON
/// object whose `capabilities` array holds it. Anything else (no field,
/// not JSON, too large) is "not announced".
pub fn announces(body: &[u8]) -> bool {
    if body.len() > MAX_RESPONSE_BYTES {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    value
        .get("capabilities")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|caps| caps.iter().any(|c| c.as_str() == Some(CAPABILITY)))
}

/// Whether a signed heartbeat's body carries the marker
/// (`storage_config_revision` = u64::MAX). A body that does not decode is
/// "no": it is not this module's to judge.
pub fn carries_marker(signed: &hippius_types::heartbeat::SignedMinerHeartbeat) -> bool {
    let Ok(ciborium::value::Value::Map(entries)) =
        ciborium::de::from_reader::<ciborium::value::Value, _>(signed.body.as_slice())
    else {
        return false;
    };
    entries.iter().any(|(k, v)| {
        matches!(k, ciborium::value::Value::Text(t) if t == "storage_config_revision")
            && matches!(v, ciborium::value::Value::Integer(i)
                if u64::try_from(*i).ok() == Some(STORAGE_NOT_REPORTED_REVISION))
    })
}

/// Whether the vali behind the Edge announced [`CAPABILITY`] in its LAST
/// heartbeat response. Starts `false`. Set only by a 2xx that announces
/// it; reset to `false` by a 2xx that does not, by any non-2xx answer and
/// by any transport failure (connect, TLS, timeout, a body that does not
/// read through). The builder reads it before building a marker; the
/// pusher reads it again before every send (retries and queued heartbeats
/// included) and discards a marker heartbeat while it is `false`. So after
/// a rollback at most ONE marker reaches the old vali: the one whose answer
/// revealed the rollback. After a 5xx or a transport error it is not
/// retried, but that one send may still have been applied by vali before
/// the answer was lost: "0 retries", not "0 markers applied".
#[derive(Clone, Default)]
pub struct StorageMarkerCapability(Arc<AtomicBool>);

impl StorageMarkerCapability {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn announced(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Record one accepted (2xx) response's body.
    pub fn observe(&self, body: &[u8]) {
        self.0.store(announces(body), Ordering::Release);
    }

    /// No usable answer (non-2xx, transport failure): not confirmed.
    pub fn reset(&self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marker_is_a_valid_report_with_the_reserved_revision() {
        let report = not_reported();
        assert!(report.validate().is_ok());
        assert_eq!(report.storage_config_revision, 18_446_744_073_709_551_615);
        assert!(report.dedicated_disks.is_empty());
    }

    #[test]
    fn only_the_capability_in_the_array_counts() {
        assert!(announces(
            br#"{"envelope_id":"x","created":true,"capabilities":["heartbeat-storage-not-reported"]}"#
        ));
        assert!(announces(
            br#"{"capabilities":["other","heartbeat-storage-not-reported"]}"#
        ));
        // Today's vali (no field), another value, a wrong shape, not JSON.
        assert!(!announces(br#"{"envelope_id":"x","created":true}"#));
        assert!(!announces(br#"{"capabilities":["heartbeat-storage"]}"#));
        assert!(!announces(
            br#"{"capabilities":"heartbeat-storage-not-reported"}"#
        ));
        assert!(!announces(br#"heartbeat-storage-not-reported"#));
        assert!(!announces(b""));
        let mut big = br#"{"capabilities":["heartbeat-storage-not-reported"],"pad":""#.to_vec();
        big.extend(std::iter::repeat_n(b'x', MAX_RESPONSE_BYTES));
        big.extend(br#""}"#);
        assert!(!announces(&big));
    }

    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn repo_file(rel: &str) -> String {
        std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
    }

    /// The marker's line in vali. The rollback floor names this exact line.
    const VALI_MARKER_LINE: &str = "STORAGE_NOT_REPORTED_REVISION = 2**64 - 1";

    /// The #1980 floor's lines: the constant and the ingest condition that
    /// acts on it.
    const VALI_FLOOR_LINES: [(&str, &str); 2] = [
        ("vali/apps/telemetry/verifier.py", VALI_MARKER_LINE),
        (
            "vali/apps/telemetry/service.py",
            "and hb.declared_storage.reported",
        ),
    ];

    /// The agent may only send the marker if vali can never be rolled back
    /// below #1980: the rollback floor (`check_vali_rollback_floor.py`)
    /// must cover it, either as the #1980 content floor or with a
    /// `FLOOR_COMMIT` whose tree already holds the marker (an ancestor
    /// relation to the #1980 merge, checked by content). On a miner-agent-only
    /// release branch cut from a pre-#1980 snapshot where the floor script is
    /// absent, assert the wire constants directly.
    #[test]
    fn the_vali_rollback_floor_covers_1980() {
        assert_eq!(STORAGE_NOT_REPORTED_REVISION, u64::MAX);
        assert_eq!(CAPABILITY, "heartbeat-storage-not-reported");
        let floor_script = ".github/scripts/check_vali_rollback_floor.py";
        if !repo_root().join(floor_script).exists() {
            return;
        }
        let check = repo_file(floor_script);
        // The content floor: #1980, with both of its lines.
        let content_floor = check.contains("pr=\"#1980\"")
            && VALI_FLOOR_LINES
                .iter()
                .all(|(path, line)| check.contains(&format!("(\"{path}\", \"{line}\")")));
        // Or a commit floor whose tree already holds both lines.
        let commit_floor = check
            .lines()
            .find_map(|l| l.strip_prefix("FLOOR_COMMIT = \""))
            .and_then(|rest| rest.strip_suffix('"'))
            .is_some_and(|sha| {
                VALI_FLOOR_LINES.iter().all(|(path, line)| {
                    std::process::Command::new("git")
                        .args(["show", &format!("{sha}:{path}")])
                        .current_dir(env!("CARGO_MANIFEST_DIR"))
                        .output()
                        .is_ok_and(|out| {
                            out.status.success()
                                && String::from_utf8_lossy(&out.stdout)
                                    .lines()
                                    .any(|l| l.trim() == *line)
                        })
                })
            });
        assert!(
            content_floor || commit_floor,
            "the vali rollback floor must be at or past #1980 before the agent sends the marker"
        );
    }

    /// The agent's constants are vali's.
    #[test]
    fn the_constants_match_vali() {
        assert_eq!(STORAGE_NOT_REPORTED_REVISION, u64::MAX); // 2**64 - 1
        assert_eq!(CAPABILITY, "heartbeat-storage-not-reported");
        if !repo_root()
            .join(".github/scripts/check_vali_rollback_floor.py")
            .exists()
        {
            return;
        }
        let verifier = repo_file("vali/apps/telemetry/verifier.py");
        assert!(verifier.lines().any(|l| l.trim() == VALI_MARKER_LINE));
        let views = repo_file("vali/apps/telemetry/views.py");
        assert!(views.contains(&format!(
            "HEARTBEAT_CAPABILITIES: tuple[str, ...] = (\"{CAPABILITY}\",)"
        )));
    }

    #[test]
    fn the_last_response_decides() {
        let cap = StorageMarkerCapability::new();
        assert!(!cap.announced());
        cap.observe(br#"{"capabilities":["heartbeat-storage-not-reported"]}"#);
        assert!(cap.announced());
        // A vali rolled back below #1980 stops announcing it.
        cap.observe(br#"{"created":true}"#);
        assert!(!cap.announced());
    }
}
