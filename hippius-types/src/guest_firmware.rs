//! The guest firmwares (OVMF images) a miner advertises in a `v9`
//! heartbeat (docs/design/guest-upgrade-firmware-target.md §7.2): each
//! file's absolute path and the SHA-256 of its bytes.
//!
//! A non-authoritative availability hint, never a security input. A miner can
//! claim a file it lacks, or drop it after the claim; the KBS and the
//! launch-digest recompute still protect the KEK. vali only uses it to
//! avoid sending an honest miner a launch it cannot boot.
//!
//! The `Serialize` impl exists for the verifier's JSON echo only. The wire
//! encoding is [`to_entry`], inside the heartbeat's canonical map; never
//! serde-encode these types into a signed body.

#[allow(unused_imports)]
// per-module slice of the alloc prelude — not every module needs every item
use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use ciborium::value::Value;
use serde::Serialize;

use crate::map_decode::{array_at, charset, exact_map, kv, text_at};

/// At most this many firmwares per heartbeat.
pub const MAX_GUEST_FIRMWARES: usize = 8;
/// The longest firmware path: a leading `/` plus at most 255 bytes, the
/// same bound as vali's firmware registry (`ovmf_firmware._PATH`).
pub const MAX_GUEST_FIRMWARE_PATH_LEN: usize = 256;
/// The heartbeat map key.
pub const GUEST_FIRMWARES_KEY: &str = "guest_firmwares";

const FIRMWARE_KEYS: [&str; 2] = ["path", "sha256"];

/// Why a firmware list is malformed. A closed vocabulary of
/// `&'static str`, like the rest of the heartbeat format.
pub type FirmwareResult<T> = core::result::Result<T, &'static str>;

/// One guest firmware file the miner holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuestFirmware {
    /// The file's absolute path on the miner, as a launch order names it.
    pub path: String,
    /// SHA-256 of the file's bytes, 64 lowercase hex.
    pub sha256: String,
}

fn is_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-')
}

/// `true` for a firmware path under the registry's rules
/// (`ovmf_firmware._check_path`): `/` followed by 1..=255 bytes of
/// `[A-Za-z0-9._/-]`, no `//`, no `..` segment.
pub fn is_valid_guest_firmware_path(path: &str) -> bool {
    path.starts_with('/')
        && charset(path, 2, MAX_GUEST_FIRMWARE_PATH_LEN, is_path_byte)
        && !path.contains("//")
        && !path.split('/').any(|segment| segment == "..")
}

/// `true` for 64 lowercase hex.
pub fn is_valid_sha256_hex(sha: &str) -> bool {
    charset(sha, 64, 64, |b| {
        b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
    })
}

impl GuestFirmware {
    fn validate(&self) -> FirmwareResult<()> {
        if !is_valid_guest_firmware_path(&self.path) {
            return Err("guest-firmware-path");
        }
        if !is_valid_sha256_hex(&self.sha256) {
            return Err("guest-firmware-sha256");
        }
        Ok(())
    }

    fn to_value(&self) -> Value {
        Value::Map(alloc::vec![
            kv("path", Value::Text(self.path.clone())),
            kv("sha256", Value::Text(self.sha256.clone())),
        ])
    }

    fn from_value(v: &Value) -> FirmwareResult<Self> {
        let e =
            exact_map(v, &FIRMWARE_KEYS, "guest firmware").map_err(|_| "guest-firmware-shape")?;
        let bad = |_| "guest-firmware-shape";
        let out = GuestFirmware {
            path: text_at(e, "path").map_err(bad)?,
            sha256: text_at(e, "sha256").map_err(bad)?,
        };
        out.validate()?;
        Ok(out)
    }
}

/// Every invariant of a well-formed `v9` list: 0..=[`MAX_GUEST_FIRMWARES`]
/// entries, each well-formed, strictly sorted by path (so unique). Empty
/// is valid: the miner holds no matching file it could read.
pub fn validate(firmwares: &[GuestFirmware]) -> FirmwareResult<()> {
    if firmwares.len() > MAX_GUEST_FIRMWARES {
        return Err("guest-firmware-count");
    }
    for f in firmwares {
        f.validate()?;
    }
    if firmwares.windows(2).any(|w| w[0].path >= w[1].path) {
        return Err("guest-firmware-order");
    }
    Ok(())
}

/// The `v9` heartbeat map entry.
pub fn to_entry(firmwares: &[GuestFirmware]) -> FirmwareResult<(Value, Value)> {
    validate(firmwares)?;
    Ok(kv(
        GUEST_FIRMWARES_KEY,
        Value::Array(firmwares.iter().map(GuestFirmware::to_value).collect()),
    ))
}

/// Decode and validate the list from a `v9` heartbeat body's map entries
/// (the key must be present; the caller has already checked the body's
/// key count).
pub fn from_entries(entries: &[(Value, Value)]) -> FirmwareResult<Vec<GuestFirmware>> {
    let items = array_at(entries, GUEST_FIRMWARES_KEY).map_err(|_| "guest-firmware-shape")?;
    if items.len() > MAX_GUEST_FIRMWARES {
        return Err("guest-firmware-count");
    }
    let out = items
        .iter()
        .map(GuestFirmware::from_value)
        .collect::<FirmwareResult<Vec<_>>>()?;
    validate(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};

    fn fw(path: &str) -> GuestFirmware {
        GuestFirmware {
            path: path.into(),
            sha256: "ab".repeat(32),
        }
    }

    fn round_trip(list: &[GuestFirmware]) -> FirmwareResult<Vec<GuestFirmware>> {
        let entry = to_entry(list)?;
        from_entries(&[entry])
    }

    #[test]
    fn round_trips_empty_one_and_the_cap() {
        assert_eq!(round_trip(&[]).unwrap(), vec![]);
        let one = vec![fw("/var/lib/hippius-miner/ovmf.fd")];
        assert_eq!(round_trip(&one).unwrap(), one);
        let full: Vec<_> = (0..MAX_GUEST_FIRMWARES)
            .map(|i| fw(&format!("/var/lib/hippius-miner/ovmf-{i}.fd")))
            .collect();
        assert_eq!(round_trip(&full).unwrap(), full);
    }

    #[test]
    fn more_than_eight_is_refused_on_both_sides() {
        let nine: Vec<_> = (0..=MAX_GUEST_FIRMWARES)
            .map(|i| fw(&format!("/f/ovmf-{i}.fd")))
            .collect();
        assert_eq!(validate(&nine), Err("guest-firmware-count"));
        assert!(to_entry(&nine).is_err());
        let raw = kv(
            GUEST_FIRMWARES_KEY,
            Value::Array(nine.iter().map(GuestFirmware::to_value).collect()),
        );
        assert_eq!(from_entries(&[raw]), Err("guest-firmware-count"));
    }

    #[test]
    fn unsorted_or_duplicate_paths_are_refused() {
        assert_eq!(
            validate(&[fw("/b.fd"), fw("/a.fd")]),
            Err("guest-firmware-order")
        );
        assert_eq!(
            validate(&[fw("/a.fd"), fw("/a.fd")]),
            Err("guest-firmware-order")
        );
    }

    #[test]
    fn path_rules_match_the_registry() {
        for ok in [
            "/a",
            "/var/lib/hippius-miner/ovmf.fd",
            "/var/lib/hippius-miner/ovmf-static-acpi_v2.fd",
            "/x/./y",
            "/x/...",
        ] {
            assert!(is_valid_guest_firmware_path(ok), "{ok}");
        }
        let longest = format!("/{}", "a".repeat(MAX_GUEST_FIRMWARE_PATH_LEN - 1));
        assert!(is_valid_guest_firmware_path(&longest));
        let too_long = format!("/{}", "a".repeat(MAX_GUEST_FIRMWARE_PATH_LEN));
        for bad in [
            "",
            "/",
            "relative/ovmf.fd",
            "/var//ovmf.fd",
            "/var/../etc/shadow",
            "/..",
            "/var/lib/ovmf fd",
            "/var/lib/ovmf.fd\n",
            "/var/lib/caf\u{e9}.fd",
            "/a:b",
            too_long.as_str(),
        ] {
            assert!(!is_valid_guest_firmware_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn sha_must_be_64_lowercase_hex() {
        assert!(is_valid_sha256_hex(&"0f".repeat(32)));
        for bad in [
            "AB".repeat(32),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
            String::new(),
        ] {
            assert!(!is_valid_sha256_hex(&bad), "{bad}");
            let mut f = fw("/a.fd");
            f.sha256 = bad;
            assert_eq!(validate(&[f]), Err("guest-firmware-sha256"));
        }
    }

    #[test]
    fn decode_rejects_extra_missing_and_mistyped_keys() {
        let entry = |v: Value| kv(GUEST_FIRMWARES_KEY, Value::Array(vec![v]));
        let sha = Value::Text("ab".repeat(32));
        for bad in [
            Value::Map(vec![kv("path", Value::Text("/a.fd".into()))]),
            Value::Map(vec![
                kv("path", Value::Text("/a.fd".into())),
                kv("sha256", sha.clone()),
                kv("size", Value::Integer(1.into())),
            ]),
            Value::Map(vec![
                kv("path", Value::Integer(1.into())),
                kv("sha256", sha.clone()),
            ]),
            Value::Text("/a.fd".into()),
        ] {
            assert_eq!(from_entries(&[entry(bad)]), Err("guest-firmware-shape"));
        }
        assert_eq!(
            from_entries(&[kv(GUEST_FIRMWARES_KEY, Value::Text("x".into()))]),
            Err("guest-firmware-shape")
        );
        assert_eq!(from_entries(&[]), Err("guest-firmware-shape"));
    }
}
