//! `verify-heartbeat` subcommand — §K miner-heartbeat signature +
//! schema validation (PR-Part4-A).
//!
//! ## Why this is a NEW pattern — data-bearing output
//!
//! The `verify-edge-telemetry` / `verify-served-receipt` subcommands
//! (see [`crate::telemetry`]) return only `{"tag":"ok"}` — the broker
//! already holds the body, so success needs no echo. A heartbeat is
//! different: vali's heartbeat ingest gate (#127) must enforce the
//! `±300 s` timestamp anti-skew AND the monotonic `sequence` replay
//! defence, and it must do so WITHOUT decoding CBOR in Python (the
//! canonical wire format is single-sourced in Rust). So this
//! subcommand is **data-bearing**: a fully-valid heartbeat returns
//! the decoded body fields for the Django gate to act on.
//!
//! ## Wire contract — the stable JSON the Django consumer parses
//!
//! - stdin: the canonical-CBOR [`SignedMinerHeartbeat`] envelope.
//! - `--vk-hex`: the miner's 32-byte Ed25519 verifying key. vali
//!   resolves it from the registered `TelemetrySource` — it is NEVER
//!   read from the (untrusted) envelope.
//! - stdout, always one JSON object:
//!   - accept → `{"ok":true,"body":{schema_version,domain,miner_id,
//!     timestamp_unix,sequence,vm_count_running,vm_count_total,
//!     cpu_load_1m_centi,memory_total_mib,memory_available_mib,
//!     graceful_exit_requested[,cvm_cpu_budget,cvm_memory_mb_budget,
//!     asid_capacity,asid_used[,cvm_disk_gb_budget,data_disk_total_gb,
//!     data_disk_available_gb,staging_disk_available_gb[,snp_enabled,
//!     cpus_offline,snp_launches_since_boot,df_flush_failures
//!     [,agent_version[,disk_pools,dedicated_disks,
//!     storage_config_revision]]]]]}}` —
//!     `graceful_exit_requested` is the `v2`..`v6` flag (always
//!     emitted; `false` for a `v1` body, which never carries the key).
//!     The four capacity keys are emitted ONLY for a `v3`+ body (raw
//!     values, `0` = the miner could not read it); a `v1`/`v2` output
//!     never carries them, so the consumer can tell "no declaration" from
//!     "declared unknown". The four disk keys (GiB) are emitted ONLY for a
//!     `v4`+ body, with the same `0` = unknown convention, the four
//!     host-health keys ONLY for a `v5`+ body (raw signed values),
//!     `agent_version` ONLY for a `v6`+ body (a checked
//!     `[0-9A-Za-z._-]{1,32}` string), and the three storage keys ONLY for
//!     a `v7` body (the `hippius_types::storage_report::StorageReport`,
//!     validated: pools 1..=4, dedicated disks 0..=24, both sorted by id).
//!   - reject → `{"ok":false,"error_class":"<class>"}`
//! - On a reject the body fields are **never** echoed — even a body
//!   that decoded cleanly but failed a later gate yields only the
//!   class. The fields appear in the output ONLY on full success.
//! - exit: `0` on any validation outcome (accept OR reject); `2` on a
//!   CLI usage error (a malformed `--vk-hex`) with a stderr line and
//!   NO JSON; `1` on a stdin/stdout IO failure.
//!
//! ## Gate order — fail-closed, defence-in-depth
//!
//! size cap → envelope canonical-CBOR → envelope decode → strict-shape
//! re-encode → Ed25519 `verify_strict` over `body` → body
//! canonical-CBOR → body decode → `schema_version` / `domain` /
//! `miner_id`. Each gate runs strictly before the next; the body fields
//! are read only after the signature is proven.
//!
//! The strict-shape gate re-encodes the decoded envelope and demands
//! byte-equality with the input: a canonical-CBOR check alone proves
//! only that the bytes are *some* deterministic value, not that they
//! are the `{body: bstr, sig: bstr}` shape — `serde_bytes` would also
//! accept a `body`/`sig` carried as a CBOR array of integers. The
//! canonical check on the inner `body` is run separately from the
//! envelope's: the body is a nested document, so a non-canonical inner
//! body cannot slip in behind a canonical envelope.

use std::io::{self, Read, Write};
use std::process::ExitCode;

use ciborium::value::Value;
use ed25519_dalek::{Signature, VerifyingKey};
use hippius_types::cbor::assert_canonical;
use hippius_types::heartbeat::{
    is_valid_agent_version, SignedMinerHeartbeat, DOMAIN, MAX_MINER_ID_LEN, SCHEMA_VERSION,
    SCHEMA_VERSION_AGENT_VERSION, SCHEMA_VERSION_CAPACITY, SCHEMA_VERSION_DISK,
    SCHEMA_VERSION_GRACEFUL_EXIT, SCHEMA_VERSION_HOST_HEALTH, SCHEMA_VERSION_STORAGE,
    SIGNATURE_LEN,
};
use hippius_types::storage_report::StorageReport;
use serde::Serialize;

/// Exit code on a validation outcome — accept OR reject. The JSON
/// `{"ok":…}` envelope carries the verdict.
const EXIT_OK: u8 = 0;
/// Exit code on a stdin/stdout IO failure — no JSON was emitted.
const EXIT_INTERNAL: u8 = 1;
/// Exit code on a CLI usage error (a malformed `--vk-hex`). A stderr
/// line is emitted; NO JSON — the Django consumer parses stdout only.
const EXIT_USAGE: u8 = 2;

/// Hard cap on the `SignedMinerHeartbeat` envelope read from stdin; a
/// larger blob is rejected BEFORE any CBOR decode (parser hardening).
/// A `v1`..`v6` heartbeat is well under 1 KiB; a worst-case `v7` (4 pools
/// and 24 dedicated disks, every string at its maximum) is about 9 KiB
/// (`worst_case_v7_fits_the_cap`). vali's heartbeat view carries the same
/// cap.
const MAX_HEARTBEAT_BYTES: u64 = 16 * 1024;

/// A canonical `v1` `MinerHeartbeat` body is exactly this many CBOR-map
/// fields. A `v1` body with any extra or missing key is malformed.
const HEARTBEAT_FIELD_COUNT: usize = 10;

/// A canonical `v2` body carries one extra key
/// (`graceful_exit_requested`), so the expected count is one greater.
/// The version drives the count: see [`expected_field_count`].
const HEARTBEAT_FIELD_COUNT_V2: usize = HEARTBEAT_FIELD_COUNT + 1;

/// A canonical `v3` body is the `v2` body plus the four capacity
/// declarations (`cvm_cpu_budget`, `cvm_memory_mb_budget`,
/// `asid_capacity`, `asid_used`).
const HEARTBEAT_FIELD_COUNT_V3: usize = HEARTBEAT_FIELD_COUNT_V2 + 4;

/// A canonical `v4` body is the `v3` body plus the four disk declarations
/// (`cvm_disk_gb_budget`, `data_disk_total_gb`, `data_disk_available_gb`,
/// `staging_disk_available_gb`).
const HEARTBEAT_FIELD_COUNT_V4: usize = HEARTBEAT_FIELD_COUNT_V3 + 4;

/// A canonical `v5` body is the `v4` body plus the four host-health fields
/// (`snp_enabled`, `cpus_offline`, `snp_launches_since_boot`,
/// `df_flush_failures`).
const HEARTBEAT_FIELD_COUNT_V5: usize = HEARTBEAT_FIELD_COUNT_V4 + 4;

/// A canonical `v6` body is the `v5` body plus `agent_version`.
const HEARTBEAT_FIELD_COUNT_V6: usize = HEARTBEAT_FIELD_COUNT_V5 + 1;

/// A canonical `v7` body is the `v6` body plus the storage report
/// (`disk_pools`, `dedicated_disks`, `storage_config_revision`).
const HEARTBEAT_FIELD_COUNT_V7: usize = HEARTBEAT_FIELD_COUNT_V6 + 3;

/// The exact CBOR-map field count a body of `schema_version` must carry
/// — 27 for `v7`, 24 for `v6`, 23 for `v5`, 19 for `v4`, 15 for `v3`, 11
/// for `v2`, 10 for every other (incl. `v1`). An unknown version gets the
/// `v1` count here and fails closed at the schema gate after decode.
fn expected_field_count(schema_version: i128) -> usize {
    if schema_version == i128::from(SCHEMA_VERSION_STORAGE) {
        HEARTBEAT_FIELD_COUNT_V7
    } else if schema_version == i128::from(SCHEMA_VERSION_AGENT_VERSION) {
        HEARTBEAT_FIELD_COUNT_V6
    } else if schema_version == i128::from(SCHEMA_VERSION_HOST_HEALTH) {
        HEARTBEAT_FIELD_COUNT_V5
    } else if schema_version == i128::from(SCHEMA_VERSION_DISK) {
        HEARTBEAT_FIELD_COUNT_V4
    } else if schema_version == i128::from(SCHEMA_VERSION_CAPACITY) {
        HEARTBEAT_FIELD_COUNT_V3
    } else if schema_version == i128::from(SCHEMA_VERSION_GRACEFUL_EXIT) {
        HEARTBEAT_FIELD_COUNT_V2
    } else {
        HEARTBEAT_FIELD_COUNT
    }
}

/// Closed `error_class` vocabulary — `&'static str` literals only, so
/// no envelope byte can ever be interpolated into the output (the §K
/// no-leak discipline). Keep in sync with the Django consumer (#127).
mod error_class {
    /// The stdin envelope exceeded [`super::MAX_HEARTBEAT_BYTES`].
    pub const BODY_TOO_LARGE: &str = "body_too_large";
    /// The envelope — or the inner body — was not canonical CBOR, or
    /// the envelope did not match the one canonical `{body, sig}` shape.
    pub const NOT_CANONICAL_CBOR: &str = "not_canonical_cbor";
    /// The bytes did not decode as a `SignedMinerHeartbeat` envelope.
    pub const ENVELOPE_DECODE_FAILED: &str = "envelope_decode_failed";
    /// Ed25519 `verify_strict` of `body` against `--vk-hex` failed.
    pub const SIGNATURE_INVALID: &str = "signature_invalid";
    /// The signed body did not decode to the `MinerHeartbeat` shape.
    pub const BODY_DECODE_FAILED: &str = "body_decode_failed";
    /// `body.schema_version` was not [`super::SCHEMA_VERSION`].
    pub const WRONG_SCHEMA_VERSION: &str = "wrong_schema_version";
    /// `body.domain` was not [`super::DOMAIN`].
    pub const WRONG_DOMAIN: &str = "wrong_domain";
    /// `body.miner_id` was empty or longer than the registry cap.
    pub const MINER_ID_INVALID: &str = "miner_id_invalid";
    /// A `v3`/`v4` body declared `asid_used > asid_capacity` with a known
    /// (non-zero) capacity, or a `v4` body declared
    /// `data_disk_available_gb > data_disk_total_gb` with a known total —
    /// a self-contradictory declaration.
    pub const CAPACITY_INVALID: &str = "capacity_invalid";
    /// A `v6` body's `agent_version` was empty, longer than 32 bytes, or
    /// outside `[0-9A-Za-z._-]`.
    pub const AGENT_VERSION_INVALID: &str = "agent_version_invalid";
    /// A `v7` body's storage report was malformed: a pool or dedicated
    /// disk with a bad id, state, size or code, a count out of range, an
    /// unsorted list, or a key missing or extra inside an entry.
    pub const STORAGE_INVALID: &str = "storage_invalid";
}

#[derive(clap::Args)]
pub struct VerifyHeartbeatArgs {
    /// 32-byte hex Ed25519 verifying key of the miner. vali resolves
    /// this from the registered `TelemetrySource` — it is NEVER read
    /// from the (untrusted) envelope.
    #[arg(long)]
    vk_hex: String,
}

/// The decoded heartbeat body echoed on a successful validation.
///
/// A faithful, explicit mirror of `hippius_types::heartbeat::
/// MinerHeartbeat` (which carries no `serde` derive — its canonical
/// encoder is hand-built so every signer goes through it). This struct
/// is constructed only AFTER every gate passes, so a `Serialize` here
/// can never echo an unverified field.
#[derive(Serialize, Debug)]
struct HeartbeatBody {
    schema_version: u8,
    domain: String,
    miner_id: String,
    timestamp_unix: i64,
    sequence: u64,
    vm_count_running: u32,
    vm_count_total: u32,
    cpu_load_1m_centi: u32,
    memory_total_mib: u32,
    memory_available_mib: u32,
    /// The `v2` graceful-exit flag. A `v1` body never carries the key,
    /// so it is `false` there; a `v2` body decodes the real CBOR bool.
    /// Always emitted in the JSON output so the Django consumer parses
    /// one stable shape across both versions (it defaults the key to
    /// `false` if absent, so this is backward-compatible regardless).
    graceful_exit_requested: bool,
    /// `v3`-only capacity declarations. `None` (and so ABSENT from the
    /// JSON) for `v1`/`v2`; for `v3` the raw signed value, `0` = the
    /// miner could not read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    cvm_cpu_budget: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cvm_memory_mb_budget: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asid_capacity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asid_used: Option<u32>,
    /// `v4`/`v5` disk declarations (GiB). `None` (ABSENT from the JSON)
    /// for `v1`/`v2`/`v3`; otherwise the raw signed value, `0` = unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    cvm_disk_gb_budget: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_disk_total_gb: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_disk_available_gb: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    staging_disk_available_gb: Option<u32>,
    /// `v5`-only host-health report. `None` (ABSENT from the JSON) for
    /// every earlier version; for `v5` the raw signed value.
    #[serde(skip_serializing_if = "Option::is_none")]
    snp_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpus_offline: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snp_launches_since_boot: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    df_flush_failures: Option<u32>,
    /// `v6`-only: the miner-agent's release tag. `None` (ABSENT from the
    /// JSON) for every earlier version; for `v6` the signed string, echoed
    /// only after [`is_valid_agent_version`] accepts it.
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_version: Option<String>,
    /// `v7`-only storage report, flattened into the three keys
    /// `disk_pools`, `dedicated_disks`, `storage_config_revision`. `None`
    /// (ABSENT from the JSON) for every earlier version.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    storage: Option<StorageReport>,
}

/// `verify-heartbeat` entry point.
pub fn run(args: VerifyHeartbeatArgs) -> ExitCode {
    // The verifying key is a CLI argument, not envelope data: a
    // malformed value is an operator/vali usage error — exit 2 with a
    // stderr line, and NO JSON (the consumer parses stdout only).
    let vk = match parse_vk(&args.vk_hex) {
        Ok(vk) => vk,
        Err(message) => {
            eprintln!("hippius-ticket-validator: verify-heartbeat: {message}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    // `take(MAX + 1)` so an over-cap envelope is detected (a read of
    // MAX+1) without ever buffering an unbounded stream.
    let mut buf = Vec::new();
    if let Err(e) = io::stdin()
        .lock()
        .take(MAX_HEARTBEAT_BYTES + 1)
        .read_to_end(&mut buf)
    {
        eprintln!("hippius-ticket-validator: verify-heartbeat: stdin read failed: {e}");
        return ExitCode::from(EXIT_INTERNAL);
    }

    emit(verify(&buf, &vk))
}

/// Serialize the validation outcome to stdout as the stable JSON
/// contract. A reject carries ONLY the closed-vocabulary class.
fn emit(outcome: Result<HeartbeatBody, &'static str>) -> ExitCode {
    let json = match outcome {
        Ok(body) => serde_json::json!({ "ok": true, "body": body }),
        Err(class) => serde_json::json!({ "ok": false, "error_class": class }),
    };
    // The JSON carries no trailing newline, so the `LineWriter` behind
    // `Stdout` would not flush it before the lock drops — and a
    // drop-time flush failure is silently swallowed. Flush explicitly
    // so a broken stdout pipe surfaces as an exit-1 IO failure, never a
    // false exit-0 the Django consumer would read as "no output".
    let mut stdout = io::stdout().lock();
    let written = serde_json::to_writer(&mut stdout, &json)
        .map_err(io::Error::from)
        .and_then(|()| stdout.flush());
    match written {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("hippius-ticket-validator: verify-heartbeat: stdout write failed: {e}");
            ExitCode::from(EXIT_INTERNAL)
        }
    }
}

/// Core validation. Returns the decoded body on full success, or a
/// closed-vocabulary `error_class` on the first failing gate. Visible
/// at module scope so the unit tests drive it without a child process.
fn verify(buf: &[u8], vk: &VerifyingKey) -> Result<HeartbeatBody, &'static str> {
    // 1. Size cap — BEFORE any decode.
    if buf.len() as u64 > MAX_HEARTBEAT_BYTES {
        return Err(error_class::BODY_TOO_LARGE);
    }
    // 2. Envelope canonical-CBOR — a cheap pre-filter, BEFORE the
    //    structural decode, so non-canonical bytes never reach the
    //    typed `deny_unknown_fields` decoder.
    if assert_canonical(buf).is_err() {
        return Err(error_class::NOT_CANONICAL_CBOR);
    }
    // 3. Envelope decode (`SignedMinerHeartbeat` is `deny_unknown_fields`).
    let envelope: SignedMinerHeartbeat =
        ciborium::de::from_reader(buf).map_err(|_| error_class::ENVELOPE_DECODE_FAILED)?;
    // 4. Strict-shape gate. Gate 2 only proves `buf` is SOME
    //    deterministic CBOR value — NOT that it is the canonical
    //    `{body: bstr, sig: bstr}` shape. `serde_bytes` also decodes a
    //    `body`/`sig` carried as a CBOR array of integers (or behind a
    //    tag), so a wrong-shape envelope with an otherwise-valid
    //    signature would slip past. Re-encode the typed envelope —
    //    `SignedMinerHeartbeat::canonical()` always emits byte strings,
    //    sorted keys, no tags — and require byte-for-byte equality: a
    //    heartbeat envelope has exactly ONE valid wire encoding.
    let recanonical = envelope
        .canonical()
        // The only reachable error is a non-[`SIGNATURE_LEN`]-byte
        // `sig` field — a signature defect, classified as such.
        .map_err(|_| error_class::SIGNATURE_INVALID)?;
    if recanonical.as_slice() != buf {
        return Err(error_class::NOT_CANONICAL_CBOR);
    }
    // 5. Ed25519 verify over the exact `body` bytes — BEFORE any body
    //    field is read. `verify_strict` also rejects non-canonical
    //    signature encodings + small-order keys. Gate 4's `canonical()`
    //    has already proven `sig` is exactly [`SIGNATURE_LEN`] bytes.
    let sig_bytes: [u8; SIGNATURE_LEN] = envelope
        .sig
        .as_slice()
        .try_into()
        .map_err(|_| error_class::SIGNATURE_INVALID)?;
    let signature = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&envelope.body, &signature)
        .map_err(|_| error_class::SIGNATURE_INVALID)?;
    // 6. Inner-body canonical-CBOR — checked SEPARATELY from the
    //    envelope: the body is a nested CBOR document carried as a byte
    //    string, so gate 4's outer-shape proof says nothing about it. A
    //    miner that signs a non-canonical body must not slip it past.
    if assert_canonical(&envelope.body).is_err() {
        return Err(error_class::NOT_CANONICAL_CBOR);
    }
    // 7. Body decode — `MinerHeartbeat` carries no `Deserialize`, so
    //    the CBOR map is walked explicitly.
    let body = decode_body(&envelope.body)?;
    // 8. Schema / domain / miner_id gates. BOTH wire versions are
    //    accepted — `v1` (10 fields) and `v2` (11 fields, the
    //    graceful-exit flag). `decode_body` has already enforced the
    //    version-correct field count, so a `v2`-versioned body with the
    //    `v1` field count (or vice-versa) was rejected `body_decode_failed`
    //    before this point. `v3` (15 fields), `v4` (19), `v5` (23),
    //    `v6` (24) and `v7` (27) likewise. Any version outside {1..=7} fails
    //    closed here.
    if body.schema_version != SCHEMA_VERSION
        && body.schema_version != SCHEMA_VERSION_GRACEFUL_EXIT
        && body.schema_version != SCHEMA_VERSION_CAPACITY
        && body.schema_version != SCHEMA_VERSION_DISK
        && body.schema_version != SCHEMA_VERSION_HOST_HEALTH
        && body.schema_version != SCHEMA_VERSION_AGENT_VERSION
        && body.schema_version != SCHEMA_VERSION_STORAGE
    {
        return Err(error_class::WRONG_SCHEMA_VERSION);
    }
    if body.domain != DOMAIN {
        return Err(error_class::WRONG_DOMAIN);
    }
    if body.miner_id.is_empty() || body.miner_id.len() > MAX_MINER_ID_LEN {
        return Err(error_class::MINER_ID_INVALID);
    }
    // 9. `v3` capacity coherence — mirrors `MinerHeartbeat::validate`:
    //    a known ASID capacity bounds the in-use count.
    if let (Some(capacity), Some(used)) = (body.asid_capacity, body.asid_used) {
        if capacity != 0 && used > capacity {
            return Err(error_class::CAPACITY_INVALID);
        }
    }
    // 10. `v4` disk coherence — a known data-fs size bounds its free space.
    if let (Some(total), Some(available)) = (body.data_disk_total_gb, body.data_disk_available_gb) {
        if total != 0 && available > total {
            return Err(error_class::CAPACITY_INVALID);
        }
    }
    // 11. `v6` agent version — mirrors `MinerHeartbeat::validate`. Only a
    //     `v6` body ever decodes one (`decode_body`), so `Some` ⇔ `v6`.
    if let Some(version) = &body.agent_version {
        if !is_valid_agent_version(version) {
            return Err(error_class::AGENT_VERSION_INVALID);
        }
    }
    Ok(body)
}

/// Parse + validate the `--vk-hex` CLI argument into a verifying key.
/// `Err` carries an operator-facing message — `--vk-hex` is public key
/// material from vali, never envelope data, so echoing the decode
/// detail is leak-free.
fn parse_vk(vk_hex: &str) -> Result<VerifyingKey, String> {
    let bytes =
        hex::decode(vk_hex.trim()).map_err(|e| format!("--vk-hex is not valid hex: {e}"))?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        format!(
            "--vk-hex must be 32 bytes / 64 hex chars (got {})",
            bytes.len()
        )
    })?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("--vk-hex is not a valid Ed25519 key: {e}"))
}

/// Decode the signed `body` bytes into a [`HeartbeatBody`].
///
/// The body is a canonical CBOR map whose field count is
/// VERSION-DEPENDENT: exactly [`HEARTBEAT_FIELD_COUNT`] for `v1`,
/// [`HEARTBEAT_FIELD_COUNT_V2`] for `v2`. The `schema_version` is read
/// FIRST (it is mandatory in either version), the expected count is
/// derived from it, and a body with any extra key (a smuggle attempt)
/// or a missing one is rejected `body_decode_failed`. The
/// `graceful_exit_requested` bool is read only for `v2` (it is not a
/// `v1` field) and defaults to `false` for `v1`. Every integer is
/// range-checked into its destination type.
fn decode_body(body: &[u8]) -> Result<HeartbeatBody, &'static str> {
    let value: Value =
        ciborium::de::from_reader(body).map_err(|_| error_class::BODY_DECODE_FAILED)?;
    let Value::Map(entries) = value else {
        return Err(error_class::BODY_DECODE_FAILED);
    };
    // The `schema_version` is mandatory in BOTH versions and selects the
    // expected field count — read it before the count gate so a `v2`
    // body (11 fields) is not rejected as an oversized `v1` body.
    let schema_version_raw = int_field(&entries, "schema_version")?;
    if entries.len() != expected_field_count(schema_version_raw) {
        return Err(error_class::BODY_DECODE_FAILED);
    }
    let schema_version =
        u8::try_from(schema_version_raw).map_err(|_| error_class::BODY_DECODE_FAILED)?;
    // The flag is a `v2`+ field. For `v1` it is absent ⇒ `false`; for the
    // others it MUST be present and a CBOR bool.
    let is_v7 = schema_version == SCHEMA_VERSION_STORAGE;
    let is_v6 = schema_version == SCHEMA_VERSION_AGENT_VERSION || is_v7;
    let is_v5 = schema_version == SCHEMA_VERSION_HOST_HEALTH || is_v6;
    let is_v4 = schema_version == SCHEMA_VERSION_DISK || is_v5;
    let is_v3 = schema_version == SCHEMA_VERSION_CAPACITY || is_v4;
    let graceful_exit_requested = if schema_version == SCHEMA_VERSION_GRACEFUL_EXIT || is_v3 {
        bool_field(&entries, "graceful_exit_requested")?
    } else {
        false
    };
    // The four capacity declarations are `v3`+ only: required there
    // (the count gate + a required read reject a renamed/missing key),
    // never read — and so never echoed — for `v1`/`v2`.
    let capacity = |key: &str| -> Result<Option<u32>, &'static str> {
        if is_v3 {
            u32_field(&entries, key).map(Some)
        } else {
            Ok(None)
        }
    };
    // The four disk declarations are `v4`+ only, same discipline.
    let disk = |key: &str| -> Result<Option<u32>, &'static str> {
        if is_v4 {
            u32_field(&entries, key).map(Some)
        } else {
            Ok(None)
        }
    };
    // The four host-health fields are `v5`/`v6`-only, same discipline.
    let host_health = |key: &str| -> Result<Option<u32>, &'static str> {
        if is_v5 {
            u32_field(&entries, key).map(Some)
        } else {
            Ok(None)
        }
    };
    let snp_enabled = if is_v5 {
        Some(bool_field(&entries, "snp_enabled")?)
    } else {
        None
    };
    // `agent_version` is `v6`-only, same discipline (a CBOR text; its
    // charset/length gate runs in `verify`).
    let agent_version = if is_v6 {
        Some(text_field(&entries, "agent_version")?)
    } else {
        None
    };
    // The storage report is `v7`-only. Its decoder is the one in
    // `hippius-types`: exact key sets, ranges, charsets, order and counts.
    let storage = if is_v7 {
        Some(StorageReport::from_entries(&entries).map_err(|_| error_class::STORAGE_INVALID)?)
    } else {
        None
    };
    Ok(HeartbeatBody {
        schema_version,
        domain: text_field(&entries, "domain")?,
        miner_id: text_field(&entries, "miner_id")?,
        timestamp_unix: i64::try_from(int_field(&entries, "timestamp_unix")?)
            .map_err(|_| error_class::BODY_DECODE_FAILED)?,
        sequence: u64::try_from(int_field(&entries, "sequence")?)
            .map_err(|_| error_class::BODY_DECODE_FAILED)?,
        vm_count_running: u32_field(&entries, "vm_count_running")?,
        vm_count_total: u32_field(&entries, "vm_count_total")?,
        cpu_load_1m_centi: u32_field(&entries, "cpu_load_1m_centi")?,
        memory_total_mib: u32_field(&entries, "memory_total_mib")?,
        memory_available_mib: u32_field(&entries, "memory_available_mib")?,
        graceful_exit_requested,
        cvm_cpu_budget: capacity("cvm_cpu_budget")?,
        cvm_memory_mb_budget: capacity("cvm_memory_mb_budget")?,
        asid_capacity: capacity("asid_capacity")?,
        asid_used: capacity("asid_used")?,
        cvm_disk_gb_budget: disk("cvm_disk_gb_budget")?,
        data_disk_total_gb: disk("data_disk_total_gb")?,
        data_disk_available_gb: disk("data_disk_available_gb")?,
        staging_disk_available_gb: disk("staging_disk_available_gb")?,
        snp_enabled,
        cpus_offline: host_health("cpus_offline")?,
        snp_launches_since_boot: host_health("snp_launches_since_boot")?,
        df_flush_failures: host_health("df_flush_failures")?,
        agent_version,
        storage,
    })
}

/// Find a field in a decoded CBOR map by its text key.
fn field<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find_map(|(k, v)| match k {
        Value::Text(name) if name == key => Some(v),
        _ => None,
    })
}

/// Extract a required CBOR text field.
fn text_field(entries: &[(Value, Value)], key: &str) -> Result<String, &'static str> {
    match field(entries, key) {
        Some(Value::Text(s)) => Ok(s.clone()),
        _ => Err(error_class::BODY_DECODE_FAILED),
    }
}

/// Extract a required CBOR integer field as `i128` (the widest type a
/// ciborium integer fits — the caller range-checks to the real type).
fn int_field(entries: &[(Value, Value)], key: &str) -> Result<i128, &'static str> {
    match field(entries, key) {
        Some(Value::Integer(i)) => Ok(i128::from(*i)),
        _ => Err(error_class::BODY_DECODE_FAILED),
    }
}

/// Extract a required CBOR integer field range-checked into `u32`.
fn u32_field(entries: &[(Value, Value)], key: &str) -> Result<u32, &'static str> {
    u32::try_from(int_field(entries, key)?).map_err(|_| error_class::BODY_DECODE_FAILED)
}

/// Extract a required CBOR bool field. A non-bool (or absent) value is
/// `body_decode_failed` — the `v2` `graceful_exit_requested` MUST be a
/// genuine CBOR bool, never an integer or string masquerading as one.
fn bool_field(entries: &[(Value, Value)], key: &str) -> Result<bool, &'static str> {
    match field(entries, key) {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(error_class::BODY_DECODE_FAILED),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use hippius_types::cbor::to_canonical_vec;
    use hippius_types::heartbeat::MinerHeartbeat;

    /// The pinned KAT heartbeat (mirrors `hippius-types`' KAT tuple).
    fn kat_heartbeat() -> MinerHeartbeat {
        MinerHeartbeat {
            schema_version: SCHEMA_VERSION,
            miner_id: "miner-a".into(),
            timestamp_unix: 1_700_000_000,
            sequence: 42,
            vm_count_running: 3,
            vm_count_total: 5,
            cpu_load_1m_centi: 175,
            memory_total_mib: 262_144,
            memory_available_mib: 131_072,
            domain: DOMAIN.into(),
            graceful_exit_requested: false,
            cvm_cpu_budget: 0,
            cvm_memory_mb_budget: 0,
            asid_capacity: 0,
            asid_used: 0,
            disk: hippius_types::heartbeat::DiskDeclaration::default(),
            host_health: hippius_types::heartbeat::HostHealthDeclaration::default(),
            agent_version: String::new(),
            storage: Default::default(),
            host_software: Default::default(),
            guest_firmwares: Vec::new(),
        }
    }

    /// Sign `body` with `sk` and canonical-encode the `{body, sig}`
    /// envelope.
    fn signed_envelope(body: Vec<u8>, sk: &SigningKey) -> Vec<u8> {
        let sig = sk.sign(&body);
        SignedMinerHeartbeat {
            body,
            sig: sig.to_bytes().to_vec(),
        }
        .canonical()
        .unwrap()
    }

    /// A forged canonical body from raw field pairs — used to build
    /// bodies `MinerHeartbeat::canonical()` would refuse to produce
    /// (a wrong `schema_version`, a wrong `domain`, …).
    fn forged_body(entries: Vec<(Value, Value)>) -> Vec<u8> {
        to_canonical_vec(&Value::Map(entries)).unwrap()
    }

    #[test]
    fn happy_path_returns_the_decoded_body() {
        let sk = SigningKey::from_bytes(&[0x3Bu8; 32]);
        let envelope = signed_envelope(kat_heartbeat().canonical().unwrap(), &sk);
        let body = verify(&envelope, &sk.verifying_key()).unwrap();
        assert_eq!(body.schema_version, 1);
        assert_eq!(body.domain, DOMAIN);
        assert_eq!(body.miner_id, "miner-a");
        assert_eq!(body.timestamp_unix, 1_700_000_000);
        assert_eq!(body.sequence, 42);
        assert_eq!(body.vm_count_running, 3);
        assert_eq!(body.vm_count_total, 5);
        assert_eq!(body.cpu_load_1m_centi, 175);
        assert_eq!(body.memory_total_mib, 262_144);
        assert_eq!(body.memory_available_mib, 131_072);
        // A v1 body never carries the flag — it defaults to false.
        assert!(!body.graceful_exit_requested);
        // ... nor any v3 capacity declaration.
        assert_eq!(body.cvm_cpu_budget, None);
        assert_eq!(body.asid_used, None);
    }

    fn kat_v3() -> MinerHeartbeat {
        kat_heartbeat().with_capacity(hippius_types::heartbeat::CapacityDeclaration {
            cvm_cpu_budget: 44,
            cvm_memory_mb_budget: 120_000,
            asid_capacity: 99,
            asid_used: 2,
        })
    }

    #[test]
    fn v3_heartbeat_verifies_and_carries_the_capacity_declarations() {
        let sk = SigningKey::from_bytes(&[0x31u8; 32]);
        let envelope = signed_envelope(kat_v3().canonical().unwrap(), &sk);
        let body = verify(&envelope, &sk.verifying_key()).unwrap();
        assert_eq!(body.schema_version, 3);
        assert!(!body.graceful_exit_requested);
        assert_eq!(body.cvm_cpu_budget, Some(44));
        assert_eq!(body.cvm_memory_mb_budget, Some(120_000));
        assert_eq!(body.asid_capacity, Some(99));
        assert_eq!(body.asid_used, Some(2));
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["asid_capacity"], 99);
    }

    #[test]
    fn v1_and_v2_json_never_carries_the_capacity_keys() {
        let sk = SigningKey::from_bytes(&[0x32u8; 32]);
        for hb in [kat_heartbeat(), kat_graceful_exit()] {
            let envelope = signed_envelope(hb.canonical().unwrap(), &sk);
            let json =
                serde_json::to_value(verify(&envelope, &sk.verifying_key()).unwrap()).unwrap();
            let obj = json.as_object().unwrap();
            for key in [
                "cvm_cpu_budget",
                "cvm_memory_mb_budget",
                "asid_capacity",
                "asid_used",
            ] {
                assert!(!obj.contains_key(key), "{key} leaked into a v1/v2 output");
            }
        }
    }

    fn kat_v4() -> MinerHeartbeat {
        kat_heartbeat().with_disk(
            hippius_types::heartbeat::CapacityDeclaration {
                cvm_cpu_budget: 44,
                cvm_memory_mb_budget: 120_000,
                asid_capacity: 99,
                asid_used: 2,
            },
            hippius_types::heartbeat::DiskDeclaration {
                cvm_disk_gb_budget: 3_000,
                data_disk_total_gb: 3_500,
                data_disk_available_gb: 2_900,
                staging_disk_available_gb: 400,
            },
        )
    }

    const DISK_KEYS: [&str; 4] = [
        "cvm_disk_gb_budget",
        "data_disk_total_gb",
        "data_disk_available_gb",
        "staging_disk_available_gb",
    ];

    #[test]
    fn v4_heartbeat_verifies_and_carries_capacity_and_disk_declarations() {
        let sk = SigningKey::from_bytes(&[0x41u8; 32]);
        let envelope = signed_envelope(kat_v4().canonical().unwrap(), &sk);
        let body = verify(&envelope, &sk.verifying_key()).unwrap();
        assert_eq!(body.schema_version, 4);
        assert_eq!(body.cvm_cpu_budget, Some(44));
        assert_eq!(body.asid_used, Some(2));
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["cvm_disk_gb_budget"], 3_000);
        assert_eq!(json["data_disk_total_gb"], 3_500);
        assert_eq!(json["data_disk_available_gb"], 2_900);
        assert_eq!(json["staging_disk_available_gb"], 400);
    }

    #[test]
    fn v1_v2_v3_json_never_carries_the_disk_keys() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        for hb in [kat_heartbeat(), kat_graceful_exit(), kat_v3()] {
            let envelope = signed_envelope(hb.canonical().unwrap(), &sk);
            let json =
                serde_json::to_value(verify(&envelope, &sk.verifying_key()).unwrap()).unwrap();
            let obj = json.as_object().unwrap();
            for key in DISK_KEYS {
                assert!(!obj.contains_key(key), "{key} leaked into a pre-v4 output");
            }
        }
    }

    fn v4_entries_with(key: &str, value: Option<Value>) -> Vec<(Value, Value)> {
        let v: Value = ciborium::de::from_reader(kat_v4().canonical().unwrap().as_slice()).unwrap();
        let Value::Map(entries) = v else {
            panic!("not a map")
        };
        entries
            .into_iter()
            .filter_map(|(k, v)| match &k {
                Value::Text(t) if t == key => value.clone().map(|nv| (k, nv)),
                _ => Some((k, v)),
            })
            .collect()
    }

    #[test]
    fn v4_body_missing_or_renaming_a_disk_key_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x43u8; 32]);
        for key in DISK_KEYS {
            let missing = forged_body(v4_entries_with(key, None));
            assert_eq!(
                verify(&signed_envelope(missing, &sk), &sk.verifying_key()).unwrap_err(),
                error_class::BODY_DECODE_FAILED,
                "{key} missing"
            );
            let mut renamed = v4_entries_with(key, None);
            renamed.push((Value::Text(format!("{key}X")), Value::Integer(1.into())));
            assert_eq!(
                verify(
                    &signed_envelope(forged_body(renamed), &sk),
                    &sk.verifying_key()
                )
                .unwrap_err(),
                error_class::BODY_DECODE_FAILED,
                "{key} renamed"
            );
        }
    }

    #[test]
    fn v3_body_carrying_disk_keys_is_rejected() {
        // A schema_version 3 body with the four v4 keys (19 fields)
        // exceeds the v3 count — never read as a v3 heartbeat.
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let body = forged_body(v4_entries_with(
            "schema_version",
            Some(Value::Integer(3.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(body, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v4_data_available_above_total_is_rejected_at_the_boundary() {
        let sk = SigningKey::from_bytes(&[0x45u8; 32]);
        let at_total = forged_body(v4_entries_with(
            "data_disk_available_gb",
            Some(Value::Integer(3_500.into())),
        ));
        assert!(verify(&signed_envelope(at_total, &sk), &sk.verifying_key()).is_ok());
        let over = forged_body(v4_entries_with(
            "data_disk_available_gb",
            Some(Value::Integer(3_501.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(over, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::CAPACITY_INVALID,
        );
        // Unknown total (0) leaves `available` unconstrained.
        let mut unknown =
            v4_entries_with("data_disk_available_gb", Some(Value::Integer(9_999.into())));
        for (k, v) in unknown.iter_mut() {
            if matches!(k, Value::Text(t) if t == "data_disk_total_gb") {
                *v = Value::Integer(0.into());
            }
        }
        assert!(verify(
            &signed_envelope(forged_body(unknown), &sk),
            &sk.verifying_key()
        )
        .is_ok());
    }

    fn kat_v5() -> MinerHeartbeat {
        let v4 = kat_v4();
        kat_heartbeat().with_host_health(
            hippius_types::heartbeat::CapacityDeclaration {
                cvm_cpu_budget: v4.cvm_cpu_budget,
                cvm_memory_mb_budget: v4.cvm_memory_mb_budget,
                asid_capacity: v4.asid_capacity,
                asid_used: v4.asid_used,
            },
            v4.disk,
            hippius_types::heartbeat::HostHealthDeclaration {
                snp_enabled: true,
                cpus_offline: 24,
                snp_launches_since_boot: 97,
                df_flush_failures: 3,
            },
        )
    }

    const HOST_HEALTH_KEYS: [&str; 4] = [
        "snp_enabled",
        "cpus_offline",
        "snp_launches_since_boot",
        "df_flush_failures",
    ];

    fn v5_entries_with(key: &str, value: Option<Value>) -> Vec<(Value, Value)> {
        let v: Value = ciborium::de::from_reader(kat_v5().canonical().unwrap().as_slice()).unwrap();
        let Value::Map(entries) = v else {
            panic!("not a map")
        };
        entries
            .into_iter()
            .filter_map(|(k, v)| match &k {
                Value::Text(t) if t == key => value.clone().map(|nv| (k, nv)),
                _ => Some((k, v)),
            })
            .collect()
    }

    #[test]
    fn v5_heartbeat_verifies_and_carries_every_declaration() {
        let sk = SigningKey::from_bytes(&[0x51u8; 32]);
        let envelope = signed_envelope(kat_v5().canonical().unwrap(), &sk);
        let body = verify(&envelope, &sk.verifying_key()).unwrap();
        assert_eq!(body.schema_version, 5);
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["asid_capacity"], 99);
        assert_eq!(json["data_disk_total_gb"], 3_500);
        assert_eq!(json["snp_enabled"], true);
        assert_eq!(json["cpus_offline"], 24);
        assert_eq!(json["snp_launches_since_boot"], 97);
        assert_eq!(json["df_flush_failures"], 3);
    }

    #[test]
    fn pre_v5_json_never_carries_the_host_health_keys() {
        let sk = SigningKey::from_bytes(&[0x52u8; 32]);
        for hb in [kat_heartbeat(), kat_graceful_exit(), kat_v3(), kat_v4()] {
            let envelope = signed_envelope(hb.canonical().unwrap(), &sk);
            let json =
                serde_json::to_value(verify(&envelope, &sk.verifying_key()).unwrap()).unwrap();
            let obj = json.as_object().unwrap();
            for key in HOST_HEALTH_KEYS {
                assert!(!obj.contains_key(key), "{key} leaked into a pre-v5 output");
            }
        }
    }

    #[test]
    fn v5_body_missing_or_renaming_a_host_health_key_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x53u8; 32]);
        for key in HOST_HEALTH_KEYS {
            let missing = forged_body(v5_entries_with(key, None));
            assert_eq!(
                verify(&signed_envelope(missing, &sk), &sk.verifying_key()).unwrap_err(),
                error_class::BODY_DECODE_FAILED,
                "{key} missing"
            );
            let mut renamed = v5_entries_with(key, None);
            renamed.push((Value::Text(format!("{key}X")), Value::Integer(1.into())));
            assert_eq!(
                verify(
                    &signed_envelope(forged_body(renamed), &sk),
                    &sk.verifying_key()
                )
                .unwrap_err(),
                error_class::BODY_DECODE_FAILED,
                "{key} renamed"
            );
        }
    }

    #[test]
    fn v5_snp_enabled_must_be_a_cbor_bool() {
        let sk = SigningKey::from_bytes(&[0x54u8; 32]);
        let body = forged_body(v5_entries_with(
            "snp_enabled",
            Some(Value::Integer(1.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(body, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v4_body_carrying_host_health_keys_is_rejected() {
        // A schema_version 4 body with the four v5 keys (23 fields)
        // exceeds the v4 count — never read as a v4 heartbeat.
        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let body = forged_body(v5_entries_with(
            "schema_version",
            Some(Value::Integer(4.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(body, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v5_keeps_the_v4_disk_coherence_gate() {
        let sk = SigningKey::from_bytes(&[0x56u8; 32]);
        let over = forged_body(v5_entries_with(
            "data_disk_available_gb",
            Some(Value::Integer(3_501.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(over, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::CAPACITY_INVALID,
        );
    }

    fn kat_v6() -> MinerHeartbeat {
        let v5 = kat_v5();
        kat_heartbeat().with_agent_version(
            hippius_types::heartbeat::CapacityDeclaration {
                cvm_cpu_budget: v5.cvm_cpu_budget,
                cvm_memory_mb_budget: v5.cvm_memory_mb_budget,
                asid_capacity: v5.asid_capacity,
                asid_used: v5.asid_used,
            },
            v5.disk,
            v5.host_health,
            "v1.2.3".into(),
        )
    }

    fn v6_entries_with(key: &str, value: Option<Value>) -> Vec<(Value, Value)> {
        let v: Value = ciborium::de::from_reader(kat_v6().canonical().unwrap().as_slice()).unwrap();
        let Value::Map(entries) = v else {
            panic!("not a map")
        };
        entries
            .into_iter()
            .filter_map(|(k, v)| match &k {
                Value::Text(t) if t == key => value.clone().map(|nv| (k, nv)),
                _ => Some((k, v)),
            })
            .collect()
    }

    #[test]
    fn v6_heartbeat_verifies_and_carries_the_agent_version() {
        let sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let envelope = signed_envelope(kat_v6().canonical().unwrap(), &sk);
        let body = verify(&envelope, &sk.verifying_key()).unwrap();
        assert_eq!(body.schema_version, 6);
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["agent_version"], "v1.2.3");
        assert_eq!(json["asid_capacity"], 99);
        assert_eq!(json["data_disk_total_gb"], 3_500);
        assert_eq!(json["snp_enabled"], true);
        assert_eq!(json["df_flush_failures"], 3);
    }

    #[test]
    fn pre_v6_json_never_carries_the_agent_version() {
        let sk = SigningKey::from_bytes(&[0x62u8; 32]);
        for hb in [
            kat_heartbeat(),
            kat_graceful_exit(),
            kat_v3(),
            kat_v4(),
            kat_v5(),
        ] {
            let envelope = signed_envelope(hb.canonical().unwrap(), &sk);
            let json =
                serde_json::to_value(verify(&envelope, &sk.verifying_key()).unwrap()).unwrap();
            assert!(
                !json.as_object().unwrap().contains_key("agent_version"),
                "agent_version leaked into a pre-v6 output"
            );
        }
    }

    #[test]
    fn v6_body_missing_renaming_or_mistyping_agent_version_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x63u8; 32]);
        let missing = forged_body(v6_entries_with("agent_version", None));
        assert_eq!(
            verify(&signed_envelope(missing, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
        let mut renamed = v6_entries_with("agent_version", None);
        renamed.push((
            Value::Text("agent_versionX".into()),
            Value::Text("v1.2.3".into()),
        ));
        assert_eq!(
            verify(
                &signed_envelope(forged_body(renamed), &sk),
                &sk.verifying_key()
            )
            .unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
        let mistyped = forged_body(v6_entries_with(
            "agent_version",
            Some(Value::Integer(123.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(mistyped, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v6_malformed_agent_version_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x64u8; 32]);
        let long = "x".repeat(33);
        for bad in [
            "",
            long.as_str(),
            "v1 2",
            "v1/2",
            "v1\n",
            "é",
            "v1\u{1b}[31m",
        ] {
            let body = forged_body(v6_entries_with(
                "agent_version",
                Some(Value::Text(bad.into())),
            ));
            assert_eq!(
                verify(&signed_envelope(body, &sk), &sk.verifying_key()).unwrap_err(),
                error_class::AGENT_VERSION_INVALID,
                "{bad:?}"
            );
        }
        let max = forged_body(v6_entries_with(
            "agent_version",
            Some(Value::Text("x".repeat(32))),
        ));
        assert!(verify(&signed_envelope(max, &sk), &sk.verifying_key()).is_ok());
    }

    #[test]
    fn v5_body_carrying_agent_version_is_rejected() {
        // A schema_version 5 body with the v6 key (24 fields) exceeds the
        // v5 count — never read as a v5 heartbeat.
        let sk = SigningKey::from_bytes(&[0x65u8; 32]);
        let body = forged_body(v6_entries_with(
            "schema_version",
            Some(Value::Integer(5.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(body, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v6_keeps_the_host_health_and_disk_gates() {
        let sk = SigningKey::from_bytes(&[0x66u8; 32]);
        let over = forged_body(v6_entries_with(
            "data_disk_available_gb",
            Some(Value::Integer(3_501.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(over, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::CAPACITY_INVALID,
        );
        let not_bool = forged_body(v6_entries_with(
            "snp_enabled",
            Some(Value::Integer(1.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(not_bool, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    /// The canonical `v3` body of [`kat_v3`] as raw map entries, with
    /// one key replaced/overridden — for forging bodies
    /// `MinerHeartbeat::canonical()` refuses to produce.
    fn kat_storage() -> StorageReport {
        use hippius_types::storage_report::{
            DedicatedDiskReport, DedicatedDiskState, DiskPoolReport, PoolClass, PoolState,
        };
        StorageReport {
            disk_pools: vec![DiskPoolReport {
                id: "default".into(),
                class: PoolClass::Nvme,
                total_gb: 3_500,
                available_gb: 2_900,
                budget_gb: 3_000,
                committed_gb: 400,
                os_disks: true,
                state: PoolState::Active,
                error: String::new(),
            }],
            dedicated_disks: vec![DedicatedDiskReport {
                id: "wwn-0x5000c500a1b2c3d4".into(),
                size_mb: 17_166_336,
                state: DedicatedDiskState::Assigned,
                vm: "vm-1".into(),
                error: String::new(),
            }],
            storage_config_revision: 3,
        }
    }

    fn kat_v7() -> MinerHeartbeat {
        let v6 = kat_v6();
        kat_heartbeat().with_storage(
            hippius_types::heartbeat::CapacityDeclaration {
                cvm_cpu_budget: v6.cvm_cpu_budget,
                cvm_memory_mb_budget: v6.cvm_memory_mb_budget,
                asid_capacity: v6.asid_capacity,
                asid_used: v6.asid_used,
            },
            v6.disk,
            v6.host_health,
            v6.agent_version,
            kat_storage(),
        )
    }

    fn v7_entries_with(key: &str, value: Option<Value>) -> Vec<(Value, Value)> {
        let v: Value = ciborium::de::from_reader(kat_v7().canonical().unwrap().as_slice()).unwrap();
        let Value::Map(entries) = v else {
            panic!("not a map")
        };
        entries
            .into_iter()
            .filter_map(|(k, v)| match &k {
                Value::Text(t) if t == key => value.clone().map(|nv| (k, nv)),
                _ => Some((k, v)),
            })
            .collect()
    }

    const STORAGE_KEYS: [&str; 3] = ["disk_pools", "dedicated_disks", "storage_config_revision"];

    #[test]
    fn v7_heartbeat_verifies_and_carries_the_storage_report() {
        let sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let envelope = signed_envelope(kat_v7().canonical().unwrap(), &sk);
        let body = verify(&envelope, &sk.verifying_key()).unwrap();
        assert_eq!(body.schema_version, 7);
        assert_eq!(body.storage.as_ref(), Some(&kat_storage()));
        let json = serde_json::to_value(&body).unwrap();
        // Everything v6 carries is still there…
        assert_eq!(json["agent_version"], "v1.2.3");
        assert_eq!(json["data_disk_total_gb"], 3_500);
        assert_eq!(json["df_flush_failures"], 3);
        // …plus the storage report, flattened.
        assert_eq!(json["storage_config_revision"], 3);
        let pool = &json["disk_pools"][0];
        assert_eq!(pool["id"], "default");
        assert_eq!(pool["class"], "nvme");
        assert_eq!(pool["state"], "active");
        assert_eq!(pool["os_disks"], true);
        assert_eq!(pool["committed_gb"], 400);
        let disk = &json["dedicated_disks"][0];
        assert_eq!(disk["id"], "wwn-0x5000c500a1b2c3d4");
        assert_eq!(disk["state"], "assigned");
        assert_eq!(disk["vm"], "vm-1");
        assert_eq!(disk["size_mb"], 17_166_336);
    }

    #[test]
    fn pre_v7_json_never_carries_the_storage_keys() {
        let sk = SigningKey::from_bytes(&[0x72u8; 32]);
        for hb in [
            kat_heartbeat(),
            kat_graceful_exit(),
            kat_v3(),
            kat_v4(),
            kat_v5(),
            kat_v6(),
        ] {
            let envelope = signed_envelope(hb.canonical().unwrap(), &sk);
            let json =
                serde_json::to_value(verify(&envelope, &sk.verifying_key()).unwrap()).unwrap();
            let obj = json.as_object().unwrap();
            for key in STORAGE_KEYS {
                assert!(!obj.contains_key(key), "{key} leaked into a pre-v7 output");
            }
        }
    }

    #[test]
    fn v7_body_missing_or_renaming_a_storage_key_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x73u8; 32]);
        for key in STORAGE_KEYS {
            // Missing: the count gate.
            let envelope = signed_envelope(forged_body(v7_entries_with(key, None)), &sk);
            assert_eq!(
                verify(&envelope, &sk.verifying_key()).unwrap_err(),
                error_class::BODY_DECODE_FAILED,
                "{key} missing",
            );
            // Renamed: same count, so the storage decoder catches it.
            let mut entries = v7_entries_with(key, None);
            entries.push((Value::Text(format!("{key}_x")), Value::Integer(0.into())));
            let envelope = signed_envelope(forged_body(entries), &sk);
            assert_eq!(
                verify(&envelope, &sk.verifying_key()).unwrap_err(),
                error_class::STORAGE_INVALID,
                "{key} renamed",
            );
        }
    }

    #[test]
    fn v7_malformed_storage_report_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x74u8; 32]);
        for (key, bad) in [
            ("disk_pools", Value::Array(Vec::new())),
            ("disk_pools", Value::Integer(1.into())),
            ("dedicated_disks", Value::Text("x".into())),
            ("storage_config_revision", Value::Integer((-1).into())),
            (
                "disk_pools",
                Value::Array(vec![Value::Map(vec![(
                    Value::Text("id".into()),
                    Value::Text("default".into()),
                )])]),
            ),
        ] {
            let envelope = signed_envelope(forged_body(v7_entries_with(key, Some(bad))), &sk);
            assert_eq!(
                verify(&envelope, &sk.verifying_key()).unwrap_err(),
                error_class::STORAGE_INVALID,
                "{key}",
            );
        }
    }

    #[test]
    fn v6_body_carrying_storage_keys_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x75u8; 32]);
        let v: Value = ciborium::de::from_reader(kat_v7().canonical().unwrap().as_slice()).unwrap();
        let Value::Map(entries) = v else {
            panic!("not a map")
        };
        let entries: Vec<_> = entries
            .into_iter()
            .map(|(k, v)| match &k {
                Value::Text(t) if t == "schema_version" => (k, Value::Integer(6.into())),
                _ => (k, v),
            })
            .collect();
        let envelope = signed_envelope(forged_body(entries), &sk);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v7_keeps_the_agent_version_gate() {
        let sk = SigningKey::from_bytes(&[0x76u8; 32]);
        let envelope = signed_envelope(
            forged_body(v7_entries_with(
                "agent_version",
                Some(Value::Text("a b".into())),
            )),
            &sk,
        );
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::AGENT_VERSION_INVALID,
        );
    }

    /// Every count and every string of a `v7` heartbeat at its maximum.
    #[test]
    fn worst_case_v7_fits_the_cap() {
        use hippius_types::storage_report::{
            DedicatedDiskReport, DedicatedDiskState, DiskPoolReport, PoolClass, PoolState,
            MAX_ASSIGNED_VM_ID_LEN, MAX_DEDICATED_DISKS, MAX_DEDICATED_DISK_ID_LEN, MAX_DISK_POOLS,
            MAX_POOL_ID_LEN,
        };
        let err = "e".repeat(48);
        let storage = StorageReport {
            disk_pools: (0..MAX_DISK_POOLS)
                .map(|i| DiskPoolReport {
                    id: format!("{i}{}", "p".repeat(MAX_POOL_ID_LEN - 1)),
                    class: PoolClass::Nvme,
                    total_gb: u32::MAX,
                    available_gb: u32::MAX,
                    budget_gb: u32::MAX,
                    committed_gb: u32::MAX,
                    os_disks: true,
                    state: PoolState::Unavailable,
                    error: err.clone(),
                })
                .collect(),
            dedicated_disks: (0..MAX_DEDICATED_DISKS)
                .map(|i| DedicatedDiskReport {
                    id: format!("wwn-{i:02}{}", "d".repeat(MAX_DEDICATED_DISK_ID_LEN - 6)),
                    size_mb: u64::MAX,
                    state: DedicatedDiskState::Assigned,
                    vm: "v".repeat(MAX_ASSIGNED_VM_ID_LEN),
                    error: err.clone(),
                })
                .collect(),
            storage_config_revision: u64::MAX,
        };
        let mut hb = kat_v7();
        hb.miner_id = "m".repeat(64);
        hb.agent_version = "a".repeat(32);
        hb.storage = storage;
        let sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let envelope = signed_envelope(hb.canonical().unwrap(), &sk);
        assert!(
            (envelope.len() as u64) < MAX_HEARTBEAT_BYTES,
            "worst-case v7 envelope is {} bytes",
            envelope.len()
        );
        assert!(verify(&envelope, &sk.verifying_key()).is_ok());
    }

    fn v3_entries_with(key: &str, value: Option<Value>) -> Vec<(Value, Value)> {
        let v: Value = ciborium::de::from_reader(kat_v3().canonical().unwrap().as_slice()).unwrap();
        let Value::Map(entries) = v else {
            panic!("not a map")
        };
        entries
            .into_iter()
            .filter_map(|(k, v)| match &k {
                Value::Text(t) if t == key => value.clone().map(|nv| (k, nv)),
                _ => Some((k, v)),
            })
            .collect()
    }

    #[test]
    fn v3_asid_used_above_capacity_is_rejected_at_the_boundary() {
        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let at_cap = forged_body(v3_entries_with(
            "asid_used",
            Some(Value::Integer(99.into())),
        ));
        assert!(verify(&signed_envelope(at_cap, &sk), &sk.verifying_key()).is_ok());
        let over = forged_body(v3_entries_with(
            "asid_used",
            Some(Value::Integer(100.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(over, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::CAPACITY_INVALID,
        );
        // Unknown capacity (0) leaves `asid_used` unconstrained.
        let mut unknown = v3_entries_with("asid_used", Some(Value::Integer(100.into())));
        for (k, v) in unknown.iter_mut() {
            if matches!(k, Value::Text(t) if t == "asid_capacity") {
                *v = Value::Integer(0.into());
            }
        }
        assert!(verify(
            &signed_envelope(forged_body(unknown), &sk),
            &sk.verifying_key()
        )
        .is_ok());
    }

    #[test]
    fn v3_body_missing_a_capacity_key_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x34u8; 32]);
        // 14 fields: fails the version-aware count gate.
        let missing = forged_body(v3_entries_with("asid_used", None));
        assert_eq!(
            verify(&signed_envelope(missing, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
        // 15 fields but a capacity key renamed: the required read fails.
        let mut renamed = v3_entries_with("asid_used", None);
        renamed.push((Value::Text("asid_usedX".into()), Value::Integer(2.into())));
        assert_eq!(
            verify(
                &signed_envelope(forged_body(renamed), &sk),
                &sk.verifying_key()
            )
            .unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v2_body_carrying_capacity_keys_is_rejected() {
        // A schema_version 2 body with the four v3 keys (15 fields)
        // exceeds the v2 count — never read as a v2 heartbeat.
        let sk = SigningKey::from_bytes(&[0x35u8; 32]);
        let body = forged_body(v3_entries_with(
            "schema_version",
            Some(Value::Integer(2.into())),
        ));
        assert_eq!(
            verify(&signed_envelope(body, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v3_body_with_a_negative_capacity_value_is_rejected() {
        let sk = SigningKey::from_bytes(&[0x36u8; 32]);
        let body = forged_body(v3_entries_with(
            "cvm_cpu_budget",
            Some(Value::Integer((-1).into())),
        ));
        assert_eq!(
            verify(&signed_envelope(body, &sk), &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    /// A v2 graceful-exit heartbeat tuple (11 fields, flag true).
    fn kat_graceful_exit() -> MinerHeartbeat {
        MinerHeartbeat::graceful_exit(
            "miner-a".into(),
            1_700_000_000,
            42,
            3,
            5,
            175,
            262_144,
            131_072,
        )
    }

    #[test]
    fn v2_graceful_exit_heartbeat_verifies_and_carries_the_flag() {
        // A valid v2 heartbeat: 11 fields, the flag is true. It verifies
        // and the decoded body echoes the flag for the Django gate.
        let sk = SigningKey::from_bytes(&[0x2Au8; 32]);
        let envelope = signed_envelope(kat_graceful_exit().canonical().unwrap(), &sk);
        let body = verify(&envelope, &sk.verifying_key()).unwrap();
        assert_eq!(body.schema_version, 2);
        assert_eq!(body.miner_id, "miner-a");
        assert!(body.graceful_exit_requested);
    }

    #[test]
    fn v2_heartbeat_with_flag_false_verifies() {
        // A v2-versioned heartbeat may legitimately carry the flag as
        // false (a normal heartbeat that happens to be v2). It verifies.
        let sk = SigningKey::from_bytes(&[0x2Bu8; 32]);
        let mut hb = kat_graceful_exit();
        hb.graceful_exit_requested = false;
        let envelope = signed_envelope(hb.canonical().unwrap(), &sk);
        let body = verify(&envelope, &sk.verifying_key()).unwrap();
        assert_eq!(body.schema_version, 2);
        assert!(!body.graceful_exit_requested);
    }

    #[test]
    fn v2_body_with_only_ten_fields_is_rejected() {
        // A body that claims schema_version 2 but carries only the 10
        // v1 fields (the flag key missing) fails the version-aware count
        // gate — it must NOT be silently treated as a v1 body.
        let sk = SigningKey::from_bytes(&[0x2Cu8; 32]);
        let body = forged_body(vec![
            (
                Value::Text("cpu_load_1m_centi".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("domain".into()), Value::Text(DOMAIN.into())),
            (
                Value::Text("memory_available_mib".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("memory_total_mib".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("miner_id".into()), Value::Text("m".into())),
            (
                Value::Text("schema_version".into()),
                Value::Integer(2.into()),
            ),
            (Value::Text("sequence".into()), Value::Integer(1.into())),
            (
                Value::Text("timestamp_unix".into()),
                Value::Integer(1.into()),
            ),
            (
                Value::Text("vm_count_running".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("vm_count_total".into()),
                Value::Integer(0.into()),
            ),
        ]);
        let envelope = signed_envelope(body, &sk);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v1_body_with_eleven_fields_is_rejected() {
        // The mirror case: a schema_version 1 body with the v2 flag key
        // present (11 fields) exceeds the v1 count of 10 — rejected. A v1
        // heartbeat can never carry the flag.
        let sk = SigningKey::from_bytes(&[0x2Du8; 32]);
        let body = forged_body(vec![
            (
                Value::Text("cpu_load_1m_centi".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("domain".into()), Value::Text(DOMAIN.into())),
            (
                Value::Text("graceful_exit_requested".into()),
                Value::Bool(true),
            ),
            (
                Value::Text("memory_available_mib".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("memory_total_mib".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("miner_id".into()), Value::Text("m".into())),
            (
                Value::Text("schema_version".into()),
                Value::Integer(1.into()),
            ),
            (Value::Text("sequence".into()), Value::Integer(1.into())),
            (
                Value::Text("timestamp_unix".into()),
                Value::Integer(1.into()),
            ),
            (
                Value::Text("vm_count_running".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("vm_count_total".into()),
                Value::Integer(0.into()),
            ),
        ]);
        let envelope = signed_envelope(body, &sk);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn v2_body_with_non_bool_flag_is_rejected() {
        // The flag MUST be a genuine CBOR bool — an integer 1 in its
        // place (11 fields, so the count passes) is body_decode_failed.
        let sk = SigningKey::from_bytes(&[0x2Eu8; 32]);
        let body = forged_body(vec![
            (
                Value::Text("cpu_load_1m_centi".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("domain".into()), Value::Text(DOMAIN.into())),
            (
                Value::Text("graceful_exit_requested".into()),
                Value::Integer(1.into()),
            ),
            (
                Value::Text("memory_available_mib".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("memory_total_mib".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("miner_id".into()), Value::Text("m".into())),
            (
                Value::Text("schema_version".into()),
                Value::Integer(2.into()),
            ),
            (Value::Text("sequence".into()), Value::Integer(1.into())),
            (
                Value::Text("timestamp_unix".into()),
                Value::Integer(1.into()),
            ),
            (
                Value::Text("vm_count_running".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("vm_count_total".into()),
                Value::Integer(0.into()),
            ),
        ]);
        let envelope = signed_envelope(body, &sk);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn wrong_verifying_key_is_signature_invalid() {
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let pretender = SigningKey::from_bytes(&[2u8; 32]);
        let envelope = signed_envelope(kat_heartbeat().canonical().unwrap(), &signer);
        assert_eq!(
            verify(&envelope, &pretender.verifying_key()).unwrap_err(),
            error_class::SIGNATURE_INVALID,
        );
    }

    #[test]
    fn tampered_body_is_rejected() {
        // Flip a byte of the body AFTER signing — re-canonicalise the
        // envelope so the canonical gate passes and the failure lands
        // squarely on the signature.
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let mut body = kat_heartbeat().canonical().unwrap();
        let sig = sk.sign(&body);
        let last = body.len() - 1;
        body[last] ^= 0xff;
        let envelope = SignedMinerHeartbeat {
            body,
            sig: sig.to_bytes().to_vec(),
        }
        .canonical()
        .unwrap();
        let class = verify(&envelope, &sk.verifying_key()).unwrap_err();
        // A flipped body byte breaks the signature (and may also break
        // the inner canonical form).
        assert!(
            class == error_class::SIGNATURE_INVALID || class == error_class::NOT_CANONICAL_CBOR,
            "got {class}",
        );
    }

    #[test]
    fn non_canonical_envelope_is_rejected() {
        // Emit the `{body, sig}` map in NON-canonical key order. The
        // canonical order is `sig` then `body` — the 3-char key's
        // encoded form (`0x63…`) sorts before the 4-char key's
        // (`0x64…`) — so `body` then `sig` is non-canonical and the
        // envelope canonical gate must reject it before the decode.
        let sk = SigningKey::from_bytes(&[4u8; 32]);
        let body = kat_heartbeat().canonical().unwrap();
        let sig = sk.sign(&body);
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(
            &Value::Map(vec![
                (Value::Text("body".into()), Value::Bytes(body)),
                (
                    Value::Text("sig".into()),
                    Value::Bytes(sig.to_bytes().to_vec()),
                ),
            ]),
            &mut bytes,
        )
        .unwrap();
        assert_eq!(
            verify(&bytes, &sk.verifying_key()).unwrap_err(),
            error_class::NOT_CANONICAL_CBOR,
        );
    }

    #[test]
    fn array_encoded_body_field_is_rejected() {
        // `serde_bytes` DOES decode a `body` carried as a CBOR array of
        // integers — verified: the typed decode succeeds, so this is the
        // exact path the strict-shape gate exists to close. The envelope
        // is otherwise a VALID signature over the real body bytes, yet
        // the gate-4 re-encode mismatch rejects it `not_canonical_cbor`.
        let sk = SigningKey::from_bytes(&[0x5Au8; 32]);
        let body = kat_heartbeat().canonical().unwrap();
        let sig = sk.sign(&body);
        let buf = to_canonical_vec(&Value::Map(vec![
            (
                Value::Text("body".into()),
                Value::Array(body.iter().map(|b| Value::Integer((*b).into())).collect()),
            ),
            (
                Value::Text("sig".into()),
                Value::Bytes(sig.to_bytes().to_vec()),
            ),
        ]))
        .unwrap();
        assert_eq!(
            verify(&buf, &sk.verifying_key()).unwrap_err(),
            error_class::NOT_CANONICAL_CBOR,
        );
    }

    #[test]
    fn canonical_but_wrong_shape_is_envelope_decode_failed() {
        // Canonical CBOR that is not a `{body, sig}` envelope.
        let bytes = to_canonical_vec(&Value::Integer(7.into())).unwrap();
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        assert_eq!(
            verify(&bytes, &sk.verifying_key()).unwrap_err(),
            error_class::ENVELOPE_DECODE_FAILED,
        );
    }

    #[test]
    fn wrong_schema_version_is_rejected() {
        // A validly-signed 10-field body whose `schema_version` is 8 —
        // an UNKNOWN version (not v1 through v7). 10 fields matches the
        // v1-count branch, so the body decodes cleanly and the failure
        // lands on the schema-version gate (not the count gate).
        let sk = SigningKey::from_bytes(&[6u8; 32]);
        let body = forged_body(vec![
            (
                Value::Text("cpu_load_1m_centi".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("domain".into()), Value::Text(DOMAIN.into())),
            (
                Value::Text("memory_available_mib".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("memory_total_mib".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("miner_id".into()), Value::Text("m".into())),
            (
                Value::Text("schema_version".into()),
                Value::Integer(8.into()),
            ),
            (Value::Text("sequence".into()), Value::Integer(1.into())),
            (
                Value::Text("timestamp_unix".into()),
                Value::Integer(1.into()),
            ),
            (
                Value::Text("vm_count_running".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("vm_count_total".into()),
                Value::Integer(0.into()),
            ),
        ]);
        let envelope = signed_envelope(body, &sk);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::WRONG_SCHEMA_VERSION,
        );
    }

    #[test]
    fn wrong_domain_is_rejected() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let body = forged_body(vec![
            (
                Value::Text("cpu_load_1m_centi".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("domain".into()),
                Value::Text("HIPPIUS_OTHER_V1".into()),
            ),
            (
                Value::Text("memory_available_mib".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("memory_total_mib".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("miner_id".into()), Value::Text("m".into())),
            (
                Value::Text("schema_version".into()),
                Value::Integer(1.into()),
            ),
            (Value::Text("sequence".into()), Value::Integer(1.into())),
            (
                Value::Text("timestamp_unix".into()),
                Value::Integer(1.into()),
            ),
            (
                Value::Text("vm_count_running".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("vm_count_total".into()),
                Value::Integer(0.into()),
            ),
        ]);
        let envelope = signed_envelope(body, &sk);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::WRONG_DOMAIN,
        );
    }

    #[test]
    fn empty_miner_id_is_rejected() {
        let sk = SigningKey::from_bytes(&[8u8; 32]);
        let body = forged_body(vec![
            (
                Value::Text("cpu_load_1m_centi".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("domain".into()), Value::Text(DOMAIN.into())),
            (
                Value::Text("memory_available_mib".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("memory_total_mib".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("miner_id".into()), Value::Text(String::new())),
            (
                Value::Text("schema_version".into()),
                Value::Integer(1.into()),
            ),
            (Value::Text("sequence".into()), Value::Integer(1.into())),
            (
                Value::Text("timestamp_unix".into()),
                Value::Integer(1.into()),
            ),
            (
                Value::Text("vm_count_running".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("vm_count_total".into()),
                Value::Integer(0.into()),
            ),
        ]);
        let envelope = signed_envelope(body, &sk);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::MINER_ID_INVALID,
        );
    }

    #[test]
    fn body_with_an_extra_key_is_body_decode_failed() {
        // Eleven fields — a smuggle attempt past the fixed schema.
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let body = forged_body(vec![
            (
                Value::Text("cpu_load_1m_centi".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("domain".into()), Value::Text(DOMAIN.into())),
            (Value::Text("evil".into()), Value::Integer(0.into())),
            (
                Value::Text("memory_available_mib".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("memory_total_mib".into()),
                Value::Integer(0.into()),
            ),
            (Value::Text("miner_id".into()), Value::Text("m".into())),
            (
                Value::Text("schema_version".into()),
                Value::Integer(1.into()),
            ),
            (Value::Text("sequence".into()), Value::Integer(1.into())),
            (
                Value::Text("timestamp_unix".into()),
                Value::Integer(1.into()),
            ),
            (
                Value::Text("vm_count_running".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("vm_count_total".into()),
                Value::Integer(0.into()),
            ),
        ]);
        let envelope = signed_envelope(body, &sk);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::BODY_DECODE_FAILED,
        );
    }

    #[test]
    fn over_cap_envelope_is_body_too_large() {
        let sk = SigningKey::from_bytes(&[10u8; 32]);
        // A 17000-byte `body` → an envelope past the 16 KiB cap.
        let envelope = SignedMinerHeartbeat {
            body: vec![0u8; 17_000],
            sig: vec![0u8; SIGNATURE_LEN],
        }
        .canonical()
        .unwrap();
        assert!(envelope.len() as u64 > MAX_HEARTBEAT_BYTES);
        assert_eq!(
            verify(&envelope, &sk.verifying_key()).unwrap_err(),
            error_class::BODY_TOO_LARGE,
        );
    }

    #[test]
    fn parse_vk_rejects_malformed_arguments() {
        assert!(parse_vk("not-hex").is_err());
        assert!(parse_vk("abcd").is_err()); // 2 bytes, not 32
        assert!(parse_vk(&"00".repeat(32)).is_ok());
    }
}
