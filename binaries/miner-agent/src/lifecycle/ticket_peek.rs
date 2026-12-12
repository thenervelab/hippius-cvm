//! #312 — early-fail gate for `flavor` vs `LaunchOrder.cpu_count`.
//!
//! ## Scope
//!
//! This module **PEEKS** at the COSE_Sign1 OrderTicket payload — it
//! does NOT verify the L1 Ed25519 signature. Signature verification
//! lives in two other places already:
//!
//! - `kbs-core::ticket::verify_order_ticket` (KBS release-time gate).
//! - `agent-initramfs::stages::ticket::verify` (guest-side at boot).
//!
//! The miner-agent stays the opaque relay for everything except this
//! ONE field (`flavor`). The rationale: a launch where
//! `ticket.flavor.vcpus() != LaunchOrder.cpu_count` will eventually
//! fail at KBS release because the SNP launch_digest is computed from
//! `cpu_count`, and the §22 allowlist's pinned digest for that flavor
//! used the catalogue's `vcpus()`. So the chain catches it — but the
//! guest has to boot, run the keyscript, hit KBS, and only then get
//! denied. Doing the check at miner-agent launch admission time saves
//! that whole round-trip and surfaces the operator-side bug at order
//! dispatch (HTTP 400) instead of at boot (vmconsole stderr).
//!
//! ## Signature trust model
//!
//! The miner-agent has no L1 verifying-key material mounted. It
//! cannot tell a forged ticket from a real one. That's fine for the
//! same reason: a forged ticket can mint any `flavor`, but at KBS
//! release the §22 allowlist requires the L1 kid to be pinned for the
//! attested measurement — a forged-by-unknown-key ticket gets
//! rejected by KBS. So the `flavor` we read here is at most "what an
//! attacker who got the ticket bytes through chose to claim", and
//! the worst case is they crash their own launch early.

use ciborium::value::Value;
use coset::{CborSerializable, CoseSign1};
use hippius_types::flavor::Flavor;
use hippius_types::ticket_vsock::MAX_TICKET_BYTES;

use crate::error::{MinerAgentError, Result};

/// Maximum CBOR nesting depth accepted when peeking an `OrderTicket`
/// payload. A genuine §6 `OrderTicket` nests at most 3 levels deep
/// (`Map` → `allowed_measurements` `Array` / `VaultRef` `Map` → scalar).
const TICKET_CBOR_RECURSION_LIMIT: usize = 16;

/// Why a cached `COSE_Sign1` `OrderTicket` cannot authorise a local
/// domain restart or vsock ticket re-push (#2265).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachedTicketError {
    /// `cose_ticket` is empty (e.g. an orphan-adopted domain, or a legacy
    /// snapshot without `cose_ticket_hex`).
    TicketMissing,
    /// Outer `COSE_Sign1` frame or inner CBOR map could not be decoded
    /// within bounds, or lacked a valid positive `u64` `"expiry"` field.
    TicketMalformed(&'static str),
    /// `expiry <= now_unix` (mirrors `kbs_core::ticket::verify_order_ticket`'s
    /// `now_unix >= ticket.expiry` gate).
    TicketExpired { expiry: u64, now_unix: u64 },
}

/// A tracked tenant VM's verified-usable cached `OrderTicket` snapshot
/// (#2265).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidCachedTicket {
    pub cid: u32,
    pub cose_ticket: Vec<u8>,
    pub expiry: u64,
}

/// Extract `OrderTicket.expiry` (Unix seconds, `u64`) from an unverified or
/// cached `COSE_Sign1` envelope without verifying the L1 signature.
///
/// Bounded and panic-free:
/// - rejects empty input (`TicketMissing`) and buffers exceeding
///   [`MAX_TICKET_BYTES`] before allocating any COSE/CBOR tree;
/// - caps CBOR recursion at [`TICKET_CBOR_RECURSION_LIMIT`] and rejects
///   trailing bytes inside the payload;
/// - walks the top-level CBOR map (tolerating unknown future §6 fields so
///   rolling `OrderTicket` additions never break older miner agents, while
///   rejecting duplicate `"expiry"` keys or non-`u64` values).
pub fn read_ticket_expiry(cose_bytes: &[u8]) -> std::result::Result<u64, CachedTicketError> {
    if cose_bytes.is_empty() {
        return Err(CachedTicketError::TicketMissing);
    }
    if cose_bytes.len() > MAX_TICKET_BYTES {
        return Err(CachedTicketError::TicketMalformed("oversize"));
    }
    let sign1 = CoseSign1::from_slice(cose_bytes)
        .map_err(|_| CachedTicketError::TicketMalformed("cose-decode"))?;
    let payload = sign1
        .payload
        .ok_or(CachedTicketError::TicketMalformed("missing-payload"))?;
    if payload.is_empty() || payload.len() > MAX_TICKET_BYTES {
        return Err(CachedTicketError::TicketMalformed("payload-size"));
    }
    let mut cursor = payload.as_slice();
    let value: Value =
        ciborium::de::from_reader_with_recursion_limit(&mut cursor, TICKET_CBOR_RECURSION_LIMIT)
            .map_err(|_| CachedTicketError::TicketMalformed("cbor-decode"))?;
    if !cursor.is_empty() {
        return Err(CachedTicketError::TicketMalformed("cbor-trailing"));
    }
    let Value::Map(entries) = value else {
        return Err(CachedTicketError::TicketMalformed("not-a-map"));
    };
    let mut found: Option<u64> = None;
    for (k, v) in &entries {
        if let Value::Text(key) = k {
            if key == "expiry" {
                if found.is_some() {
                    return Err(CachedTicketError::TicketMalformed("duplicate-expiry"));
                }
                let Value::Integer(raw) = v else {
                    return Err(CachedTicketError::TicketMalformed("expiry-not-integer"));
                };
                let secs = u64::try_from(i128::from(*raw))
                    .map_err(|_| CachedTicketError::TicketMalformed("expiry-out-of-range"))?;
                if secs == 0 {
                    return Err(CachedTicketError::TicketMalformed("expiry-zero"));
                }
                found = Some(secs);
            }
        }
    }
    found.ok_or(CachedTicketError::TicketMalformed("missing-expiry"))
}

/// Validate that a cached `COSE_Sign1` `OrderTicket` is present, carries a
/// well-formed `"expiry"`, and has not yet expired at `now_unix`
/// (`expiry > now_unix`). Returns `Ok(expiry)` when usable.
pub fn check_cached_ticket(
    cose_bytes: &[u8],
    now_unix: u64,
) -> std::result::Result<u64, CachedTicketError> {
    let expiry = read_ticket_expiry(cose_bytes)?;
    if expiry <= now_unix {
        return Err(CachedTicketError::TicketExpired { expiry, now_unix });
    }
    Ok(expiry)
}

/// Decode the COSE_Sign1 envelope, extract its CBOR payload, walk the
/// top-level map for the `"flavor"` text key, parse the canonical
/// kebab-case string into a `Flavor`.
///
/// Returns:
/// - `Ok(Flavor)` when the payload is a CBOR map and `"flavor"`
///   resolves to a recognised variant.
/// - `Err(MinerAgentError::LaunchInput(...))` with a stable static
///   classifier for every failure mode — never echoes ticket bytes
///   or the L1 kid (§20 logging discipline).
///
/// Static classifiers emitted (kept stable so vali's order-dispatch
/// layer can map them to operator-facing error codes):
///
/// - `ticket-peek/cose-decode`     — outer CoseSign1 frame malformed.
/// - `ticket-peek/missing-payload` — `CoseSign1.payload` is `None`.
/// - `ticket-peek/cbor-decode`     — payload not parseable as CBOR.
/// - `ticket-peek/not-a-map`       — payload root is not a CBOR map.
/// - `ticket-peek/missing-flavor`  — no `"flavor"` text key.
/// - `ticket-peek/flavor-not-text` — `"flavor"` value is not a CBOR
///   text string.
/// - `ticket-peek/unknown-flavor`  — text string is not a known
///   catalogue variant.
pub fn read_flavor(cose_bytes: &[u8]) -> Result<Flavor> {
    let sign1 = CoseSign1::from_slice(cose_bytes)
        .map_err(|_| MinerAgentError::LaunchInput("ticket-peek/cose-decode"))?;
    let payload = sign1
        .payload
        .ok_or(MinerAgentError::LaunchInput("ticket-peek/missing-payload"))?;
    let value: Value = ciborium::de::from_reader(payload.as_slice())
        .map_err(|_| MinerAgentError::LaunchInput("ticket-peek/cbor-decode"))?;
    let Value::Map(entries) = value else {
        return Err(MinerAgentError::LaunchInput("ticket-peek/not-a-map"));
    };
    for (k, v) in &entries {
        if let Value::Text(t) = k {
            if t == "flavor" {
                let Value::Text(flavor_str) = v else {
                    return Err(MinerAgentError::LaunchInput("ticket-peek/flavor-not-text"));
                };
                return flavor_str
                    .parse::<Flavor>()
                    .map_err(|_| MinerAgentError::LaunchInput("ticket-peek/unknown-flavor"));
            }
        }
    }
    Err(MinerAgentError::LaunchInput("ticket-peek/missing-flavor"))
}

/// Pair gate — read `flavor` and assert it agrees with
/// `cpu_count_in_launch_order`. The two MUST match because:
///
/// - `Flavor::vcpus()` is the catalogue-canonical vCPU count.
/// - `LaunchOrder.cpu_count` drives QEMU's `-smp N` flag.
/// - The §22 allowlist pinned launch_digest was computed against the
///   catalogue value (via vali's `_resolve_launch_size`); a mismatch
///   here means an operator override slipped past the catalogue.
///
/// Returns `Ok(Flavor)` on agreement (so the caller can log it for
/// audit). Returns `Err(MinerAgentError::LaunchInput("flavor-cpu-
/// mismatch"))` on disagreement; the classifier is stable so vali's
/// order-dispatch can surface it to the operator.
pub fn enforce_flavor_matches_cpu_count(
    cose_bytes: &[u8],
    cpu_count_in_launch_order: u8,
) -> Result<Flavor> {
    let flavor = read_flavor(cose_bytes)?;
    if flavor.vcpus() != cpu_count_in_launch_order {
        return Err(MinerAgentError::LaunchInput("flavor-cpu-mismatch"));
    }
    Ok(flavor)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use ciborium::value::Value;
    use coset::{CoseSign1Builder, HeaderBuilder};

    fn cose_with_payload(payload_cbor: Value) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&payload_cbor, &mut buf).unwrap();
        let protected = HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::EdDSA)
            .build();
        CoseSign1Builder::new()
            .protected(protected)
            .payload(buf)
            // Bogus signature — `read_flavor` doesn't verify, so the
            // sig bytes are irrelevant; they just need to be valid
            // CBOR per the CoseSign1 shape.
            .create_signature(b"", |_t| vec![0u8; 64])
            .build()
            .to_vec()
            .unwrap()
    }

    fn ticket_map_with_flavor(flavor: &str) -> Value {
        Value::Map(vec![
            (Value::Text("v".into()), Value::Integer(2.into())),
            (Value::Text("flavor".into()), Value::Text(flavor.into())),
            (
                Value::Text("ticket_id".into()),
                Value::Text("tk-fixture".into()),
            ),
        ])
    }

    #[test]
    fn happy_path_small() {
        let cose = cose_with_payload(ticket_map_with_flavor("small"));
        assert_eq!(read_flavor(&cose).unwrap(), Flavor::Small);
    }

    #[test]
    fn happy_path_medium() {
        let cose = cose_with_payload(ticket_map_with_flavor("medium"));
        assert_eq!(read_flavor(&cose).unwrap(), Flavor::Medium);
    }

    #[test]
    fn happy_path_large() {
        let cose = cose_with_payload(ticket_map_with_flavor("large"));
        assert_eq!(read_flavor(&cose).unwrap(), Flavor::Large);
    }

    #[test]
    fn unknown_flavor_classifies_loud() {
        let cose = cose_with_payload(ticket_map_with_flavor("XL"));
        let err = read_flavor(&cose).unwrap_err();
        assert!(matches!(
            err,
            MinerAgentError::LaunchInput("ticket-peek/unknown-flavor")
        ));
    }

    #[test]
    fn missing_flavor_classifies_loud() {
        let cose = cose_with_payload(Value::Map(vec![(
            Value::Text("v".into()),
            Value::Integer(2.into()),
        )]));
        let err = read_flavor(&cose).unwrap_err();
        assert!(matches!(
            err,
            MinerAgentError::LaunchInput("ticket-peek/missing-flavor")
        ));
    }

    #[test]
    fn payload_root_not_a_map_classifies_loud() {
        let cose = cose_with_payload(Value::Text("not a map".into()));
        let err = read_flavor(&cose).unwrap_err();
        assert!(matches!(
            err,
            MinerAgentError::LaunchInput("ticket-peek/not-a-map")
        ));
    }

    #[test]
    fn flavor_field_not_text_classifies_loud() {
        let cose = cose_with_payload(Value::Map(vec![(
            Value::Text("flavor".into()),
            Value::Integer(42.into()),
        )]));
        let err = read_flavor(&cose).unwrap_err();
        assert!(matches!(
            err,
            MinerAgentError::LaunchInput("ticket-peek/flavor-not-text")
        ));
    }

    #[test]
    fn cose_garbage_classifies_loud() {
        let err = read_flavor(b"\x00garbage").unwrap_err();
        assert!(matches!(
            err,
            MinerAgentError::LaunchInput("ticket-peek/cose-decode")
        ));
    }

    #[test]
    fn enforce_matches_small_with_1_vcpu() {
        let cose = cose_with_payload(ticket_map_with_flavor("small"));
        let f = enforce_flavor_matches_cpu_count(&cose, 1).unwrap();
        assert_eq!(f, Flavor::Small);
    }

    #[test]
    fn enforce_matches_medium_with_2_vcpu() {
        let cose = cose_with_payload(ticket_map_with_flavor("medium"));
        let f = enforce_flavor_matches_cpu_count(&cose, 2).unwrap();
        assert_eq!(f, Flavor::Medium);
    }

    #[test]
    fn enforce_rejects_mismatch_small_with_4_vcpu() {
        let cose = cose_with_payload(ticket_map_with_flavor("small"));
        let err = enforce_flavor_matches_cpu_count(&cose, 4).unwrap_err();
        assert!(matches!(
            err,
            MinerAgentError::LaunchInput("flavor-cpu-mismatch")
        ));
    }

    #[test]
    fn enforce_rejects_mismatch_large_with_1_vcpu() {
        let cose = cose_with_payload(ticket_map_with_flavor("large"));
        let err = enforce_flavor_matches_cpu_count(&cose, 1).unwrap_err();
        assert!(matches!(
            err,
            MinerAgentError::LaunchInput("flavor-cpu-mismatch")
        ));
    }

    fn ticket_map_with_expiry(expiry: Value) -> Value {
        Value::Map(vec![
            (Value::Text("v".into()), Value::Integer(2.into())),
            (Value::Text("flavor".into()), Value::Text("medium".into())),
            (Value::Text("expiry".into()), expiry),
        ])
    }

    #[test]
    fn cached_ticket_valid_before_expiry_and_expired_at_or_after_boundary() {
        let cose = cose_with_payload(ticket_map_with_expiry(Value::Integer(2_000.into())));
        assert_eq!(read_ticket_expiry(&cose), Ok(2_000));
        assert_eq!(check_cached_ticket(&cose, 1_999), Ok(2_000));
        assert_eq!(
            check_cached_ticket(&cose, 2_000),
            Err(CachedTicketError::TicketExpired {
                expiry: 2_000,
                now_unix: 2_000,
            })
        );
        assert_eq!(
            check_cached_ticket(&cose, 2_500),
            Err(CachedTicketError::TicketExpired {
                expiry: 2_000,
                now_unix: 2_500,
            })
        );
    }

    #[test]
    fn cached_ticket_rejects_empty_oversize_and_malformed_shapes() {
        assert_eq!(
            check_cached_ticket(&[], 1_000),
            Err(CachedTicketError::TicketMissing)
        );
        assert_eq!(
            check_cached_ticket(&vec![0xa0; MAX_TICKET_BYTES + 1], 1_000),
            Err(CachedTicketError::TicketMalformed("oversize"))
        );
        assert_eq!(
            check_cached_ticket(&[0xde, 0xad, 0xbe, 0xef], 1_000),
            Err(CachedTicketError::TicketMalformed("cose-decode"))
        );
        assert_eq!(
            check_cached_ticket(&cose_with_payload(ticket_map_with_flavor("medium")), 1_000),
            Err(CachedTicketError::TicketMalformed("missing-expiry"))
        );
        assert_eq!(
            check_cached_ticket(
                &cose_with_payload(ticket_map_with_expiry(Value::Text("2000".into()))),
                1_000
            ),
            Err(CachedTicketError::TicketMalformed("expiry-not-integer"))
        );
        assert_eq!(
            check_cached_ticket(
                &cose_with_payload(ticket_map_with_expiry(Value::Integer((-1).into()))),
                1_000
            ),
            Err(CachedTicketError::TicketMalformed("expiry-out-of-range"))
        );
        assert_eq!(
            check_cached_ticket(
                &cose_with_payload(ticket_map_with_expiry(Value::Integer(0.into()))),
                1_000
            ),
            Err(CachedTicketError::TicketMalformed("expiry-zero"))
        );
        let dup = cose_with_payload(Value::Map(vec![
            (Value::Text("expiry".into()), Value::Integer(2_000.into())),
            (Value::Text("expiry".into()), Value::Integer(3_000.into())),
        ]));
        assert_eq!(
            check_cached_ticket(&dup, 1_000),
            Err(CachedTicketError::TicketMalformed("duplicate-expiry"))
        );

        // Trailing garbage inside the COSE payload bstr is refused.
        let mut payload_with_tail = Vec::new();
        ciborium::ser::into_writer(
            &ticket_map_with_expiry(Value::Integer(2_000.into())),
            &mut payload_with_tail,
        )
        .unwrap();
        payload_with_tail.push(0x00);
        let trailing_cose = CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(coset::iana::Algorithm::EdDSA)
                    .build(),
            )
            .payload(payload_with_tail)
            .create_signature(b"", |_| vec![0u8; 64])
            .build()
            .to_vec()
            .unwrap();
        assert_eq!(
            check_cached_ticket(&trailing_cose, 1_000),
            Err(CachedTicketError::TicketMalformed("cbor-trailing"))
        );

        // Deeply nested CBOR inside an 8 KiB envelope hits the recursion cap
        // cleanly without overflowing the stack.
        let nested_payload = vec![0x81u8; 64];
        let nested_cose = CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(coset::iana::Algorithm::EdDSA)
                    .build(),
            )
            .payload(nested_payload)
            .create_signature(b"", |_| vec![0u8; 64])
            .build()
            .to_vec()
            .unwrap();
        assert_eq!(
            check_cached_ticket(&nested_cose, 1_000),
            Err(CachedTicketError::TicketMalformed("cbor-decode"))
        );
    }
}
