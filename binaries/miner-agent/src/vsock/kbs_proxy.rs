//! Host-side **KBS-over-vsock proxy** — the miner-agent forwards a
//! tenant guest's §21 release exchange to the real KBS over the host's
//! network, so the guest needs zero network access of its own.
//!
//! The tenant CVM has no route to the in-cluster KBS (a mesh-only
//! cluster address);
//! routing its traffic through the host's NetBird mesh is fragile (it
//! broke when the mesh routing drifted). Instead the guest dials this
//! proxy on `vsock://2:`[`hippius_types::kbs_vsock::PORT`]; the agent
//! POSTs the two allowed KBS paths over its OWN network — which DOES
//! reach the KBS — and relays the responses. The §102 "kata can't
//! reach VIPs → relay" pattern.
//!
//! ## Trust
//!
//! - The connection's **source CID** is checked against the
//!   [`CidAllocator`]: only a CID the agent assigned to a live tenant
//!   CVM is served. A stray CID is dropped (same gate as the relay).
//! - Only [`hippius_types::kbs_vsock::ALLOWED_PATHS`] are forwarded —
//!   the proxy can never be coerced into an arbitrary-URL SSRF.
//! - The agent adds NO authority of its own: the request body is the
//!   guest's signed COSE ticket + SNP report; the KBS attests it. The
//!   agent is an opaque relay (it cannot forge a release).
//!
//! ## Two destinations — KBS and vali (§25 source-ack)
//!
//! The same proxy carries two flows, routed by the request path
//! ([`hippius_types::kbs_vsock::is_lifecycle_path`]):
//!
//! - the §21 KBS release exchange ([`KbsBackend`] → the KBS), and
//! - the §24/§25 guest stopped-ack push ([`KbsBackend`] → vali's
//!   `/v1/lifecycle/stopped` ingress; the body is the OPAQUE
//!   `SignedStoppedAck` and the `?vm_id=&generation=` query rides in the
//!   forwarded path). The miner NEVER decodes or alters the ack — vali's
//!   verifier owns the signature/generation check (§5.6 opacity; the
//!   split-brain fence stays vali-side).
//!
//! Each destination is a separate [`KbsBackend`] so an absent `[lifecycle]`
//! config simply means the stopped-ack path is refused (`no-vali-backend`)
//! — never an SSRF into an unconfigured host.
//!
//! ## Custody-lease paths
//!
//! The guest custody daemon's bind/renew/rekey
//! ([`hippius_types::kbs_vsock::CUSTODY_PATHS`]) go to the KBS like the
//! release exchange, but behind their own switch (`[kbs].custody_relay`,
//! default off ⇒ answered locally `503 custody-disabled`, never
//! forwarded) and a per-VM token bucket ([`CustodyRelayGate`]). The
//! answers are real [`KbsProxyResponse`]s rather than dropped
//! connections so the daemon sees a definite "retry later"; any non-200
//! leaves its state unchanged, so a local answer can never suspend or
//! power off a guest.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hippius_types::custody::retry_reason;
use hippius_types::kbs_vsock::{
    is_allowed_path, is_custody_path, is_lifecycle_path, split_query, KbsProxyRequest,
    KbsProxyResponse, CUSTODY_PATHS, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
};
use serde_bytes::ByteBuf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::peer::CidAllocator;
use super::vm_progress::VmProgressSink;

/// Outer-envelope representation retained for one mixed-version rollout.
/// Only the pre-existing allow-listed routes may use the legacy form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProxyWireRepresentation {
    Canonical,
    Legacy,
}

pub(super) fn decode_request(
    bytes: &[u8],
) -> Result<(KbsProxyRequest, ProxyWireRepresentation), ()> {
    if let Ok(req) = KbsProxyRequest::decode(bytes) {
        return Ok((req, ProxyWireRepresentation::Canonical));
    }
    KbsProxyRequest::decode_legacy(bytes)
        .map(|req| (req, ProxyWireRepresentation::Legacy))
        .map_err(|_| ())
}

pub(super) fn encode_response(
    response: &KbsProxyResponse,
    representation: ProxyWireRepresentation,
) -> Result<Vec<u8>, ()> {
    match representation {
        ProxyWireRepresentation::Canonical => response.encode().map_err(|_| ()),
        ProxyWireRepresentation::Legacy => response.encode_legacy().map_err(|_| ()),
    }
}

/// An HTTP backend the proxy forwards a guest request to (the KBS, or
/// vali's lifecycle ingress). A trait so tests inject a stub and the
/// listener stays off the network.
#[async_trait]
pub trait KbsBackend: Send + Sync {
    /// POST `body` (`application/cbor`) to `<base><path>` and return
    /// `(status, response_body)`. `path` carries any `?query` verbatim.
    /// `Err(())` is a transport failure (the proxy then drops the
    /// connection; the guest retries).
    async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), ()>;
}

/// The destination backends the proxy routes between by request path:
/// the §21 KBS exchange to `kbs`, the §24/§25 stopped-ack push to `vali`
/// (when configured). Each is an opaque forwarder — neither decodes the
/// guest body (§5.6).
pub struct ProxyBackends {
    /// The KBS backend — the two §21 release paths route here.
    pub kbs: Arc<dyn KbsBackend>,
    /// The vali lifecycle-ingress backend — `/v1/lifecycle/stopped`
    /// routes here. `None` when no `[lifecycle]` config is present: the
    /// stopped-ack path is then REFUSED (`no-vali-backend`), never
    /// silently dropped or mis-routed to the KBS.
    pub vali: Option<Arc<dyn KbsBackend>>,
    /// Optional display-only guest-boot progress sink. When present, a
    /// SUCCESSFUL (`status=200`) KBS-release forward fires a fire-and-
    /// forget `kek-released` milestone for the source CID's vm_id. Fail-
    /// open: absent ⇒ no reporting; a send error never affects the
    /// release exchange (see [`super::vm_progress`]).
    pub progress: Option<Arc<dyn VmProgressSink>>,
    /// The custody-lease relay gate. `None` ⇒ `[kbs].custody_relay` is
    /// off: custody paths are answered locally `503 custody-disabled`
    /// and never reach the KBS.
    pub custody: Option<Arc<CustodyRelayGate>>,
    /// Per-CID sliding-window rate limiter on `/v1/lifecycle/stopped` so a
    /// sealed sandbox or rogue guest cannot flood the control plane over
    /// the host mesh via `:19266`.
    pub stopped_rate: Arc<StoppedAckRateLimiter>,
    /// Optional guest-run tracker: when a sandbox CID completes
    /// `/v1/kbs/volume-stamp/confirm` and its KBS access is sealed, records
    /// `note_guest_up` so guest poweroff settles as `stop` rather than
    /// `poweroff-before-userspace` (sandboxes are rejected on `:5000`).
    pub guest_runs: Option<Arc<crate::lifecycle::power_policy::GuestRuns>>,
    /// Optional live lifecycle handle: binds post-await sandbox `45s` window
    /// arming, KBS sealing, and `note_guest_up` on `:19266` to the exact
    /// `(src_cid, vm_id, domain_uuid)` incarnation captured before awaiting
    /// guest framing or the upstream backend (falling back to `CidAllocator`
    /// owner `VmId` binding when `None` in standalone unit tests).
    pub lifecycle: Option<Arc<crate::lifecycle::CvmLifecycle>>,
}

/// Maximum time a `:19266` connection may spend delivering its framed request
/// before being dropped (`read-timeout`), preventing silent connections from
/// parking per-CID or global permits indefinitely.
pub const KBS_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent `:19266` connections from a single guest CID, checked
/// before acquiring from the host-wide [`super::MAX_INFLIGHT_GUEST_CONNS`]
/// semaphore so one noisy guest cannot starve co-hosted VMs' boots, keepalives
/// or custody renewals.
pub const MAX_KBS_CONNS_PER_CID: usize = super::MAX_CONNS_PER_GUEST;

/// Maximum `/v1/lifecycle/stopped` forwards allowed per source CID within
/// [`STOPPED_ACK_WINDOW`]. A clean shutdown sends one ack (with at most a
/// couple of retries); four per minute leaves generous retry slack while
/// stopping floods.
pub const STOPPED_ACK_MAX_PER_WINDOW: usize = 4;

/// Sliding window for [`STOPPED_ACK_MAX_PER_WINDOW`].
pub const STOPPED_ACK_WINDOW: Duration = Duration::from_secs(60);

/// Upper bound on distinct CIDs tracked simultaneously in
/// [`StoppedAckRateLimiter`].
pub const STOPPED_ACK_MAX_TRACKED_CIDS: usize = 1024;

/// Per-source-CID sliding-window rate limiter for `/v1/lifecycle/stopped`.
pub struct StoppedAckRateLimiter {
    windows: Mutex<HashMap<u32, Vec<Instant>>>,
    max_per_window: usize,
    window: Duration,
}

impl Default for StoppedAckRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl StoppedAckRateLimiter {
    pub fn new() -> Self {
        Self::with_limit(STOPPED_ACK_MAX_PER_WINDOW, STOPPED_ACK_WINDOW)
    }

    pub fn with_limit(max_per_window: usize, window: Duration) -> Self {
        Self {
            windows: Mutex::new(HashMap::new()),
            max_per_window,
            window,
        }
    }

    /// Consume one `/v1/lifecycle/stopped` slot for `src_cid` at `now`.
    /// Returns `false` if `src_cid` has already exhausted its window budget
    /// (or if the lock is poisoned / tracking table is saturated by active
    /// senders).
    pub fn try_acquire(&self, src_cid: u32, now: Instant) -> bool {
        let Ok(mut windows) = self.windows.lock() else {
            return false;
        };
        if !windows.contains_key(&src_cid) && windows.len() >= STOPPED_ACK_MAX_TRACKED_CIDS {
            windows.retain(|_, hits| {
                hits.retain(|t| now.saturating_duration_since(*t) < self.window);
                !hits.is_empty()
            });
            if windows.len() >= STOPPED_ACK_MAX_TRACKED_CIDS {
                return false;
            }
        }
        let hits = windows.entry(src_cid).or_default();
        hits.retain(|t| now.saturating_duration_since(*t) < self.window);
        if hits.len() >= self.max_per_window {
            return false;
        }
        hits.push(now);
        true
    }

    /// Number of CIDs currently holding non-expired timestamps (tests / diagnostics).
    pub fn tracked(&self) -> usize {
        self.windows.lock().map(|w| w.len()).unwrap_or(0)
    }
}

/// Custody requests a single VM may burst before the bucket empties.
///
/// A healthy daemon renews once per interval (minutes), every 60 s while
/// suspended, plus a bind per boot / daemon restart / KBS restart and one
/// rekey per resume — a handful per minute at the very worst. 12 absorbs
/// a boot where the bind retries on a flaky KDS plus the first renews.
pub const CUSTODY_BURST: u32 = 12;

/// One custody token is refilled per this interval (6 per minute): above
/// every honest cadence, far below what would let one tenant turn the
/// relay into a KBS load generator. The global
/// `MAX_INFLIGHT_GUEST_CONNS` cap still applies on top.
pub const CUSTODY_REFILL_EVERY: Duration = Duration::from_secs(10);

/// Most VMs tracked at once. A host runs far fewer VMs than this; the
/// bound only stops the map from growing without limit.
pub const CUSTODY_MAX_TRACKED_VMS: usize = 1024;

/// Per-VM token bucket for the custody paths.
///
/// Keyed by `vm_id`, not by vsock CID: CIDs are recycled across VMs, and
/// per-CID state is exactly what let a dead VM's ticket reach the next
/// owner of its CID (#1126). A bucket idle long enough to have refilled
/// completely is indistinguishable from a fresh one, so it is dropped —
/// that is the eviction bound, and it costs nothing in enforcement.
///
/// The guardian relay reuses it with its own rate
/// ([`CustodyRelayGate::with_rate`]).
pub struct CustodyRelayGate {
    buckets: Mutex<HashMap<String, Bucket>>,
    burst: u32,
    refill_every: Duration,
}

struct Bucket {
    tokens: u32,
    refilled_at: Instant,
}

impl Bucket {
    /// Credit the whole intervals elapsed since `refilled_at`, capped at
    /// the burst. The remainder carries over so a steady caller is not
    /// shortchanged by rounding.
    fn refill(&mut self, now: Instant, burst: u32, refill_every: Duration) {
        let elapsed = now.saturating_duration_since(self.refilled_at);
        let whole = elapsed.as_secs() / refill_every.as_secs().max(1);
        if whole == 0 {
            return;
        }
        let credited = u32::try_from(whole).unwrap_or(u32::MAX);
        self.tokens = self.tokens.saturating_add(credited).min(burst);
        self.refilled_at = if self.tokens == burst {
            now
        } else {
            self.refilled_at + refill_every * credited
        };
    }
}

impl Default for CustodyRelayGate {
    fn default() -> Self {
        Self::new()
    }
}

impl CustodyRelayGate {
    pub fn new() -> Self {
        Self::with_rate(CUSTODY_BURST, CUSTODY_REFILL_EVERY)
    }

    /// A gate with its own burst and refill interval (whole seconds; a
    /// sub-second interval is treated as one second).
    pub fn with_rate(burst: u32, refill_every: Duration) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            burst,
            refill_every,
        }
    }

    /// Take one custody token for `vm_id` at `now`. `false` ⇒ the VM is
    /// over its rate and the request must be answered locally.
    pub fn try_acquire(&self, vm_id: &str, now: Instant) -> bool {
        // A poisoned lock means another relay task panicked mid-update;
        // refuse (the guest retries) rather than relay unmetered.
        let Ok(mut buckets) = self.buckets.lock() else {
            return false;
        };
        if !buckets.contains_key(vm_id) && buckets.len() >= CUSTODY_MAX_TRACKED_VMS {
            // Drop every bucket that would be FULL if refilled now — it
            // is indistinguishable from a fresh one.
            buckets.retain(|_, b| {
                let mut probe = Bucket {
                    tokens: b.tokens,
                    refilled_at: b.refilled_at,
                };
                probe.refill(now, self.burst, self.refill_every);
                probe.tokens < self.burst
            });
            if buckets.len() >= CUSTODY_MAX_TRACKED_VMS {
                // Every tracked VM is actively draining its bucket. Refuse
                // the newcomer rather than evict a live bucket (which would
                // hand that VM a fresh burst).
                return false;
            }
        }
        let bucket = buckets.entry(vm_id.to_string()).or_insert(Bucket {
            tokens: self.burst,
            refilled_at: now,
        });
        bucket.refill(now, self.burst, self.refill_every);
        if bucket.tokens == 0 {
            return false;
        }
        bucket.tokens -= 1;
        true
    }

    /// Number of VMs currently tracked (tests / diagnostics).
    pub fn tracked(&self) -> usize {
        self.buckets.lock().map(|b| b.len()).unwrap_or(0)
    }
}

/// Production [`KbsBackend`] — a `reqwest` client with built-in roots
/// (both the KBS and vali serve a public / mesh-reachable cert). Used
/// for BOTH destinations (each constructed with its own base URL).
/// Distinct from the Edge heartbeat client, which pins a private CA.
pub struct ReqwestKbsBackend {
    base_url: String,
    client: reqwest::Client,
}

impl ReqwestKbsBackend {
    /// Build the backend for `base_url` (e.g. `https://kbs.hippius.network`
    /// or the vali lifecycle ingress base). `field` names the config key
    /// for the error class.
    pub fn new(base_url: String) -> Result<Self, crate::error::MinerAgentError> {
        Self::new_for(base_url, "kbs.endpoint")
    }

    /// Build the backend for `base_url`, attributing a build error to the
    /// config `field` (so a vali-backend misconfig surfaces distinctly
    /// from a KBS one).
    pub fn new_for(
        base_url: String,
        field: &'static str,
    ) -> Result<Self, crate::error::MinerAgentError> {
        Self::build(base_url, field, None)
    }

    /// Build the backend for `base_url`, adding the PEM CA bundle at
    /// `ca_path` to the trust roots (KEEPING the webpki built-in roots).
    ///
    /// Used for the §24/§25 stopped-ack hop when `vali_url` points at the
    /// Edge's stopped-ack relay, which serves the Edge's OWN server cert
    /// (issued by the private hippius-compute CA, not a public Let's
    /// Encrypt cert). The Edge cert carries the Edge LoadBalancer's mesh
    /// address as an `IP:` SAN,
    /// so dialing the LB IP directly validates against it once this CA is
    /// trusted — no public DNS / public cert needed for the internal mesh
    /// hop. `field` attributes a load / build error.
    pub fn new_with_ca(
        base_url: String,
        ca_path: &std::path::Path,
        field: &'static str,
    ) -> Result<Self, crate::error::MinerAgentError> {
        let pem = std::fs::read(ca_path)
            .map_err(|_| crate::error::MinerAgentError::ConfigInvalid(field))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|_| crate::error::MinerAgentError::ConfigInvalid(field))?;
        Self::build(base_url, field, Some(cert))
    }

    /// Shared builder — `extra_ca` (when present) is added to the roots
    /// on top of the webpki built-ins. `redirect: none`, bounded
    /// timeouts, rustls.
    fn build(
        base_url: String,
        field: &'static str,
        extra_ca: Option<reqwest::Certificate>,
    ) -> Result<Self, crate::error::MinerAgentError> {
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(ca) = extra_ca {
            builder = builder.add_root_certificate(ca);
        }
        let client = builder
            .build()
            .map_err(|_| crate::error::MinerAgentError::ConfigInvalid(field))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
        })
    }
}

#[async_trait]
impl KbsBackend for ReqwestKbsBackend {
    async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), ()> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/cbor")
            .body(body.to_vec())
            .send()
            .await
            .map_err(|_| ())?;
        let status = resp.status().as_u16();
        // Bound the response before reading (a hostile/misbehaving
        // backend cannot OOM the agent).
        let bytes = resp.bytes().await.map_err(|_| ())?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(());
        }
        Ok((status, bytes.to_vec()))
    }
}

/// Drive one proxy connection: read the framed request, gate the path,
/// route it to the KBS or the vali lifecycle backend, write the framed
/// response. Generic over the stream so tests run it on a
/// `tokio::io::duplex` without a real VsockStream. `src_cid` must already
/// be validated by the caller.
pub async fn handle_kbs_proxy_conn<S>(
    stream: S,
    backends: &ProxyBackends,
    vm_id: Option<&str>,
) -> KbsProxyOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_kbs_proxy_conn_for_cid(stream, backends, vm_id, 0, None).await
}

/// [`handle_kbs_proxy_conn`] with per-CID sandbox lockdown (`MED-2`):
/// for sandbox CIDs (`Verified` or `Unverified`), rejects custody /
/// keepalive / Agent Core paths, leaves `/v1/lifecycle/stopped` open to
/// `vali`, and seals KBS boot-release paths permanently as soon as
/// `/v1/kbs/volume-stamp/confirm` completes or `45s` after
/// `/v1/kbs/release` returns `2xx`.
pub async fn handle_kbs_proxy_conn_for_cid<S>(
    stream: S,
    backends: &ProxyBackends,
    vm_id: Option<&str>,
    src_cid: u32,
    allocator: Option<&CidAllocator>,
) -> KbsProxyOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_kbs_proxy_conn_with_timeout(
        stream,
        backends,
        vm_id,
        src_cid,
        allocator,
        KBS_READ_TIMEOUT,
    )
    .await
}

#[derive(Clone, Debug)]
struct SandboxIncarnation {
    vm_id: crate::lifecycle::VmId,
    domain_uuid: Option<String>,
}

async fn handle_kbs_proxy_conn_with_timeout<S>(
    stream: S,
    backends: &ProxyBackends,
    vm_id: Option<&str>,
    src_cid: u32,
    allocator: Option<&CidAllocator>,
    read_timeout: Duration,
) -> KbsProxyOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_kbs_proxy_conn_with_incarnation(
        stream,
        backends,
        vm_id,
        src_cid,
        allocator,
        read_timeout,
        None,
    )
    .await
}

async fn handle_kbs_proxy_conn_with_incarnation<S>(
    mut stream: S,
    backends: &ProxyBackends,
    vm_id: Option<&str>,
    src_cid: u32,
    allocator: Option<&CidAllocator>,
    read_timeout: Duration,
    accepted_incarnation: Option<SandboxIncarnation>,
) -> KbsProxyOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let sandbox_incarnation = accepted_incarnation.or_else(|| {
        allocator
            .is_some_and(|a| a.is_sandbox_cid(src_cid))
            .then(|| capture_sandbox_incarnation(backends, vm_id, src_cid, allocator))
            .flatten()
    });
    let req = match tokio::time::timeout(read_timeout, read_framed(&mut stream, MAX_REQUEST_BYTES))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(class)) => return KbsProxyOutcome::Refused(class),
        Err(_) => return KbsProxyOutcome::Refused("read-timeout"),
    };
    let (req, representation) = match decode_request(&req) {
        Ok(decoded) => decoded,
        Err(()) => return KbsProxyOutcome::Refused("decode"),
    };
    if !is_allowed_path(&req.path) && !is_agentcore_path(&req.path) {
        return KbsProxyOutcome::Refused("path-forbidden");
    }
    // Agent Core shipped after the canonical cutover: never let the legacy
    // compatibility path silently downgrade its external client contract.
    if representation == ProxyWireRepresentation::Legacy && is_agentcore_path(&req.path) {
        return refuse_legacy_agentcore(&mut stream).await;
    }
    let is_sandbox = allocator.is_some_and(|a| a.is_sandbox_cid(src_cid));
    if is_sandbox && !is_lifecycle_path(&req.path) {
        let (component, _query) = split_query(&req.path);
        let is_boot_release_path = matches!(
            component,
            hippius_types::kbs_vsock::KBS_NONCE_PATH
                | hippius_types::kbs_vsock::KBS_RELEASE_PATH
                | hippius_types::kbs_vsock::KBS_VOLUME_STAMP_CONFIRM_PATH
        );
        if !is_boot_release_path || is_custody_path(&req.path) || is_agentcore_path(&req.path) {
            return refuse_sandbox_kbs(&mut stream, "sandbox-path-forbidden", representation).await;
        }
        if allocator.is_some_and(|a| !a.sandbox_kbs_allowed(src_cid, Instant::now())) {
            return refuse_sandbox_kbs(&mut stream, "sandbox-kbs-sealed", representation).await;
        }
    }
    // Custody paths: gated and rate-limited, and ANSWERED locally when
    // refused (the daemon needs a definite non-200, not a hang-up).
    let custody_path = custody_path_component(&req.path);
    if let Some(path) = custody_path {
        let Some(gate) = backends.custody.as_deref() else {
            return answer_locally(
                &mut stream,
                path,
                503,
                retry_reason::DISABLED,
                representation,
            )
            .await;
        };
        // Custody is per-VM state: a CID the agent cannot attribute (held
        // on an unconfirmed re-adoption record) gets a retryable answer,
        // never a shared bucket. The daemon retries; once the CID is
        // verified it is attributed.
        let Some(vm_id) = vm_id else {
            return answer_locally(
                &mut stream,
                path,
                503,
                retry_reason::UNAVAILABLE,
                representation,
            )
            .await;
        };
        if !gate.try_acquire(vm_id, Instant::now()) {
            return answer_locally(&mut stream, path, 429, "rate-limited", representation).await;
        }
    }
    // Route by path: the stopped-ack ingress goes to vali, everything
    // else (the KBS paths) to the KBS. The miner NEVER decodes the body
    // either way (§5.6) — it forwards opaque bytes + the verbatim query.
    let backend: &dyn KbsBackend = if is_lifecycle_path(&req.path) {
        let Some(b) = backends.vali.as_deref() else {
            // No `[lifecycle]` config ⇒ the stopped-ack path is refused
            // rather than mis-routed. Fail-closed: the migration just
            // times out vali-side (never advances on a dropped ack).
            return KbsProxyOutcome::Refused("no-vali-backend");
        };
        if !backends.stopped_rate.try_acquire(src_cid, Instant::now()) {
            return refuse_with_status(&mut stream, 429, "stopped-rate-limited", representation)
                .await;
        }
        b
    } else {
        backends.kbs.as_ref()
    };
    let (req_component, _query) = hippius_types::kbs_vsock::split_query(&req.path);
    // Recognise the §21 KEK-release endpoint SPECIFICALLY (not the nonce
    // pre-flight, which also 200s) so only the actual key release fires a
    // milestone.
    let is_kbs_release = req_component == hippius_types::kbs_vsock::KBS_RELEASE_PATH;
    let is_volume_stamp_confirm =
        req_component == hippius_types::kbs_vsock::KBS_VOLUME_STAMP_CONFIRM_PATH;
    let (status, body) = match backend.post(&req.path, &req.body).await {
        Ok(pair) => pair,
        Err(()) => {
            // `L4`: seal `:19266` permanently on a sandbox CID even if
            // `/v1/kbs/volume-stamp/confirm` hits a KBS transport error, so no
            // residual 45s fallback window remains open (the guest fails closed
            // on `sandbox-*` confirm failure) — bound to the exact domain
            // incarnation captured before the await so a stale error never
            // seals a reallocated CID or a relaunched incarnation.
            if is_sandbox && is_volume_stamp_confirm {
                let _ = seal_sandbox_for_incarnation(
                    backends,
                    src_cid,
                    allocator,
                    sandbox_incarnation.as_ref(),
                    false,
                );
            }
            return KbsProxyOutcome::Refused("kbs-transport");
        }
    };
    let mut sandbox_release_current = true;
    if is_sandbox {
        if is_volume_stamp_confirm {
            let _ = seal_sandbox_for_incarnation(
                backends,
                src_cid,
                allocator,
                sandbox_incarnation.as_ref(),
                (200..300).contains(&status),
            );
        } else if is_kbs_release && (200..300).contains(&status) {
            sandbox_release_current = arm_sandbox_window_for_incarnation(
                backends,
                src_cid,
                allocator,
                sandbox_incarnation.as_ref(),
                Instant::now(),
            );
        }
    }
    // Display-only, fail-open, NON-blocking boot-progress side-channel:
    // a SUCCESSFUL KBS-release forward (`status=200` on the §21 release
    // path) means the KBS just released the LUKS KEK to this attested
    // guest. Fire a fire-and-forget `kek-released` milestone for the
    // guest's vm_id. Spawned detached so it can NEVER delay (or fail) the
    // release exchange — the guest's response is written below regardless.
    // Absent sink / vm_id ⇒ no-op.
    if is_kbs_release && status == 200 && (!is_sandbox || sandbox_release_current) {
        if let (Some(sink), Some(vm_id)) = (backends.progress.as_ref(), vm_id) {
            let sink = Arc::clone(sink);
            let vm_id = vm_id.to_string();
            tokio::spawn(async move {
                sink.report(
                    &vm_id,
                    hippius_types::vm_progress::VmProgressMilestone::KekReleased,
                )
                .await;
            });
        }
    }
    let resp = KbsProxyResponse {
        status,
        body: ByteBuf::from(body),
    };
    if let Err(class) = write_response(&mut stream, &resp, representation).await {
        return KbsProxyOutcome::Refused(class);
    }
    match custody_path {
        Some(path) => KbsProxyOutcome::CustodyForwarded { path, status },
        None => KbsProxyOutcome::Forwarded { status },
    }
}

/// Agent Core (palier 1) KBS routes the in-guest agent reaches over this
/// proxy: the attested-CSR challenge + sign, and the custody escrow. All
/// three are attested end to end by the KBS (SNP report bound to the
/// request in `REPORT_DATA`), so the relay adds no authority; it forwards
/// opaque bytes like the release exchange. Kept HERE rather than in
/// `hippius_types::kbs_vsock::ALLOWED_PATHS` on purpose: that crate is
/// linked into the measured guest binaries, and a byte change there moves
/// every tenant measurement. The agent is a separate guest binary with its
/// own client, so only the host side needs to know these paths. Each route
/// answers 404 on a KBS whose feature flag is off.
pub const AGENTCORE_PATHS: &[&str] = &[
    "/v1/kbs/attested-csr/challenge",
    "/v1/kbs/attested-csr",
    "/v1/kbs/custody/escrow",
];

/// `true` iff `path` (ignoring any `?query`) is an [`AGENTCORE_PATHS`] entry.
pub fn is_agentcore_path(path: &str) -> bool {
    let (component, _query) = split_query(path);
    AGENTCORE_PATHS.contains(&component)
}

/// The `'static` custody path component `path` names, if any — lets the
/// outcome carry it into the log line without echoing request bytes.
fn custody_path_component(path: &str) -> Option<&'static str> {
    if !is_custody_path(path) {
        return None;
    }
    let (component, _query) = split_query(path);
    CUSTODY_PATHS.iter().copied().find(|p| *p == component)
}

async fn write_response<S>(
    stream: &mut S,
    response: &KbsProxyResponse,
    representation: ProxyWireRepresentation,
) -> Result<(), &'static str>
where
    S: AsyncWrite + Unpin,
{
    let frame = encode_response(response, representation).map_err(|()| "encode")?;
    write_framed(stream, &frame).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Legacy Agent Core requests get an exact legacy refusal, never a forward
/// or a canonical response an old external client might misinterpret.
async fn refuse_legacy_agentcore<S>(stream: &mut S) -> KbsProxyOutcome
where
    S: AsyncWrite + Unpin,
{
    const CLASS: &str = "non-canonical-agentcore";
    let response = KbsProxyResponse {
        status: 400,
        body: ByteBuf::from(CLASS.as_bytes().to_vec()),
    };
    match write_response(stream, &response, ProxyWireRepresentation::Legacy).await {
        Ok(()) => KbsProxyOutcome::Refused(CLASS),
        Err(class) => KbsProxyOutcome::Refused(class),
    }
}

fn capture_sandbox_incarnation(
    backends: &ProxyBackends,
    vm_id: Option<&str>,
    src_cid: u32,
    allocator: Option<&CidAllocator>,
) -> Option<SandboxIncarnation> {
    if let Some(lc) = backends.lifecycle.as_deref() {
        let (live_vm, domain_uuid) = lc.sandbox_incarnation_for_cid(src_cid)?;
        if vm_id.is_some_and(|expected| expected != live_vm.as_str()) {
            return None;
        }
        return Some(SandboxIncarnation {
            vm_id: live_vm,
            domain_uuid: Some(domain_uuid),
        });
    }
    let owner_vm = allocator.and_then(|a| a.vm_id_for_cid(src_cid).ok().flatten())?;
    if vm_id.is_some_and(|expected| expected != owner_vm.as_str()) {
        return None;
    }
    Some(SandboxIncarnation {
        vm_id: owner_vm,
        domain_uuid: None,
    })
}

fn seal_sandbox_for_incarnation(
    backends: &ProxyBackends,
    src_cid: u32,
    allocator: Option<&CidAllocator>,
    incarnation: Option<&SandboxIncarnation>,
    note_up: bool,
) -> bool {
    let Some(inc) = incarnation else {
        return false;
    };
    if let (Some(lc), Some(domain)) = (backends.lifecycle.as_deref(), inc.domain_uuid.as_deref()) {
        return lc.seal_sandbox_kbs_for_incarnation(src_cid, &inc.vm_id, domain, note_up);
    }
    if backends.lifecycle.is_some() {
        return false;
    }
    let Some(alloc) = allocator else {
        return false;
    };
    if alloc.seal_sandbox_kbs_for_vm(src_cid, &inc.vm_id) {
        if note_up {
            if let Some(runs) = backends.guest_runs.as_deref() {
                runs.note_guest_up(&inc.vm_id);
            }
        }
        true
    } else {
        false
    }
}

fn arm_sandbox_window_for_incarnation(
    backends: &ProxyBackends,
    src_cid: u32,
    allocator: Option<&CidAllocator>,
    incarnation: Option<&SandboxIncarnation>,
    now: Instant,
) -> bool {
    let Some(inc) = incarnation else {
        return false;
    };
    if let (Some(lc), Some(domain)) = (backends.lifecycle.as_deref(), inc.domain_uuid.as_deref()) {
        return lc.arm_sandbox_kbs_window_for_incarnation(src_cid, &inc.vm_id, domain, now);
    }
    if backends.lifecycle.is_some() {
        return false;
    }
    let Some(alloc) = allocator else {
        return false;
    };
    alloc.note_sandbox_kbs_release_ok_for_vm(src_cid, &inc.vm_id, now)
}

async fn refuse_sandbox_kbs<S>(
    stream: &mut S,
    class: &'static str,
    representation: ProxyWireRepresentation,
) -> KbsProxyOutcome
where
    S: AsyncWrite + Unpin,
{
    refuse_with_status(stream, 403, class, representation).await
}

async fn refuse_with_status<S>(
    stream: &mut S,
    status: u16,
    class: &'static str,
    representation: ProxyWireRepresentation,
) -> KbsProxyOutcome
where
    S: AsyncWrite + Unpin,
{
    let response = KbsProxyResponse {
        status,
        body: ByteBuf::from(class.as_bytes().to_vec()),
    };
    let _ = write_response(stream, &response, representation).await;
    KbsProxyOutcome::Refused(class)
}

/// Answer a custody request from the agent itself with `status` and a
/// closed-vocabulary `class` body — nothing reaches the KBS.
async fn answer_locally<S>(
    stream: &mut S,
    path: &'static str,
    status: u16,
    class: &'static str,
    representation: ProxyWireRepresentation,
) -> KbsProxyOutcome
where
    S: AsyncWrite + Unpin,
{
    let resp = KbsProxyResponse {
        status,
        body: ByteBuf::from(class.as_bytes().to_vec()),
    };
    if let Err(class) = write_response(stream, &resp, representation).await {
        return KbsProxyOutcome::Refused(class);
    }
    KbsProxyOutcome::CustodyAnswered {
        path,
        status,
        class,
    }
}

/// Outcome of one proxied connection — a static classifier for the log
/// line (never echoes request bytes, §K).
#[derive(Debug, PartialEq, Eq)]
pub enum KbsProxyOutcome {
    /// Forwarded to the KBS; carries the KBS HTTP status.
    Forwarded { status: u16 },
    /// Dropped before/at forward; carries a static class.
    Refused(&'static str),
    /// A custody path forwarded to the KBS; carries the path and status.
    CustodyForwarded { path: &'static str, status: u16 },
    /// A custody path answered by the agent itself (relay off, or the VM
    /// over its rate) — never forwarded.
    CustodyAnswered {
        path: &'static str,
        status: u16,
        class: &'static str,
    },
}

async fn read_framed<R>(reader: &mut R, max: usize) -> Result<Vec<u8>, &'static str>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|_| "read-length")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max {
        return Err("length");
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|_| "read-body")?;
    Ok(body)
}

async fn write_framed<W>(writer: &mut W, body: &[u8]) -> Result<(), &'static str>
where
    W: AsyncWrite + Unpin,
{
    let len = u32::try_from(body.len()).map_err(|_| "oversize")?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|_| "write-length")?;
    writer.write_all(body).await.map_err(|_| "write-body")?;
    writer.flush().await.map_err(|_| "flush")?;
    Ok(())
}

fn log_proxy(cid: u32, outcome: &KbsProxyOutcome) {
    match outcome {
        KbsProxyOutcome::Forwarded { status } => {
            eprintln!("hippius-miner-agent: kbs-proxy: cid={cid} forwarded status={status}");
        }
        KbsProxyOutcome::Refused(class) => {
            eprintln!("hippius-miner-agent: kbs-proxy: cid={cid} refused {class}");
        }
        KbsProxyOutcome::CustodyForwarded { path, status } => {
            eprintln!(
                "hippius-miner-agent: kbs-proxy: cid={cid} custody path={path} \
                 forwarded status={status}"
            );
        }
        KbsProxyOutcome::CustodyAnswered {
            path,
            status,
            class,
        } => {
            eprintln!(
                "hippius-miner-agent: kbs-proxy: cid={cid} custody path={path} \
                 answered status={status} {class}"
            );
        }
    }
}

/// Bind the KBS-proxy vsock port and serve guest connections until
/// cancelled. Mirrors [`super::run_vsock_listener`] (concurrency cap,
/// CID gate, transient-accept backoff).
#[cfg(target_os = "linux")]
pub async fn run_kbs_proxy_listener(
    allocator: Arc<CidAllocator>,
    backends: Arc<ProxyBackends>,
    cancel: tokio_util::sync::CancellationToken,
) {
    use tokio::task::JoinSet;
    use tokio_vsock::{VsockAddr, VsockListener, VMADDR_CID_ANY};

    let addr = VsockAddr::new(VMADDR_CID_ANY, hippius_types::kbs_vsock::PORT);
    let listener = match VsockListener::bind(addr) {
        Ok(l) => l,
        Err(_) => {
            eprintln!("hippius-miner-agent: kbs-proxy: bind-error");
            return;
        }
    };
    eprintln!("hippius-miner-agent: kbs-proxy: up");

    let permits = Arc::new(tokio::sync::Semaphore::new(super::MAX_INFLIGHT_GUEST_CONNS));
    let per_cid = super::per_cid::PerCidLimiter::new(MAX_KBS_CONNS_PER_CID);
    let mut conns: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                eprintln!("hippius-miner-agent: kbs-proxy: shutdown");
                break;
            }
            accepted = listener.accept() => {
                let (stream, addr) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let src_cid = addr.cid();
                // Only a CID the agent assigned to a live tenant CVM.
                // Capture the resolved vm_id so a successful KBS release
                // can be attributed to it in the boot-progress side-channel.
                let vm_id = match allocator.owner_of(src_cid) {
                    Ok(crate::vsock::CidOwner::Verified(vm_id)) => Some(vm_id),
                    // Held on an unconfirmed re-adoption record: the guest
                    // behind it may not be that VM, so nothing is ATTRIBUTED
                    // to it — but the release is still forwarded. The KBS
                    // authorises on the SNP attestation + the L1 ticket, not
                    // on this CID, and the golden initramfs never retries a
                    // refused release: refusing here would brick a guest the
                    // agent restarted under mid-boot.
                    Ok(crate::vsock::CidOwner::Unverified(_)) => None,
                    _ => {
                        log_proxy(src_cid, &KbsProxyOutcome::Refused("unknown-cid"));
                        drop(stream);
                        continue;
                    }
                };
                // Enforce per-CID concurrency BEFORE acquiring a host-wide
                // permit so one guest CID cannot exhaust all 256 host permits.
                let Some(cid_permit) = per_cid.try_acquire(src_cid) else {
                    log_proxy(src_cid, &KbsProxyOutcome::Refused("per-cid-cap"));
                    drop(stream);
                    continue;
                };
                let permit = match Arc::clone(&permits).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        log_proxy(src_cid, &KbsProxyOutcome::Refused("at-capacity"));
                        drop(stream);
                        continue;
                    }
                };
                let accepted_incarnation = allocator
                    .is_sandbox_cid(src_cid)
                    .then(|| {
                        capture_sandbox_incarnation(
                            backends.as_ref(),
                            vm_id.as_ref().map(|v| v.as_str()),
                            src_cid,
                            Some(allocator.as_ref()),
                        )
                    })
                    .flatten();
                let backends = Arc::clone(&backends);
                let allocator_conn = Arc::clone(&allocator);
                conns.spawn(async move {
                    let _permit = permit;
                    let _cid_permit = cid_permit;
                    let outcome = handle_kbs_proxy_conn_with_incarnation(
                        stream,
                        backends.as_ref(),
                        vm_id.as_ref().map(|v| v.as_str()),
                        src_cid,
                        Some(allocator_conn.as_ref()),
                        KBS_READ_TIMEOUT,
                        accepted_incarnation,
                    )
                    .await;
                    log_proxy(src_cid, &outcome);
                });
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
        while conns.try_join_next().is_some() {}
    }
    conns.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A backend that records the `(path, body)` it was POSTed and returns
    /// a fixed `(status, body)`. The recorded path lets a test assert the
    /// `?vm_id=&generation=` query was forwarded verbatim (opacity: the
    /// proxy never parses it).
    struct StubBackend {
        status: u16,
        body: Vec<u8>,
        seen: Mutex<Option<(String, Vec<u8>)>>,
    }

    impl StubBackend {
        fn new(status: u16, body: Vec<u8>) -> Self {
            Self {
                status,
                body,
                seen: Mutex::new(None),
            }
        }
    }

    #[async_trait]
    impl KbsBackend for StubBackend {
        async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), ()> {
            assert!(is_allowed_path(path) || is_agentcore_path(path));
            *self.seen.lock().unwrap() = Some((path.to_string(), body.to_vec()));
            Ok((self.status, self.body.clone()))
        }
    }

    /// A backend that PANICS if called — proves a routing/gate decision
    /// fired BEFORE any forward (no SSRF, no mis-route).
    struct PanicBackend;
    #[async_trait]
    impl KbsBackend for PanicBackend {
        async fn post(&self, _p: &str, _b: &[u8]) -> Result<(u16, Vec<u8>), ()> {
            panic!("backend must not be called");
        }
    }

    /// `ProxyBackends` with `kbs` set and `vali` absent (no `[lifecycle]`).
    fn kbs_only(kbs: Arc<dyn KbsBackend>) -> ProxyBackends {
        ProxyBackends {
            kbs,
            vali: None,
            progress: None,
            custody: None,
            stopped_rate: Arc::new(StoppedAckRateLimiter::new()),
            guest_runs: None,
            lifecycle: None,
        }
    }

    /// `ProxyBackends` with BOTH backends wired.
    fn both(kbs: Arc<dyn KbsBackend>, vali: Arc<dyn KbsBackend>) -> ProxyBackends {
        ProxyBackends {
            kbs,
            vali: Some(vali),
            progress: None,
            custody: None,
            stopped_rate: Arc::new(StoppedAckRateLimiter::new()),
            guest_runs: None,
            lifecycle: None,
        }
    }

    /// `ProxyBackends` with a KBS backend + a recording progress sink —
    /// drives the boot-progress emit assertions.
    fn kbs_with_progress(
        kbs: Arc<dyn KbsBackend>,
        progress: Arc<dyn VmProgressSink>,
    ) -> ProxyBackends {
        ProxyBackends {
            kbs,
            vali: None,
            progress: Some(progress),
            custody: None,
            stopped_rate: Arc::new(StoppedAckRateLimiter::new()),
            guest_runs: None,
            lifecycle: None,
        }
    }

    fn framed_bytes(cbor: &[u8]) -> Vec<u8> {
        let mut wire = (cbor.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(cbor);
        wire
    }

    fn framed(req: &KbsProxyRequest) -> Vec<u8> {
        framed_bytes(&req.encode().unwrap())
    }

    /// Run one connection: write `req`, return `(outcome, response)`.
    /// No vm_id ⇒ the boot-progress side-channel is a no-op (the existing
    /// routing/gate tests don't exercise it).
    async fn exchange(
        req: &KbsProxyRequest,
        backends: ProxyBackends,
    ) -> (KbsProxyOutcome, Option<KbsProxyResponse>) {
        exchange_with_vm(req, backends, None).await
    }

    /// Like [`exchange`] but attributes the connection to `vm_id` — drives
    /// the boot-progress emit path.
    async fn exchange_with_vm(
        req: &KbsProxyRequest,
        backends: ProxyBackends,
        vm_id: Option<&str>,
    ) -> (KbsProxyOutcome, Option<KbsProxyResponse>) {
        exchange_wire_with_vm(framed(req), backends, vm_id).await
    }

    async fn exchange_wire_with_vm(
        wire: Vec<u8>,
        backends: ProxyBackends,
        vm_id: Option<&str>,
    ) -> (KbsProxyOutcome, Option<KbsProxyResponse>) {
        let (outcome, frame) = exchange_wire_raw_with_vm(wire, backends, vm_id).await;
        let response = frame.map(|body| KbsProxyResponse::decode(&body).unwrap());
        (outcome, response)
    }

    async fn exchange_wire_raw_with_vm(
        wire: Vec<u8>,
        backends: ProxyBackends,
        vm_id: Option<&str>,
    ) -> (KbsProxyOutcome, Option<Vec<u8>>) {
        let (mut client, server) = tokio::io::duplex(8192);
        let vm_id = vm_id.map(str::to_string);
        let srv = tokio::spawn(async move {
            handle_kbs_proxy_conn(server, &backends, vm_id.as_deref()).await
        });
        client.write_all(&wire).await.unwrap();
        client.shutdown().await.unwrap();
        let mut len_buf = [0u8; 4];
        let resp = match client.read_exact(&mut len_buf).await {
            Ok(_) => {
                let mut body = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                client.read_exact(&mut body).await.unwrap();
                Some(body)
            }
            // A refused connection writes no framed response (the server
            // returned before the write) — EOF here is expected.
            Err(_) => None,
        };
        (srv.await.unwrap(), resp)
    }

    #[tokio::test]
    async fn forwards_kbs_path_to_the_kbs_backend() {
        let kbs = Arc::new(StubBackend::new(200, vec![7u8; 48]));
        let req = KbsProxyRequest {
            path: "/v1/kbs/release".to_string(),
            body: ByteBuf::from(vec![1u8, 2, 3]),
        };
        let (outcome, resp) = exchange(&req, both(kbs.clone(), Arc::new(PanicBackend))).await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 200 });
        let resp = resp.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.into_vec(), vec![7u8; 48]);
        // The KBS backend saw the release path — NOT the vali (panic) one.
        assert_eq!(
            kbs.seen.lock().unwrap().as_ref().unwrap().0,
            "/v1/kbs/release"
        );
    }

    #[tokio::test]
    async fn refuses_forbidden_path_without_calling_either_backend() {
        let req = KbsProxyRequest {
            path: "/v1/admin/allowlist/reload".to_string(),
            body: ByteBuf::from(vec![]),
        };
        // Both backends panic if touched — the SSRF gate fires first.
        let (outcome, _) =
            exchange(&req, both(Arc::new(PanicBackend), Arc::new(PanicBackend))).await;
        assert_eq!(outcome, KbsProxyOutcome::Refused("path-forbidden"));
    }

    #[tokio::test]
    async fn mirrors_exact_legacy_nonce_response_for_an_old_guest() {
        let kbs = Arc::new(StubBackend::new(200, vec![7u8; 48]));
        let req = KbsProxyRequest {
            path: hippius_types::kbs_vsock::KBS_NONCE_PATH.to_string(),
            body: ByteBuf::from(Vec::new()),
        };
        let expected = KbsProxyResponse {
            status: 200,
            body: ByteBuf::from(vec![7u8; 48]),
        }
        .encode_legacy()
        .unwrap();
        let (outcome, frame) = exchange_wire_raw_with_vm(
            framed_bytes(&req.encode_legacy().unwrap()),
            both(kbs, Arc::new(PanicBackend)),
            None,
        )
        .await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 200 });
        let frame = frame.unwrap();
        assert_eq!(frame, expected);
        assert!(KbsProxyResponse::decode(&frame).is_err());
        assert_eq!(KbsProxyResponse::decode_legacy(&frame).unwrap().status, 200);
    }

    #[tokio::test]
    async fn accepts_exact_legacy_on_every_pre_existing_route_and_forwards_once() {
        use hippius_types::kbs_vsock::ALLOWED_PATHS;

        for path in ALLOWED_PATHS {
            let kbs = Arc::new(StubBackend::new(207, b"kbs-reply".to_vec()));
            let vali = Arc::new(StubBackend::new(202, b"vali-reply".to_vec()));
            let req = KbsProxyRequest {
                path: (*path).to_string(),
                body: ByteBuf::from(vec![1, 2, 3]),
            };
            let (outcome, frame) = exchange_wire_raw_with_vm(
                framed_bytes(&req.encode_legacy().unwrap()),
                with_custody(kbs.clone(), vali.clone()),
                Some("vm-legacy"),
            )
            .await;
            let lifecycle = is_lifecycle_path(path);
            let expected_status = if lifecycle { 202 } else { 207 };
            let expected_outcome = if is_custody_path(path) {
                KbsProxyOutcome::CustodyForwarded {
                    path,
                    status: expected_status,
                }
            } else {
                KbsProxyOutcome::Forwarded {
                    status: expected_status,
                }
            };
            assert_eq!(outcome, expected_outcome, "{path}");
            let response = KbsProxyResponse::decode_legacy(&frame.unwrap()).unwrap();
            assert_eq!(response.status, expected_status, "{path}");
            let seen = if lifecycle {
                assert!(kbs.seen.lock().unwrap().is_none(), "{path}");
                vali.seen.lock().unwrap().clone().unwrap()
            } else {
                assert!(vali.seen.lock().unwrap().is_none(), "{path}");
                kbs.seen.lock().unwrap().clone().unwrap()
            };
            assert_eq!(seen, ((*path).to_string(), vec![1, 2, 3]), "{path}");
        }
    }

    #[tokio::test]
    async fn refuses_every_legacy_agentcore_route_before_custody_or_backend() {
        for path in AGENTCORE_PATHS {
            let req = KbsProxyRequest {
                path: (*path).to_string(),
                body: ByteBuf::from(vec![0xa0]),
            };
            let (outcome, frame) = exchange_wire_raw_with_vm(
                framed_bytes(&req.encode_legacy().unwrap()),
                with_custody(Arc::new(PanicBackend), Arc::new(PanicBackend)),
                Some("vm-legacy"),
            )
            .await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::Refused("non-canonical-agentcore"),
                "{path}"
            );
            let frame = frame.unwrap();
            assert!(KbsProxyResponse::decode(&frame).is_err(), "{path}");
            let response = KbsProxyResponse::decode_legacy(&frame).unwrap();
            assert_eq!(response.status, 400, "{path}");
            assert_eq!(response.body.as_ref(), b"non-canonical-agentcore", "{path}");
        }
    }

    #[tokio::test]
    async fn mirrors_legacy_local_custody_refusal_without_a_backend_call() {
        let req = custody_req(hippius_types::kbs_vsock::KBS_CUSTODY_BIND_PATH);
        let (outcome, frame) = exchange_wire_raw_with_vm(
            framed_bytes(&req.encode_legacy().unwrap()),
            both(Arc::new(PanicBackend), Arc::new(PanicBackend)),
            Some("vm-legacy"),
        )
        .await;
        assert_eq!(
            outcome,
            KbsProxyOutcome::CustodyAnswered {
                path: hippius_types::kbs_vsock::KBS_CUSTODY_BIND_PATH,
                status: 503,
                class: retry_reason::DISABLED,
            }
        );
        let response = KbsProxyResponse::decode_legacy(&frame.unwrap()).unwrap();
        assert_eq!(response.status, 503);
        assert_eq!(response.body.as_ref(), b"custody-disabled");
    }

    #[tokio::test]
    async fn rejects_malformed_legacy_before_any_backend() {
        let req = KbsProxyRequest {
            path: hippius_types::kbs_vsock::KBS_NONCE_PATH.to_string(),
            body: ByteBuf::from(Vec::new()),
        };
        let mut malformed = req.encode_legacy().unwrap();
        malformed.push(0);
        let (outcome, resp) = exchange_wire_with_vm(
            framed_bytes(&malformed),
            both(Arc::new(PanicBackend), Arc::new(PanicBackend)),
            None,
        )
        .await;
        assert_eq!(outcome, KbsProxyOutcome::Refused("decode"));
        assert!(resp.is_none());
    }

    #[tokio::test]
    async fn forwards_every_agentcore_path_to_the_kbs_with_its_query() {
        for path in AGENTCORE_PATHS {
            let kbs = Arc::new(StubBackend::new(404, b"attested-csr-disabled".to_vec()));
            let full = format!("{path}?vm_id=vm-1");
            let req = KbsProxyRequest {
                path: full.clone(),
                body: ByteBuf::from(vec![0xa0]),
            };
            let (outcome, resp) = exchange(&req, both(kbs.clone(), Arc::new(PanicBackend))).await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::Forwarded { status: 404 },
                "{path}"
            );
            assert_eq!(resp.unwrap().status, 404);
            let seen = kbs.seen.lock().unwrap().clone().unwrap();
            assert_eq!(seen.0, full);
            assert_eq!(seen.1, vec![0xa0]);
        }
    }

    #[test]
    fn agentcore_paths_match_exactly() {
        for p in [
            "/v1/kbs/attested-csr/",
            "/v1/kbs/attested-csr/challenge/x",
            "/v1/kbs/attested-csrx",
            "/v1/kbs/custody/escrow/",
            "/V1/kbs/attested-csr",
        ] {
            assert!(!is_agentcore_path(p), "{p}");
        }
        assert!(is_agentcore_path("/v1/kbs/attested-csr?x=1"));
    }

    #[tokio::test]
    async fn never_relays_the_admin_custody_escrow_public_key_read() {
        // Admin-mTLS-only on the KBS; a guest must never reach it via vsock.
        for path in [
            "/v1/admin/agentcore/custody-escrow-public-key",
            "/v1/admin/agentcore/custody-escrow-public-key?x=1",
        ] {
            assert!(!is_allowed_path(path), "{path}");
            assert!(!is_agentcore_path(path), "{path}");
            let req = KbsProxyRequest {
                path: path.to_string(),
                body: ByteBuf::from(vec![]),
            };
            let (outcome, _) =
                exchange(&req, both(Arc::new(PanicBackend), Arc::new(PanicBackend))).await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::Refused("path-forbidden"),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn relays_a_403_denial_verbatim() {
        let kbs = Arc::new(StubBackend::new(403, vec![]));
        let req = KbsProxyRequest {
            path: "/v1/kbs/release".to_string(),
            body: ByteBuf::from(vec![9u8]),
        };
        let (outcome, resp) = exchange(&req, kbs_only(kbs)).await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 403 });
        assert_eq!(resp.unwrap().status, 403);
    }

    // ── §25 stopped-ack routing ─────────────────────────────────────

    #[tokio::test]
    async fn routes_the_stopped_ack_to_vali_with_the_query_and_body_verbatim() {
        // The KBS backend PANICS if touched — proves the lifecycle path
        // routes to vali, NOT the KBS. The opaque ack bytes + the
        // `?vm_id=&generation=` query must reach the vali backend exactly
        // (the relay never decodes or rewrites them — §5.6).
        let vali = Arc::new(StubBackend::new(202, vec![]));
        let ack_bytes = vec![0xABu8; 96];
        let req = KbsProxyRequest {
            path: "/v1/lifecycle/stopped?vm_id=mig-e2e-1&generation=3".to_string(),
            body: ByteBuf::from(ack_bytes.clone()),
        };
        let (outcome, resp) = exchange(&req, both(Arc::new(PanicBackend), vali.clone())).await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 202 });
        assert_eq!(resp.unwrap().status, 202);
        let seen = vali.seen.lock().unwrap();
        let (path, body) = seen.as_ref().unwrap();
        // The query rode through verbatim — vali keys (vm_id, generation).
        assert_eq!(path, "/v1/lifecycle/stopped?vm_id=mig-e2e-1&generation=3");
        // The OPAQUE ack body is byte-identical (no decode, no mutation).
        assert_eq!(body, &ack_bytes);
    }

    // ── boot-progress side-channel (kek-released) ───────────────────

    use super::super::vm_progress::VmProgressSink;
    use hippius_types::vm_progress::VmProgressMilestone;
    use std::sync::Mutex as StdMutex;

    /// A recording progress sink for the emit assertions.
    struct SpySink {
        seen: StdMutex<Vec<(String, VmProgressMilestone)>>,
    }
    impl SpySink {
        fn new() -> Self {
            Self {
                seen: StdMutex::new(Vec::new()),
            }
        }
        fn seen(&self) -> Vec<(String, VmProgressMilestone)> {
            self.seen.lock().unwrap().clone()
        }
    }
    #[async_trait]
    impl VmProgressSink for SpySink {
        async fn report(&self, vm_id: &str, milestone: VmProgressMilestone) {
            self.seen
                .lock()
                .unwrap()
                .push((vm_id.to_string(), milestone));
        }
    }

    /// Give the detached fire-and-forget emit task a moment to run.
    async fn settle() {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    #[tokio::test]
    async fn a_successful_kbs_release_emits_kek_released_for_the_vm() {
        let kbs = Arc::new(StubBackend::new(200, vec![7u8; 48]));
        let sink = Arc::new(SpySink::new());
        let req = KbsProxyRequest {
            path: "/v1/kbs/release".to_string(),
            body: ByteBuf::from(vec![1u8, 2, 3]),
        };
        let (outcome, _resp) = exchange_with_vm(
            &req,
            kbs_with_progress(kbs, sink.clone()),
            Some("vm-boot-1"),
        )
        .await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 200 });
        settle().await;
        let seen = sink.seen();
        assert_eq!(seen.len(), 1, "one kek-released report for the release");
        assert_eq!(seen[0].0, "vm-boot-1");
        assert_eq!(seen[0].1, VmProgressMilestone::KekReleased);
    }

    #[tokio::test]
    async fn a_403_kbs_denial_emits_no_progress() {
        // A denial is NOT a release — the guest never got the KEK, so no
        // `kek-released` milestone fires.
        let kbs = Arc::new(StubBackend::new(403, vec![]));
        let sink = Arc::new(SpySink::new());
        let req = KbsProxyRequest {
            path: "/v1/kbs/release".to_string(),
            body: ByteBuf::from(vec![9u8]),
        };
        let (outcome, _) =
            exchange_with_vm(&req, kbs_with_progress(kbs, sink.clone()), Some("vm-x")).await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 403 });
        settle().await;
        assert!(sink.seen().is_empty(), "a denial must not emit progress");
    }

    #[tokio::test]
    async fn a_kbs_nonce_fetch_emits_no_progress() {
        // Only the RELEASE 200 is the kek-released signal; the nonce
        // pre-flight (also a 200 to the KBS) must NOT emit.
        let kbs = Arc::new(StubBackend::new(200, vec![0u8; 32]));
        let sink = Arc::new(SpySink::new());
        let req = KbsProxyRequest {
            path: "/v1/kbs/nonce".to_string(),
            body: ByteBuf::from(vec![1u8]),
        };
        let (outcome, _) =
            exchange_with_vm(&req, kbs_with_progress(kbs, sink.clone()), Some("vm-n")).await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 200 });
        settle().await;
        // The nonce path is not the release path — but note both are
        // non-lifecycle KBS paths. We only want the RELEASE to emit.
        assert!(
            sink.seen().is_empty(),
            "the nonce pre-flight must not emit kek-released"
        );
    }

    #[tokio::test]
    async fn a_stopped_ack_forward_emits_no_progress() {
        // The lifecycle stopped-ack path (routed to vali) is not a KEK
        // release — it must never emit a boot-progress milestone even on
        // a 2xx.
        let vali = Arc::new(StubBackend::new(202, vec![]));
        let sink = Arc::new(SpySink::new());
        let req = KbsProxyRequest {
            path: "/v1/lifecycle/stopped?vm_id=x&generation=1".to_string(),
            body: ByteBuf::from(vec![1u8]),
        };
        let backends = ProxyBackends {
            kbs: Arc::new(PanicBackend),
            vali: Some(vali),
            progress: Some(sink.clone()),
            custody: None,
            stopped_rate: Arc::new(StoppedAckRateLimiter::new()),
            guest_runs: None,
            lifecycle: None,
        };
        let (outcome, _) = exchange_with_vm(&req, backends, Some("vm-eol")).await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 202 });
        settle().await;
        assert!(
            sink.seen().is_empty(),
            "a stopped-ack must not emit boot progress"
        );
    }

    #[tokio::test]
    async fn stopped_ack_is_refused_when_no_vali_backend_is_configured() {
        // No `[lifecycle]` config ⇒ `vali: None`. The path is allow-listed
        // but cannot route — refused (fail-closed), NEVER mis-routed to the
        // KBS (which panics if touched).
        let req = KbsProxyRequest {
            path: "/v1/lifecycle/stopped?vm_id=x&generation=1".to_string(),
            body: ByteBuf::from(vec![1u8]),
        };
        let (outcome, _) = exchange(&req, kbs_only(Arc::new(PanicBackend))).await;
        assert_eq!(outcome, KbsProxyOutcome::Refused("no-vali-backend"));
    }

    // --- custody-lease paths ---

    fn custody_req(path: &str) -> KbsProxyRequest {
        KbsProxyRequest {
            path: path.to_string(),
            body: ByteBuf::from(vec![0xa1u8, 0x01, 0x02]),
        }
    }

    fn with_custody(kbs: Arc<dyn KbsBackend>, vali: Arc<dyn KbsBackend>) -> ProxyBackends {
        ProxyBackends {
            kbs,
            vali: Some(vali),
            progress: None,
            custody: Some(Arc::new(CustodyRelayGate::new())),
            stopped_rate: Arc::new(StoppedAckRateLimiter::new()),
            guest_runs: None,
            lifecycle: None,
        }
    }

    #[tokio::test]
    async fn custody_paths_are_answered_locally_503_when_the_relay_is_off() {
        for path in CUSTODY_PATHS {
            // Relay off (`custody: None`): NEITHER backend may be touched,
            // and the guest gets a definite 503, not a hang-up.
            let (outcome, resp) = exchange_with_vm(
                &custody_req(path),
                both(Arc::new(PanicBackend), Arc::new(PanicBackend)),
                Some("vm-c"),
            )
            .await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::CustodyAnswered {
                    path,
                    status: 503,
                    class: retry_reason::DISABLED,
                }
            );
            let resp = resp.unwrap();
            assert_eq!(resp.status, 503);
            assert_eq!(resp.body.into_vec(), b"custody-disabled".to_vec());
        }
    }

    #[tokio::test]
    async fn non_custody_paths_are_unaffected_by_the_custody_switch() {
        // Same release request, relay off vs on: identical forward.
        for backends in [
            |kbs| both(kbs, Arc::new(PanicBackend)),
            |kbs| with_custody(kbs, Arc::new(PanicBackend)),
        ] {
            let kbs = Arc::new(StubBackend::new(200, vec![7u8; 4]));
            let (outcome, resp) = exchange_with_vm(
                &custody_req("/v1/kbs/release"),
                backends(kbs.clone()),
                Some("vm-c"),
            )
            .await;
            assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 200 });
            assert_eq!(resp.unwrap().body.into_vec(), vec![7u8; 4]);
            assert_eq!(
                kbs.seen.lock().unwrap().as_ref().unwrap().0,
                "/v1/kbs/release"
            );
        }
    }

    #[tokio::test]
    async fn custody_paths_are_forwarded_to_the_kbs_verbatim_when_the_relay_is_on() {
        for path in CUSTODY_PATHS {
            let kbs = Arc::new(StubBackend::new(200, vec![9u8; 8]));
            let req = custody_req(path);
            let (outcome, resp) = exchange_with_vm(
                &req,
                with_custody(kbs.clone(), Arc::new(PanicBackend)),
                Some("vm-c"),
            )
            .await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::CustodyForwarded { path, status: 200 }
            );
            let resp = resp.unwrap();
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body.into_vec(), vec![9u8; 8]);
            // KBS (not vali), same path, opaque body.
            let seen = kbs.seen.lock().unwrap().clone().unwrap();
            assert_eq!(seen.0, *path);
            assert_eq!(seen.1, req.body.to_vec());
        }
    }

    #[tokio::test]
    async fn an_unattributed_custody_request_is_answered_503_without_a_forward() {
        // A CID held on an unconfirmed re-adoption record reaches the proxy
        // with no vm_id. Custody is per-VM state: it must neither be
        // forwarded nor charged to a shared bucket — a definite, retryable
        // local 503.
        for path in CUSTODY_PATHS {
            let (outcome, resp) = exchange_with_vm(
                &custody_req(path),
                with_custody(Arc::new(PanicBackend), Arc::new(PanicBackend)),
                None,
            )
            .await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::CustodyAnswered {
                    path,
                    status: 503,
                    class: retry_reason::UNAVAILABLE,
                }
            );
            assert_eq!(resp.unwrap().status, 503);
        }
    }

    #[tokio::test]
    async fn a_vm_over_its_custody_rate_is_answered_429_without_a_forward() {
        let gate = Arc::new(CustodyRelayGate::new());
        let now = Instant::now();
        for _ in 0..CUSTODY_BURST {
            assert!(gate.try_acquire("vm-c", now));
        }
        let backends = ProxyBackends {
            kbs: Arc::new(PanicBackend),
            vali: None,
            progress: None,
            custody: Some(gate),
            stopped_rate: Arc::new(StoppedAckRateLimiter::new()),
            guest_runs: None,
            lifecycle: None,
        };
        let (outcome, resp) = exchange_with_vm(
            &custody_req(hippius_types::kbs_vsock::KBS_CUSTODY_RENEW_PATH),
            backends,
            Some("vm-c"),
        )
        .await;
        assert_eq!(
            outcome,
            KbsProxyOutcome::CustodyAnswered {
                path: hippius_types::kbs_vsock::KBS_CUSTODY_RENEW_PATH,
                status: 429,
                class: "rate-limited",
            }
        );
        assert_eq!(resp.unwrap().status, 429);
    }

    #[test]
    fn custody_buckets_are_per_vm_and_refill_one_token_per_interval() {
        let gate = CustodyRelayGate::new();
        let t0 = Instant::now();
        for _ in 0..CUSTODY_BURST {
            assert!(gate.try_acquire("vm-a", t0));
        }
        assert!(!gate.try_acquire("vm-a", t0), "burst exhausted");
        // Another VM is untouched by vm-a's exhaustion.
        assert!(gate.try_acquire("vm-b", t0));
        // Just under one interval: still empty.
        assert!(!gate.try_acquire("vm-a", t0 + CUSTODY_REFILL_EVERY - Duration::from_millis(1)));
        // One interval: exactly one token back, not more.
        let t1 = t0 + CUSTODY_REFILL_EVERY;
        assert!(gate.try_acquire("vm-a", t1));
        assert!(!gate.try_acquire("vm-a", t1));
        // A long idle refills to the burst, never beyond it.
        let t2 = t1 + CUSTODY_REFILL_EVERY * 1000;
        for _ in 0..CUSTODY_BURST {
            assert!(gate.try_acquire("vm-a", t2));
        }
        assert!(!gate.try_acquire("vm-a", t2));
    }

    #[test]
    fn custody_tracking_is_bounded_and_evicts_only_refilled_buckets() {
        let gate = CustodyRelayGate::new();
        let t0 = Instant::now();
        for i in 0..CUSTODY_MAX_TRACKED_VMS {
            assert!(gate.try_acquire(&format!("vm-{i}"), t0));
        }
        assert_eq!(gate.tracked(), CUSTODY_MAX_TRACKED_VMS);
        // Every tracked bucket is still draining: a newcomer is refused
        // rather than evicting a live bucket, and the map does not grow.
        assert!(!gate.try_acquire("vm-new", t0));
        assert_eq!(gate.tracked(), CUSTODY_MAX_TRACKED_VMS);
        // Each tracked VM spent ONE token, so one refill interval makes
        // every bucket full again — indistinguishable from a fresh one —
        // and they are all dropped for the newcomer. Not a moment before.
        let almost = t0 + CUSTODY_REFILL_EVERY - Duration::from_millis(1);
        assert!(!gate.try_acquire("vm-new", almost));
        let later = t0 + CUSTODY_REFILL_EVERY;
        assert!(gate.try_acquire("vm-new", later));
        assert_eq!(gate.tracked(), 1);
    }

    // --- sandbox CID lockdown (MED-2) ---

    async fn exchange_for_cid(
        req: &KbsProxyRequest,
        backends: ProxyBackends,
        vm_id: Option<&str>,
        src_cid: u32,
        allocator: &CidAllocator,
    ) -> (KbsProxyOutcome, Option<KbsProxyResponse>) {
        let wire = framed(req);
        let (mut client, server) = tokio::io::duplex(8192);
        let vm_id = vm_id.map(str::to_string);
        let outcome_fut = async {
            handle_kbs_proxy_conn_for_cid(
                server,
                &backends,
                vm_id.as_deref(),
                src_cid,
                Some(allocator),
            )
            .await
        };
        let client_fut = async {
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
            let mut len_buf = [0u8; 4];
            match client.read_exact(&mut len_buf).await {
                Ok(_) => {
                    let mut body = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                    client.read_exact(&mut body).await.unwrap();
                    Some(KbsProxyResponse::decode(&body).unwrap())
                }
                Err(_) => None,
            }
        };
        tokio::join!(outcome_fut, client_fut)
    }

    #[tokio::test]
    async fn sandbox_cid_blocks_custody_keepalive_and_agentcore_paths() {
        let alloc = CidAllocator::new();
        let vm = crate::lifecycle::VmId::new("sbx-kbs-1").unwrap();
        let cid = alloc.allocate_for(&vm, true).unwrap();

        let forbidden = CUSTODY_PATHS
            .iter()
            .copied()
            .chain(AGENTCORE_PATHS.iter().copied())
            .chain(std::iter::once(
                hippius_types::kbs_vsock::KBS_KEEPALIVE_PATH,
            ));
        for path in forbidden {
            let req = KbsProxyRequest {
                path: path.to_string(),
                body: ByteBuf::from(vec![0xa0u8]),
            };
            let (outcome, resp) = exchange_for_cid(
                &req,
                with_custody(Arc::new(PanicBackend), Arc::new(PanicBackend)),
                Some("sbx-kbs-1"),
                cid,
                &alloc,
            )
            .await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::Refused("sandbox-path-forbidden"),
                "{path}"
            );
            assert_eq!(resp.unwrap().status, 403, "{path}");
        }
    }

    #[tokio::test]
    async fn sandbox_cid_seals_kbs_after_volume_stamp_confirm_but_keeps_stopped_ack() {
        let alloc = CidAllocator::new();
        let vm = crate::lifecycle::VmId::new("sbx-kbs-2").unwrap();
        let cid = alloc.allocate_for(&vm, true).unwrap();
        assert!(alloc.mark_verified(&vm, cid).unwrap());

        for path in [
            "/v1/kbs/nonce",
            "/v1/kbs/release",
            "/v1/kbs/volume-stamp/confirm",
        ] {
            let req = KbsProxyRequest {
                path: path.to_string(),
                body: ByteBuf::from(vec![1u8]),
            };
            let (outcome, resp) = exchange_for_cid(
                &req,
                both(
                    Arc::new(StubBackend::new(200, vec![0xAA])),
                    Arc::new(PanicBackend),
                ),
                Some("sbx-kbs-2"),
                cid,
                &alloc,
            )
            .await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::Forwarded { status: 200 },
                "{path}"
            );
            assert_eq!(resp.unwrap().status, 200, "{path}");
        }

        // Immediately sealed after volume-stamp/confirm: no backend touched.
        for path in [
            "/v1/kbs/nonce",
            "/v1/kbs/release",
            "/v1/kbs/volume-stamp/confirm",
        ] {
            let req = KbsProxyRequest {
                path: path.to_string(),
                body: ByteBuf::from(vec![1u8]),
            };
            let (outcome, resp) = exchange_for_cid(
                &req,
                both(Arc::new(PanicBackend), Arc::new(PanicBackend)),
                Some("sbx-kbs-2"),
                cid,
                &alloc,
            )
            .await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::Refused("sandbox-kbs-sealed"),
                "{path}"
            );
            assert_eq!(resp.unwrap().status, 403, "{path}");
        }

        // §24 clean poweroff SignedStoppedAck still routes to vali.
        let stopped = KbsProxyRequest {
            path: "/v1/lifecycle/stopped?vm_id=sbx-kbs-2&generation=1".to_string(),
            body: ByteBuf::from(vec![0xBB; 32]),
        };
        let (outcome, resp) = exchange_for_cid(
            &stopped,
            both(
                Arc::new(PanicBackend),
                Arc::new(StubBackend::new(202, vec![])),
            ),
            Some("sbx-kbs-2"),
            cid,
            &alloc,
        )
        .await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 202 });
        assert_eq!(resp.unwrap().status, 202);
    }

    #[tokio::test]
    async fn readopted_sandbox_cid_starts_with_kbs_sealed() {
        let alloc = CidAllocator::new();
        let vm = crate::lifecycle::VmId::new("sbx-adopted").unwrap();
        alloc.reserve_adopted(&vm, 77, false, true, false).unwrap();
        let req = KbsProxyRequest {
            path: "/v1/kbs/release".to_string(),
            body: ByteBuf::from(vec![1u8]),
        };
        let (outcome, resp) = exchange_for_cid(
            &req,
            both(Arc::new(PanicBackend), Arc::new(PanicBackend)),
            None,
            77,
            &alloc,
        )
        .await;
        assert_eq!(outcome, KbsProxyOutcome::Refused("sandbox-kbs-sealed"));
        assert_eq!(resp.unwrap().status, 403);
    }

    #[tokio::test]
    async fn sandbox_volume_stamp_confirm_seals_kbs_even_on_transport_error() {
        struct TransportErrBackend;
        #[async_trait]
        impl KbsBackend for TransportErrBackend {
            async fn post(&self, _p: &str, _b: &[u8]) -> Result<(u16, Vec<u8>), ()> {
                Err(())
            }
        }

        let alloc = CidAllocator::new();
        let vm = crate::lifecycle::VmId::new("sbx-kbs-terr").unwrap();
        let cid = alloc.allocate_for(&vm, true).unwrap();
        assert!(alloc.mark_verified(&vm, cid).unwrap());

        // 1. `/v1/kbs/release` succeeds (normally arms 45s fallback window).
        let rel = KbsProxyRequest {
            path: "/v1/kbs/release".to_string(),
            body: ByteBuf::from(vec![1u8]),
        };
        let (rel_out, _) = exchange_for_cid(
            &rel,
            both(
                Arc::new(StubBackend::new(200, vec![0xAA])),
                Arc::new(PanicBackend),
            ),
            Some("sbx-kbs-terr"),
            cid,
            &alloc,
        )
        .await;
        assert_eq!(rel_out, KbsProxyOutcome::Forwarded { status: 200 });
        assert!(alloc.sandbox_kbs_allowed(cid, Instant::now()));

        // 2. `/v1/kbs/volume-stamp/confirm` hits a KBS transport error (`Err(())`).
        let confirm = KbsProxyRequest {
            path: "/v1/kbs/volume-stamp/confirm".to_string(),
            body: ByteBuf::from(vec![1u8]),
        };
        let (conf_out, conf_resp) = exchange_for_cid(
            &confirm,
            both(Arc::new(TransportErrBackend), Arc::new(PanicBackend)),
            Some("sbx-kbs-terr"),
            cid,
            &alloc,
        )
        .await;
        assert_eq!(conf_out, KbsProxyOutcome::Refused("kbs-transport"));
        assert!(conf_resp.is_none());

        // 3. `:19266` is IMMEDIATELY sealed (`sandbox-kbs-sealed`, zero 45s window).
        assert!(!alloc.sandbox_kbs_allowed(cid, Instant::now()));
        for path in [
            "/v1/kbs/nonce",
            "/v1/kbs/release",
            "/v1/kbs/volume-stamp/confirm",
        ] {
            let req = KbsProxyRequest {
                path: path.to_string(),
                body: ByteBuf::from(vec![1u8]),
            };
            let (outcome, resp) = exchange_for_cid(
                &req,
                both(Arc::new(PanicBackend), Arc::new(PanicBackend)),
                Some("sbx-kbs-terr"),
                cid,
                &alloc,
            )
            .await;
            assert_eq!(
                outcome,
                KbsProxyOutcome::Refused("sandbox-kbs-sealed"),
                "{path}"
            );
            assert_eq!(resp.unwrap().status, 403, "{path}");
        }
    }

    #[tokio::test]
    async fn silent_connection_is_dropped_after_read_timeout() {
        let (_client, server) = tokio::io::duplex(4096);
        let backends = both(Arc::new(PanicBackend), Arc::new(PanicBackend));
        let outcome = handle_kbs_proxy_conn_with_timeout(
            server,
            &backends,
            Some("vm-silent"),
            7,
            None,
            Duration::from_millis(25),
        )
        .await;
        assert_eq!(outcome, KbsProxyOutcome::Refused("read-timeout"));
    }

    #[test]
    fn per_cid_limiter_caps_kbs_concurrency_before_host_semaphore() {
        let per_cid = super::super::per_cid::PerCidLimiter::new(MAX_KBS_CONNS_PER_CID);
        let global = Arc::new(tokio::sync::Semaphore::new(
            super::super::MAX_INFLIGHT_GUEST_CONNS,
        ));

        let mut held = Vec::new();
        for _ in 0..MAX_KBS_CONNS_PER_CID {
            let cid_p = per_cid.try_acquire(11).expect("within per-CID cap");
            let glob_p = Arc::clone(&global).try_acquire_owned().unwrap();
            held.push((cid_p, glob_p));
        }
        // Fifth connection from CID 11 is refused BEFORE touching the global semaphore.
        assert!(per_cid.try_acquire(11).is_none());
        assert_eq!(
            global.available_permits(),
            super::super::MAX_INFLIGHT_GUEST_CONNS - MAX_KBS_CONNS_PER_CID
        );
        // Neighbour CID 12 is completely unaffected.
        assert!(per_cid.try_acquire(12).is_some());
    }

    #[tokio::test]
    async fn stopped_ack_is_rate_limited_per_src_cid() {
        let alloc = CidAllocator::new();
        let vm_a = crate::lifecycle::VmId::new("sbx-rate-a").unwrap();
        let vm_b = crate::lifecycle::VmId::new("sbx-rate-b").unwrap();
        let cid_a = alloc.allocate_for(&vm_a, true).unwrap();
        let cid_b = alloc.allocate_for(&vm_b, true).unwrap();
        assert!(alloc.mark_verified(&vm_a, cid_a).unwrap());
        assert!(alloc.mark_verified(&vm_b, cid_b).unwrap());

        let limiter = Arc::new(StoppedAckRateLimiter::new());
        let stopped = KbsProxyRequest {
            path: "/v1/lifecycle/stopped?vm_id=sbx-rate-a&generation=1".to_string(),
            body: ByteBuf::from(vec![0xBB; 32]),
        };

        for _ in 0..STOPPED_ACK_MAX_PER_WINDOW {
            let mut b = both(
                Arc::new(PanicBackend),
                Arc::new(StubBackend::new(202, vec![])),
            );
            b.stopped_rate = Arc::clone(&limiter);
            let (outcome, resp) =
                exchange_for_cid(&stopped, b, Some("sbx-rate-a"), cid_a, &alloc).await;
            assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 202 });
            assert_eq!(resp.unwrap().status, 202);
        }

        // Next request from cid_a within the 60s window is refused 429 locally (vali untouched).
        let mut b_over = both(Arc::new(PanicBackend), Arc::new(PanicBackend));
        b_over.stopped_rate = Arc::clone(&limiter);
        let (outcome, resp) =
            exchange_for_cid(&stopped, b_over, Some("sbx-rate-a"), cid_a, &alloc).await;
        assert_eq!(outcome, KbsProxyOutcome::Refused("stopped-rate-limited"));
        assert_eq!(resp.unwrap().status, 429);

        // Neighbour cid_b still forwards normally.
        let mut b_neighbour = both(
            Arc::new(PanicBackend),
            Arc::new(StubBackend::new(202, vec![])),
        );
        b_neighbour.stopped_rate = Arc::clone(&limiter);
        let (outcome_b, resp_b) =
            exchange_for_cid(&stopped, b_neighbour, Some("sbx-rate-b"), cid_b, &alloc).await;
        assert_eq!(outcome_b, KbsProxyOutcome::Forwarded { status: 202 });
        assert_eq!(resp_b.unwrap().status, 202);
    }

    #[test]
    fn stopped_ack_rate_limiter_expires_window_and_bounds_tracking() {
        let gate = StoppedAckRateLimiter::with_limit(4, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..4 {
            assert!(gate.try_acquire(9, t0));
        }
        assert!(!gate.try_acquire(9, t0 + Duration::from_secs(59)));
        assert!(gate.try_acquire(9, t0 + Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn sandbox_volume_stamp_confirm_records_note_guest_up() {
        use crate::lifecycle::power_policy::{self, GuestRuns, PoweroffVerdict, ShutdownCause};
        use crate::orders::OnGuestPoweroff;

        let alloc = CidAllocator::new();
        let vm = crate::lifecycle::VmId::new("sbx-up-1").unwrap();
        let cid = alloc.allocate_for(&vm, true).unwrap();
        assert!(alloc.mark_verified(&vm, cid).unwrap());

        let runs = Arc::new(GuestRuns::new());
        runs.begin_run(&vm, 1_000);

        let mut backends = both(
            Arc::new(StubBackend::new(200, vec![])),
            Arc::new(PanicBackend),
        );
        backends.guest_runs = Some(Arc::clone(&runs));

        let confirm = KbsProxyRequest {
            path: "/v1/kbs/volume-stamp/confirm".to_string(),
            body: ByteBuf::from(vec![1u8]),
        };
        let (outcome, _) =
            exchange_for_cid(&confirm, backends, Some("sbx-up-1"), cid, &alloc).await;
        assert_eq!(outcome, KbsProxyOutcome::Forwarded { status: 200 });

        runs.note_shutdown(&vm, ShutdownCause::GuestPoweroff, Some(2_000));
        let evidence = runs.take(&vm);
        assert!(evidence.guest_up, "volume-stamp/confirm must mark guest_up");
        assert_eq!(
            power_policy::decide(OnGuestPoweroff::Stop, evidence),
            PoweroffVerdict::StayStopped
        );
    }

    #[tokio::test]
    async fn delayed_kbs_release_or_confirm_never_arms_seals_or_marks_up_reallocated_or_relaunched_sandbox(
    ) {
        use crate::lifecycle::power_policy::ShutdownCause;
        use crate::lifecycle::{CvmLifecycle, HostResources, MockLaunchDigest, MockLibvirtDriver};
        use crate::orders::{LaunchOrder, NetSpec};
        use std::path::PathBuf;
        use tokio::sync::Notify;

        struct GatedKbs {
            entered: Notify,
            release: Notify,
            outcome: Result<(u16, Vec<u8>), ()>,
        }

        impl GatedKbs {
            fn new(outcome: Result<(u16, Vec<u8>), ()>) -> Arc<Self> {
                Arc::new(Self {
                    entered: Notify::new(),
                    release: Notify::new(),
                    outcome,
                })
            }
        }

        #[async_trait]
        impl KbsBackend for GatedKbs {
            async fn post(&self, _path: &str, _body: &[u8]) -> Result<(u16, Vec<u8>), ()> {
                self.entered.notify_waiters();
                self.release.notified().await;
                self.outcome.clone()
            }
        }

        fn cose_ticket() -> Vec<u8> {
            use ciborium::value::Value;
            use coset::{iana, CborSerializable, CoseSign1Builder, HeaderBuilder};
            let payload = Value::Map(vec![
                (Value::Text("v".into()), Value::Integer(2.into())),
                (Value::Text("flavor".into()), Value::Text("medium".into())),
            ]);
            let mut buf = Vec::new();
            ciborium::ser::into_writer(&payload, &mut buf).unwrap();
            CoseSign1Builder::new()
                .protected(
                    HeaderBuilder::new()
                        .algorithm(iana::Algorithm::EdDSA)
                        .build(),
                )
                .payload(buf)
                .create_signature(b"", |_| vec![0u8; 64])
                .build()
                .to_vec()
                .unwrap()
        }

        fn sandbox_order(vm: &str) -> LaunchOrder {
            LaunchOrder {
                vm_id: crate::lifecycle::VmId::new(vm).unwrap(),
                ovmf_path: PathBuf::from("/var/lib/hippius-miner/ovmf.fd"),
                kernel_path: PathBuf::from("/var/lib/hippius-miner/vmlinuz"),
                initrd_path: PathBuf::from("/var/lib/hippius-miner/initrd"),
                cmdline: "console=hvc0 quiet".into(),
                luks_disk_path: PathBuf::from(format!("/var/lib/hippius-miner/{vm}.img")),
                luks_disk_size_gb: 10,
                data_disk_size_gb: 0,
                rootfs_data_path: PathBuf::from("/var/lib/hippius-miner/rootfs.img"),
                rootfs_hash_path: PathBuf::from("/var/lib/hippius-miner/rootfs.verity"),
                cpu_count: 2,
                memory_mb: 2048,
                cose_ticket: ByteBuf::from(cose_ticket()),
                require_existing_disks: false,
                guardian_ep: None,
                net: Some(NetSpec {
                    cap_mbps: None,
                    isolate: true,
                    sandbox_bridge: true,
                }),
                on_guest_poweroff: None,
                os_pool: None,
                extra_disks: Vec::new(),
            }
        }

        crate::snp_config::install_for_tests(crate::snp_config::SnpCpuConfig {
            cbitpos: 51,
            reduced_phys_bits: 1,
        });
        let tmp = tempfile::tempdir().unwrap();
        let lc = Arc::new(
            CvmLifecycle::new_with_poll(
                Arc::new(MockLibvirtDriver::new()),
                Arc::new(MockLaunchDigest::fixed([4u8; 48])),
                HostResources {
                    total_cpus: 64,
                    total_memory_mb: 1 << 20,
                    total_disk_gb: 0,
                },
                Duration::from_millis(1),
                5,
            )
            .skip_state_disk_provision_for_tests()
            .with_state_disk_root(tmp.path().to_path_buf()),
        );

        let make_backends = |kbs: Arc<dyn KbsBackend>, lc: &Arc<CvmLifecycle>| ProxyBackends {
            kbs,
            vali: None,
            progress: None,
            custody: None,
            stopped_rate: Arc::new(StoppedAckRateLimiter::new()),
            guest_runs: Some(lc.guest_runs()),
            lifecycle: Some(Arc::clone(lc)),
        };

        // -----------------------------------------------------------------
        // Case 1: Sandbox A tears down and Sandbox B reallocates the same CID
        // while A's `/v1/kbs/release` (200), `/v1/kbs/volume-stamp/confirm`
        // (200), and `/v1/kbs/volume-stamp/confirm` (transport Err) are in flight.
        // -----------------------------------------------------------------
        let vm_a = lc.launch(sandbox_order("sbx-kbs-race-a")).await.unwrap();
        let cid = lc
            .cid_allocator()
            .cid_for_vm(&vm_a)
            .unwrap()
            .expect("Sandbox A allocated a CID");
        lc.guest_runs().begin_run(&vm_a, 1_000);

        let gated_rel_a = GatedKbs::new(Ok((200, vec![0xAA])));
        let gated_conf_ok_a = GatedKbs::new(Ok((200, vec![])));
        let gated_conf_err_a = GatedKbs::new(Err(()));

        let rel_entered = gated_rel_a.entered.notified();
        let conf_ok_entered = gated_conf_ok_a.entered.notified();
        let conf_err_entered = gated_conf_err_a.entered.notified();

        let alloc = lc.cid_allocator();
        let b_rel = make_backends(gated_rel_a.clone(), &lc);
        let alloc_rel = Arc::clone(&alloc);
        let inflight_rel = tokio::spawn(async move {
            let req = KbsProxyRequest {
                path: "/v1/kbs/release".into(),
                body: ByteBuf::from(vec![1u8]),
            };
            exchange_for_cid(&req, b_rel, Some("sbx-kbs-race-a"), cid, &alloc_rel).await
        });

        let b_conf_ok = make_backends(gated_conf_ok_a.clone(), &lc);
        let alloc_conf_ok = Arc::clone(&alloc);
        let inflight_conf_ok = tokio::spawn(async move {
            let req = KbsProxyRequest {
                path: "/v1/kbs/volume-stamp/confirm".into(),
                body: ByteBuf::from(vec![1u8]),
            };
            exchange_for_cid(&req, b_conf_ok, Some("sbx-kbs-race-a"), cid, &alloc_conf_ok).await
        });

        let b_conf_err = make_backends(gated_conf_err_a.clone(), &lc);
        let alloc_conf_err = Arc::clone(&alloc);
        let inflight_conf_err = tokio::spawn(async move {
            let req = KbsProxyRequest {
                path: "/v1/kbs/volume-stamp/confirm".into(),
                body: ByteBuf::from(vec![1u8]),
            };
            exchange_for_cid(
                &req,
                b_conf_err,
                Some("sbx-kbs-race-a"),
                cid,
                &alloc_conf_err,
            )
            .await
        });

        tokio::join!(rel_entered, conf_ok_entered, conf_err_entered);

        // Tear down Sandbox A and launch Sandbox B on the exact same `cid`.
        lc.stop(&vm_a, false).await.unwrap();
        let vm_b = lc.launch(sandbox_order("sbx-kbs-race-b")).await.unwrap();
        assert_eq!(
            lc.cid_allocator().cid_for_vm(&vm_b).unwrap(),
            Some(cid),
            "Sandbox B must reuse Sandbox A's freed CID"
        );
        lc.guest_runs().begin_run(&vm_b, 2_000);

        gated_rel_a.release.notify_waiters();
        gated_conf_ok_a.release.notify_waiters();
        gated_conf_err_a.release.notify_waiters();

        let (out_rel, _) = inflight_rel.await.unwrap();
        let (out_conf_ok, _) = inflight_conf_ok.await.unwrap();
        let (out_conf_err, _) = inflight_conf_err.await.unwrap();
        assert_eq!(out_rel, KbsProxyOutcome::Forwarded { status: 200 });
        assert_eq!(out_conf_ok, KbsProxyOutcome::Forwarded { status: 200 });
        assert_eq!(out_conf_err, KbsProxyOutcome::Refused("kbs-transport"));

        // Sandbox B's reused CID must have NEITHER the 45s window armed NOR KBS sealed,
        // and Sandbox B must NOT have been marked `guest_up`.
        assert!(
            !alloc.has_sandbox_kbs_deadline(cid),
            "stale release from Sandbox A must not arm 45s deadline on Sandbox B's reused CID"
        );
        assert!(
            !alloc.is_sandbox_kbs_sealed(cid, Instant::now()),
            "stale confirm from Sandbox A must not seal Sandbox B's reused CID"
        );
        assert!(alloc.sandbox_kbs_allowed(cid, Instant::now()));

        lc.stop(&vm_b, false).await.unwrap();
        lc.guest_runs()
            .note_shutdown(&vm_b, ShutdownCause::GuestPoweroff, Some(2_500));
        assert!(
            !lc.guest_runs().take(&vm_b).guest_up,
            "stale confirm from Sandbox A must not mark Sandbox B guest_up"
        );

        // -----------------------------------------------------------------
        // Case 2: Same `VmId` stops and relaunches with a new `domain_uuid`
        // on the same CID while incarnation 1's release & confirm are in flight.
        // -----------------------------------------------------------------
        let vm_same_1 = lc.launch(sandbox_order("sbx-kbs-relaunch")).await.unwrap();
        let cid_same = lc.cid_allocator().cid_for_vm(&vm_same_1).unwrap().unwrap();
        let (_, uuid_1) = lc
            .sandbox_incarnation_for_cid(cid_same)
            .expect("incarnation 1 live");
        lc.guest_runs().begin_run(&vm_same_1, 3_000);

        let gated_rel_1 = GatedKbs::new(Ok((200, vec![0xAA])));
        let gated_conf_1 = GatedKbs::new(Ok((200, vec![])));
        let rel_1_entered = gated_rel_1.entered.notified();
        let conf_1_entered = gated_conf_1.entered.notified();

        let b_rel_1 = make_backends(gated_rel_1.clone(), &lc);
        let alloc_rel_1 = Arc::clone(&alloc);
        let inflight_rel_1 = tokio::spawn(async move {
            let req = KbsProxyRequest {
                path: "/v1/kbs/release".into(),
                body: ByteBuf::from(vec![1u8]),
            };
            exchange_for_cid(
                &req,
                b_rel_1,
                Some("sbx-kbs-relaunch"),
                cid_same,
                &alloc_rel_1,
            )
            .await
        });

        let b_conf_1 = make_backends(gated_conf_1.clone(), &lc);
        let alloc_conf_1 = Arc::clone(&alloc);
        let inflight_conf_1 = tokio::spawn(async move {
            let req = KbsProxyRequest {
                path: "/v1/kbs/volume-stamp/confirm".into(),
                body: ByteBuf::from(vec![1u8]),
            };
            exchange_for_cid(
                &req,
                b_conf_1,
                Some("sbx-kbs-relaunch"),
                cid_same,
                &alloc_conf_1,
            )
            .await
        });

        tokio::join!(rel_1_entered, conf_1_entered);

        // Stop incarnation 1 and relaunch the SAME `VmId` with a fresh `domain_uuid`.
        lc.stop(&vm_same_1, false).await.unwrap();
        let vm_same_2 = lc.launch(sandbox_order("sbx-kbs-relaunch")).await.unwrap();
        assert_eq!(
            lc.cid_allocator().cid_for_vm(&vm_same_2).unwrap(),
            Some(cid_same),
            "incarnation 2 must reuse cid_same"
        );
        let (_, uuid_2) = lc
            .sandbox_incarnation_for_cid(cid_same)
            .expect("incarnation 2 live");
        assert_ne!(uuid_1, uuid_2, "relaunch must carry a distinct domain_uuid");
        lc.guest_runs().begin_run(&vm_same_2, 4_000);

        // Complete incarnation 1's delayed HTTP responses.
        gated_rel_1.release.notify_waiters();
        gated_conf_1.release.notify_waiters();
        assert_eq!(
            inflight_rel_1.await.unwrap().0,
            KbsProxyOutcome::Forwarded { status: 200 }
        );
        assert_eq!(
            inflight_conf_1.await.unwrap().0,
            KbsProxyOutcome::Forwarded { status: 200 }
        );

        // Incarnation 2 must remain un-armed, unsealed, and NOT marked `guest_up`.
        assert!(
            !alloc.has_sandbox_kbs_deadline(cid_same),
            "incarnation 1 delayed release must not arm 45s window on incarnation 2"
        );
        assert!(
            !alloc.is_sandbox_kbs_sealed(cid_same, Instant::now()),
            "incarnation 1 delayed confirm must not seal incarnation 2"
        );
        assert!(alloc.sandbox_kbs_allowed(cid_same, Instant::now()));
        assert!(
            !lc.guest_runs().take(&vm_same_2).guest_up,
            "incarnation 1 delayed confirm must not mark incarnation 2 guest_up"
        );

        // Now incarnation 2 performs its OWN release + confirm and seals cleanly.
        lc.guest_runs().begin_run(&vm_same_2, 4_100);
        let (out_rel_2, _) = exchange_for_cid(
            &KbsProxyRequest {
                path: "/v1/kbs/release".into(),
                body: ByteBuf::from(vec![1u8]),
            },
            make_backends(Arc::new(StubBackend::new(200, vec![0xBB])), &lc),
            Some("sbx-kbs-relaunch"),
            cid_same,
            &alloc,
        )
        .await;
        assert_eq!(out_rel_2, KbsProxyOutcome::Forwarded { status: 200 });
        assert!(alloc.has_sandbox_kbs_deadline(cid_same));

        let (out_conf_2, _) = exchange_for_cid(
            &KbsProxyRequest {
                path: "/v1/kbs/volume-stamp/confirm".into(),
                body: ByteBuf::from(vec![1u8]),
            },
            make_backends(Arc::new(StubBackend::new(200, vec![])), &lc),
            Some("sbx-kbs-relaunch"),
            cid_same,
            &alloc,
        )
        .await;
        assert_eq!(out_conf_2, KbsProxyOutcome::Forwarded { status: 200 });
        assert!(alloc.is_sandbox_kbs_sealed(cid_same, Instant::now()));
        lc.guest_runs()
            .note_shutdown(&vm_same_2, ShutdownCause::GuestPoweroff, Some(4_500));
        assert!(lc.guest_runs().take(&vm_same_2).guest_up);
    }

    #[tokio::test]
    async fn no_lifecycle_fallback_binds_post_await_sandbox_window_and_seal_to_captured_cid_owner()
    {
        use crate::lifecycle::power_policy::GuestRuns;
        use tokio::sync::Notify;

        struct GatedOk {
            entered: Notify,
            release: Notify,
        }
        #[async_trait]
        impl KbsBackend for GatedOk {
            async fn post(&self, _p: &str, _b: &[u8]) -> Result<(u16, Vec<u8>), ()> {
                self.entered.notify_waiters();
                self.release.notified().await;
                Ok((200, vec![]))
            }
        }

        let alloc = Arc::new(CidAllocator::new());
        let vm_a = crate::lifecycle::VmId::new("sbx-fallback-a").unwrap();
        let vm_b = crate::lifecycle::VmId::new("sbx-fallback-b").unwrap();
        let cid = alloc.allocate_for(&vm_a, true).unwrap();
        assert!(alloc.mark_verified(&vm_a, cid).unwrap());

        let runs = Arc::new(GuestRuns::new());
        let gated_rel = Arc::new(GatedOk {
            entered: Notify::new(),
            release: Notify::new(),
        });
        let gated_conf = Arc::new(GatedOk {
            entered: Notify::new(),
            release: Notify::new(),
        });
        let rel_entered = gated_rel.entered.notified();
        let conf_entered = gated_conf.entered.notified();

        let mut b_rel = both(gated_rel.clone(), Arc::new(PanicBackend));
        b_rel.guest_runs = Some(Arc::clone(&runs));
        let alloc_rel = Arc::clone(&alloc);
        let t_rel = tokio::spawn(async move {
            let req = KbsProxyRequest {
                path: "/v1/kbs/release".into(),
                body: ByteBuf::from(vec![1u8]),
            };
            exchange_for_cid(&req, b_rel, Some("sbx-fallback-a"), cid, &alloc_rel).await
        });

        let mut b_conf = both(gated_conf.clone(), Arc::new(PanicBackend));
        b_conf.guest_runs = Some(Arc::clone(&runs));
        let alloc_conf = Arc::clone(&alloc);
        let t_conf = tokio::spawn(async move {
            let req = KbsProxyRequest {
                path: "/v1/kbs/volume-stamp/confirm".into(),
                body: ByteBuf::from(vec![1u8]),
            };
            exchange_for_cid(&req, b_conf, Some("sbx-fallback-a"), cid, &alloc_conf).await
        });

        tokio::join!(rel_entered, conf_entered);

        // Release `vm_a` and reallocate `cid` to `vm_b`.
        alloc.release(&vm_a).unwrap();
        assert_eq!(alloc.allocate_for(&vm_b, true).unwrap(), cid);
        assert!(alloc.mark_verified(&vm_b, cid).unwrap());
        runs.begin_run(&vm_b, 2_000);

        gated_rel.release.notify_waiters();
        gated_conf.release.notify_waiters();
        let _ = tokio::join!(t_rel, t_conf);

        assert!(!alloc.has_sandbox_kbs_deadline(cid));
        assert!(!alloc.is_sandbox_kbs_sealed(cid, Instant::now()));
        assert!(!runs.take(&vm_b).guest_up);
    }
}
