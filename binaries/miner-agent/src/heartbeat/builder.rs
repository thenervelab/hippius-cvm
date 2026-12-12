//! The §K heartbeat builder (PR-MA-6).
//!
//! [`HeartbeatBuilder`] samples host metrics + the CVM lifecycle,
//! stamps the current Unix time, draws the next monotonic `sequence`,
//! encodes the canonical-CBOR body, and signs it with the miner
//! identity — producing a [`SignedMinerHeartbeat`] for the queue.
//!
//! ## Monotonic sequence — persisted across restarts
//!
//! vali rejects any heartbeat whose `sequence` is not strictly greater
//! than the last one it accepted (replay defence). The counter must
//! therefore SURVIVE a miner-agent restart: it is persisted to a small
//! file ([`SequenceStore`]) — read at startup, bumped + re-persisted
//! before each heartbeat is signed. The persist is crash-safe (temp
//! file → fsync → atomic rename) so a crash never leaves a torn or
//! regressed counter.
//!
//! No `chrono` dependency — `timestamp_unix` comes from
//! `SystemTime::now().duration_since(UNIX_EPOCH)`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hippius_types::heartbeat::{
    is_valid_agent_version, CapacityDeclaration, DiskDeclaration, HostHealthDeclaration,
    MinerHeartbeat, SignedMinerHeartbeat, DOMAIN, SCHEMA_VERSION,
};
use tempfile::NamedTempFile;

use crate::error::{MinerAgentError, Result};
use crate::host_health::HostHealthSource;
use crate::identity::MinerIdentity;
use crate::lifecycle::{CvmLifecycle, CvmPhase};
use crate::sev_asid::AsidSource;

use super::guest_firmware::GuestFirmwareSource;
use super::host_software::HostSoftwareSource;
use super::metrics::MetricsSource;

/// A crash-safe, monotonic on-disk counter for the heartbeat
/// `sequence`.
///
/// The file holds the last-used sequence as plain decimal ASCII. The
/// store reads it once, then [`next`](Self::next) bumps it and
/// re-persists atomically. Drawing the counter is fail-closed: an
/// unreadable / unparsable file is an error, never a silent reset to
/// `0` (a reset would let vali see a regressed sequence and reject
/// every heartbeat until it caught up).
pub struct SequenceStore {
    path: PathBuf,
    /// The last sequence number successfully persisted.
    last: u64,
}

impl SequenceStore {
    /// Open the store at `path`. A missing file starts the counter at
    /// `0` (the first [`next`](Self::next) yields `1`); an existing
    /// file MUST parse, or the open fails closed.
    pub fn open(path: &Path) -> Result<Self> {
        let last = match std::fs::read_to_string(path) {
            Ok(raw) => raw
                .trim()
                .parse::<u64>()
                .map_err(|_| MinerAgentError::HeartbeatSequence("parse"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(_) => return Err(MinerAgentError::HeartbeatSequence("read")),
        };
        Ok(Self {
            path: path.to_path_buf(),
            last,
        })
    }

    /// Draw the next sequence number: `last + 1`, persisted atomically
    /// to disk BEFORE it is returned, so a crash after this call can
    /// never re-issue the same value.
    ///
    /// Named `next` for clarity — a `SequenceStore` is a persisted
    /// monotonic counter, not an iterator; `clippy::should_implement_
    /// trait` is allowed here deliberately.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<u64> {
        let next = self
            .last
            .checked_add(1)
            .ok_or(MinerAgentError::HeartbeatSequence("write"))?;
        self.persist(next)?;
        self.last = next;
        Ok(next)
    }

    /// The last persisted sequence — for tests / diagnostics.
    pub fn last(&self) -> u64 {
        self.last
    }

    /// Crash-safe write of `value`: temp file in the target dir →
    /// fsync → atomic rename → directory fsync.
    fn persist(&self, value: u64) -> Result<()> {
        use std::io::Write;
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(dir).map_err(|_| MinerAgentError::HeartbeatSequence("write"))?;
        let mut tmp =
            NamedTempFile::new_in(dir).map_err(|_| MinerAgentError::HeartbeatSequence("write"))?;
        tmp.write_all(value.to_string().as_bytes())
            .map_err(|_| MinerAgentError::HeartbeatSequence("write"))?;
        tmp.flush()
            .map_err(|_| MinerAgentError::HeartbeatSequence("write"))?;
        tmp.as_file()
            .sync_all()
            .map_err(|_| MinerAgentError::HeartbeatSequence("write"))?;
        tmp.persist(&self.path)
            .map_err(|_| MinerAgentError::HeartbeatSequence("write"))?;
        if let Ok(d) = std::fs::File::open(dir) {
            // Directory fsync makes the rename durable; a failure here
            // is non-fatal (the data file is already fsynced).
            let _ = d.sync_all();
        }
        Ok(())
    }
}

/// Builds + signs one [`SignedMinerHeartbeat`] per call to
/// [`build`](Self::build).
pub struct HeartbeatBuilder {
    miner_id: String,
    identity: Arc<MinerIdentity>,
    lifecycle: Arc<CvmLifecycle>,
    metrics: Arc<dyn MetricsSource>,
    /// When set, [`build`](Self::build) emits the `v3` capacity
    /// heartbeat; `None` keeps the periodic heartbeat `v1`
    /// (`[heartbeat] schema_capacity = false`).
    capacity: Option<CapacityDeclarer>,
    /// When set (with `capacity`), [`build`](Self::build) emits the `v4`
    /// disk heartbeat instead (`[heartbeat] schema_disk = true`).
    disk: Option<DiskDeclarer>,
    /// When set (with `capacity` and `disk`), [`build`](Self::build) emits
    /// the `v5` host-health heartbeat instead (`[heartbeat]
    /// schema_host_health = true`).
    host_health: Option<Arc<dyn HostHealthSource>>,
    /// When set (with `capacity`, `disk` and `host_health`) AND
    /// well-formed, [`build`](Self::build) emits the `v6` heartbeat
    /// carrying it (`[heartbeat] schema_agent_version = true`).
    agent_version: Option<String>,
    /// When set (on top of a well-formed `agent_version`),
    /// [`build`](Self::build) emits the `v7` heartbeat carrying the
    /// storage report (`[heartbeat] emit_pools = true`).
    storage: Option<Arc<dyn StorageSource>>,
    /// When set (on top of a storage report), [`build`](Self::build)
    /// emits the `v8` heartbeat carrying the self-reported host software
    /// (`[heartbeat] emit_host_software = true`).
    host_software: Option<Arc<dyn HostSoftwareSource>>,
    /// When set (on top of the host software), [`build`](Self::build)
    /// emits the `v9` heartbeat advertising the guest firmwares
    /// (`[heartbeat] emit_guest_firmwares = true`).
    guest_firmwares: Option<Arc<dyn GuestFirmwareSource>>,
    /// Set while a guest-firmware read runs, like `storage_inflight`.
    firmware_inflight: Arc<std::sync::atomic::AtomicBool>,
    /// How long [`build`](Self::build) waits for the storage report.
    storage_timeout: std::time::Duration,
    /// Set while a storage read runs. A read past the timeout keeps its
    /// blocking thread; the next builds skip the report until it returns,
    /// so a host read stuck for good holds one thread, not one per beat.
    storage_inflight: Arc<std::sync::atomic::AtomicBool>,
    /// When set and no storage report is configured, the v8/v9 parts ride
    /// on vali's "storage not reported" marker
    /// ([`super::storage_marker`]), but only while this says vali
    /// announced it. Otherwise the heartbeat stays `v6`.
    storage_marker: Option<super::StorageMarkerCapability>,
}

/// Clears the in-flight flag when the storage read ends (or panics).
struct InflightGuard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// The longest the builder waits for the storage report before it emits
/// the heartbeat without it.
const STORAGE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// What a `v7` heartbeat reports about storage: the pools and dedicated
/// disks ([`crate::storage::StorageReporter`]). Reads the host, so the
/// builder calls it off the async worker.
pub trait StorageSource: Send + Sync {
    fn read(&self) -> hippius_types::storage_report::StorageReport;
}

impl StorageSource for crate::storage::StorageReporter {
    fn read(&self) -> hippius_types::storage_report::StorageReport {
        self.report()
    }
}

/// What a `v3` heartbeat declares: the operator's `[host]` budgets (the
/// same numbers the #668 preflight gate admits against) and a live read
/// of the SEV-ES ASID pool.
pub struct CapacityDeclarer {
    /// `[host] cvm_cpu_budget`.
    pub cvm_cpu_budget: u32,
    /// `[host] cvm_memory_mb_budget`, saturated into `u32` MiB.
    pub cvm_memory_mb_budget: u32,
    /// The ASID pool reader.
    pub asids: Arc<dyn AsidSource>,
}

impl CapacityDeclarer {
    fn declare(&self) -> CapacityDeclaration {
        let asids = self.asids.read().coherent();
        CapacityDeclaration {
            cvm_cpu_budget: self.cvm_cpu_budget,
            cvm_memory_mb_budget: self.cvm_memory_mb_budget,
            asid_capacity: asids.capacity,
            asid_used: asids.used,
        }
    }
}

/// What a `v4` heartbeat declares about disk: the operator's `[host]
/// cvm_disk_gb_budget` and a live `statvfs` of the data + staging
/// filesystems. With storage pools these stay the `default` pool's
/// figures (it is `data_disk_root` with the host budget, by config and
/// `storage-config` validation), never sums over pools: the other pools
/// are the `v7` report's.
pub struct DiskDeclarer {
    /// `[host] cvm_disk_gb_budget`, saturated into `u32` GiB.
    pub cvm_disk_gb_budget: u32,
    /// The filesystem reader.
    pub source: Arc<dyn DiskSource>,
}

/// A `statvfs` reading of the two filesystems a `v4` heartbeat reports.
/// GiB, rounded down; `0` = unknown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskReading {
    /// Size of the filesystem holding `[storage] data_disk_root`.
    pub data_total_gb: u32,
    /// Space still free on it for a new disk: `f_bavail` net of the
    /// unwritten tail of every per-VM disk there and of every in-flight
    /// reservation — the figure the agent's own create gate admits against
    /// ([`crate::lifecycle::disk_space::headroom_bytes`]).
    pub data_available_gb: u32,
    /// Space available on the staging / image-cache filesystem.
    pub staging_available_gb: u32,
}

/// The seam the `v4` declaration reads the filesystems through.
pub trait DiskSource: Send + Sync {
    /// Read the filesystems. Never fails: an unreadable one is `0`.
    fn read(&self) -> DiskReading;
}

/// Production [`DiskSource`] — `statvfs` of the data-disk root (net of
/// what the per-VM disks on it are promised) and of the staging root.
#[derive(Debug, Clone)]
pub struct StatvfsDiskSource {
    /// `[storage] data_disk_root`.
    pub data_root: PathBuf,
    /// The agent's staging / image-cache root (`/var/lib/hippius-miner`).
    pub staging_root: PathBuf,
}

impl DiskSource for StatvfsDiskSource {
    fn read(&self) -> DiskReading {
        use crate::lifecycle::disk_space;
        let (data_total, _) = disk_space::fs_bytes(&self.data_root).unwrap_or((0, 0));
        // A measurable filesystem whose disks can't be listed declares no
        // room (a real 0 next to its total), as the create gate refuses.
        let reserved = *disk_space::create_lock();
        let data_available =
            disk_space::headroom_bytes(reserved, &self.data_root, &self.data_root).unwrap_or(0);
        let (_, staging_available) =
            crate::lifecycle::disk_space::fs_bytes(&self.staging_root).unwrap_or((0, 0));
        DiskReading {
            data_total_gb: gib(data_total),
            data_available_gb: gib(data_available),
            staging_available_gb: gib(staging_available),
        }
    }
}

/// Bytes → whole GiB, saturating into `u32`.
fn gib(bytes: u64) -> u32 {
    u32::try_from(bytes / (1024 * 1024 * 1024)).unwrap_or(u32::MAX)
}

impl DiskDeclarer {
    fn declare(&self) -> DiskDeclaration {
        let mut reading = self.source.read();
        // An impossible pair (free above size — a racing resize, a strange
        // filesystem) fails the schema's own validation; declare the data
        // pair unknown rather than stop heartbeating over it.
        if reading.data_total_gb != 0 && reading.data_available_gb > reading.data_total_gb {
            reading.data_total_gb = 0;
            reading.data_available_gb = 0;
        }
        DiskDeclaration {
            cvm_disk_gb_budget: self.cvm_disk_gb_budget,
            data_disk_total_gb: reading.data_total_gb,
            data_disk_available_gb: reading.data_available_gb,
            staging_disk_available_gb: reading.staging_available_gb,
        }
    }
}

impl HeartbeatBuilder {
    /// Construct a builder. `miner_id` is the operator-assigned id
    /// vali registered; `identity` signs the heartbeat body;
    /// `lifecycle` supplies the VM counts; `metrics` supplies the
    /// coarse host snapshot.
    pub fn new(
        miner_id: String,
        identity: Arc<MinerIdentity>,
        lifecycle: Arc<CvmLifecycle>,
        metrics: Arc<dyn MetricsSource>,
    ) -> Self {
        Self {
            miner_id,
            identity,
            lifecycle,
            metrics,
            capacity: None,
            disk: None,
            host_health: None,
            agent_version: None,
            storage: None,
            host_software: None,
            guest_firmwares: None,
            firmware_inflight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            storage_timeout: STORAGE_READ_TIMEOUT,
            storage_inflight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            storage_marker: None,
        }
    }

    /// Send the v8/v9 parts without a storage report, on vali's "storage
    /// not reported" marker, while `capability` says vali announced it
    /// (`[heartbeat] emit_pools` off). Ignored when a storage report is
    /// configured ([`with_storage_report`](Self::with_storage_report)).
    pub fn with_storage_marker(mut self, capability: super::StorageMarkerCapability) -> Self {
        self.storage_marker = Some(capability);
        self
    }

    /// Opt into the `v3` capacity heartbeat (`[heartbeat]
    /// schema_capacity = true`). Only the periodic [`build`](Self::build)
    /// is affected; the graceful-exit heartbeat stays `v2`.
    pub fn with_capacity_declaration(mut self, capacity: CapacityDeclarer) -> Self {
        self.capacity = Some(capacity);
        self
    }

    /// Opt into the `v4` disk heartbeat (`[heartbeat] schema_disk =
    /// true`). `v4` is a superset of `v3`, so this takes effect only
    /// together with [`with_capacity_declaration`](Self::with_capacity_declaration)
    /// (the config refuses `schema_disk` without `schema_capacity`).
    pub fn with_disk_declaration(mut self, disk: DiskDeclarer) -> Self {
        self.disk = Some(disk);
        self
    }

    /// Opt into the `v5` host-health heartbeat (`[heartbeat]
    /// schema_host_health = true`). `v5` is a superset of `v4`, so this
    /// takes effect only together with the capacity and disk declarations
    /// (the config refuses `schema_host_health` without `schema_disk`).
    pub fn with_host_health(mut self, source: Arc<dyn HostHealthSource>) -> Self {
        self.host_health = Some(source);
        self
    }

    /// Opt into the `v6` heartbeat (`[heartbeat] schema_agent_version =
    /// true`), carrying `agent_version` (the agent passes its compiled-in
    /// [`crate::release::RELEASE_TAG`]). `v6` is a superset of `v5`, so
    /// this takes effect only together with the host-health source (the
    /// config refuses `schema_agent_version` without `schema_host_health`).
    ///
    /// A tag the heartbeat schema would refuse (it comes from the build
    /// environment, so a hand build could carry anything) degrades the
    /// heartbeat to `v5` rather than failing every build: liveness must
    /// never depend on a cosmetic field.
    pub fn with_agent_version(mut self, agent_version: String) -> Self {
        self.agent_version = Some(agent_version);
        self
    }

    /// Opt into the `v7` heartbeat (`[heartbeat] emit_pools = true`),
    /// carrying the storage report. `v7` is a superset of `v6`, so this
    /// takes effect only with a well-formed agent version (the config
    /// refuses `emit_pools` without `schema_agent_version`).
    ///
    /// A report the schema would refuse degrades the heartbeat to `v6`
    /// (logged) rather than failing the build: liveness must never depend
    /// on the storage report.
    pub fn with_storage_report(mut self, source: Arc<dyn StorageSource>) -> Self {
        self.storage = Some(source);
        self
    }

    /// Opt into the `v8` heartbeat (`[heartbeat] emit_host_software =
    /// true`), carrying the host's kernel release and OS. Requires
    /// `schema_agent_version` (`v6`); when `emit_pools` (`v7`) is off, `v8`
    /// rides on the `"storage not reported"` marker once `vali` announces
    /// that capability, and otherwise stays `v6`.
    ///
    /// The source sanitizes every value; one the schema would still refuse
    /// degrades the heartbeat to `v7` rather than failing the build.
    pub fn with_host_software(mut self, source: Arc<dyn HostSoftwareSource>) -> Self {
        self.host_software = Some(source);
        self
    }

    /// Opt into the `v9` heartbeat (`[heartbeat] emit_guest_firmwares =
    /// true`), advertising the guest firmware files this host holds. `v9`
    /// is a superset of `v8`, so a beat without the host software stays
    /// what it would have been (the config refuses `emit_guest_firmwares`
    /// without `emit_host_software`).
    ///
    /// The read runs on a blocking thread, bounded like the storage
    /// report; one that times out, panics or yields a list the schema
    /// refuses degrades the heartbeat to `v8`.
    pub fn with_guest_firmwares(mut self, source: Arc<dyn GuestFirmwareSource>) -> Self {
        self.guest_firmwares = Some(source);
        self
    }

    /// Sample, stamp, draw `sequence`, encode, and sign — yielding a
    /// signed heartbeat ready for the queue.
    ///
    /// `sequence` is drawn from `seq` (persisted before this returns,
    /// so a crash can't re-issue it). A metrics-read failure aborts
    /// the build fail-closed — vali treats a soft-signal value of `0`
    /// as legitimate, so a heartbeat must never carry a *fabricated*
    /// metric.
    pub async fn build(&self, seq: &mut SequenceStore) -> Result<SignedMinerHeartbeat> {
        let mut heartbeat = self.sample(seq).await?;
        // The periodic builder emits `v1`, or `v3` when the capacity
        // declaration is enabled — never with the graceful-exit flag,
        // which only the dedicated one-shot graceful-exit-heartbeat
        // command carries (as `v2`, transport (B)).
        heartbeat.schema_version = SCHEMA_VERSION;
        heartbeat.graceful_exit_requested = false;
        match (&self.capacity, &self.disk, &self.host_health) {
            (Some(capacity), Some(disk), Some(host_health)) => {
                let (capacity, disk, host_health) =
                    (capacity.declare(), disk.declare(), host_health.read().await);
                let storage = match (&self.storage, &self.agent_version) {
                    (Some(_), Some(_))
                        if self
                            .storage_inflight
                            .swap(true, std::sync::atomic::Ordering::AcqRel) =>
                    {
                        eprintln!(
                            "hippius-miner-agent: heartbeat: previous storage report still \
                             running, emitting v6"
                        );
                        None
                    }
                    (Some(source), Some(_)) => {
                        let source = Arc::clone(source);
                        let guard = InflightGuard(Arc::clone(&self.storage_inflight));
                        let read = tokio::task::spawn_blocking(move || {
                            let _guard = guard;
                            source.read()
                        });
                        // A host read stuck on a dying disk must not hold
                        // the heartbeat: past the bound this one is `v6`
                        // (the read finishes, or not, on its own thread).
                        match tokio::time::timeout(self.storage_timeout, read).await {
                            Ok(Ok(report)) if report.validate().is_ok() => Some(report),
                            Ok(Ok(_)) => {
                                eprintln!(
                                    "hippius-miner-agent: heartbeat: storage report refused by \
                                     the schema, emitting v6"
                                );
                                None
                            }
                            Ok(Err(_)) => None,
                            Err(_) => {
                                eprintln!(
                                    "hippius-miner-agent: heartbeat: storage report timed out, \
                                     emitting v6"
                                );
                                None
                            }
                        }
                    }
                    _ => None,
                };
                // No storage report configured: the v8/v9 parts ride on
                // vali's "storage not reported" marker, only while vali
                // announces it understands it. A configured report that
                // failed stays `v6` (never the marker in its place).
                let marker = self.storage.is_none()
                    && self.host_software.is_some()
                    && self
                        .storage_marker
                        .as_ref()
                        .is_some_and(super::StorageMarkerCapability::announced);
                let storage = if marker {
                    Some(super::storage_marker::not_reported())
                } else {
                    storage
                };
                heartbeat = match (
                    self.agent_version
                        .as_deref()
                        .filter(|v| is_valid_agent_version(v)),
                    storage,
                ) {
                    (Some(version), Some(storage)) => match self.host_software_declaration() {
                        Some(host_software) => match self.guest_firmware_list().await {
                            Some(firmwares) => heartbeat.with_guest_firmwares(
                                capacity,
                                disk,
                                host_health,
                                version.to_string(),
                                storage,
                                host_software,
                                firmwares,
                            ),
                            None => heartbeat.with_host_software(
                                capacity,
                                disk,
                                host_health,
                                version.to_string(),
                                storage,
                                host_software,
                            ),
                        },
                        // The marker alone carries nothing: `v6`.
                        None if marker => heartbeat.with_agent_version(
                            capacity,
                            disk,
                            host_health,
                            version.to_string(),
                        ),
                        None => heartbeat.with_storage(
                            capacity,
                            disk,
                            host_health,
                            version.to_string(),
                            storage,
                        ),
                    },
                    (Some(version), None) => heartbeat.with_agent_version(
                        capacity,
                        disk,
                        host_health,
                        version.to_string(),
                    ),
                    (None, _) => heartbeat.with_host_health(capacity, disk, host_health),
                };
            }
            (Some(capacity), Some(disk), None) => {
                heartbeat = heartbeat.with_disk(capacity.declare(), disk.declare());
            }
            (Some(capacity), None, _) => heartbeat = heartbeat.with_capacity(capacity.declare()),
            (None, _, _) => {}
        }
        self.sign(heartbeat)
    }

    /// The `v8` host software, when enabled and well-formed. Its source
    /// reads two small files (`/proc`, `/etc`), so it runs inline.
    fn host_software_declaration(
        &self,
    ) -> Option<hippius_types::heartbeat::HostSoftwareDeclaration> {
        let declaration = self.host_software.as_ref()?.read();
        if declaration.is_valid() {
            Some(declaration)
        } else {
            eprintln!(
                "hippius-miner-agent: heartbeat: host software refused by the schema, \
                 emitting v7"
            );
            None
        }
    }

    /// The `v9` guest-firmware list, when enabled and well-formed. Hashing
    /// reads files, so it runs on a blocking thread under the storage
    /// bound; `None` (emit `v8`) on a timeout, a panic, a previous read
    /// still running, or a list the schema refuses.
    async fn guest_firmware_list(
        &self,
    ) -> Option<Vec<hippius_types::guest_firmware::GuestFirmware>> {
        let source = Arc::clone(self.guest_firmwares.as_ref()?);
        if self
            .firmware_inflight
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            eprintln!(
                "hippius-miner-agent: heartbeat: previous guest-firmware read still running, \
                 emitting v8"
            );
            return None;
        }
        let guard = InflightGuard(Arc::clone(&self.firmware_inflight));
        let read = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            source.read()
        });
        match tokio::time::timeout(self.storage_timeout, read).await {
            Ok(Ok(list)) if hippius_types::guest_firmware::validate(&list).is_ok() => Some(list),
            Ok(Ok(_)) => {
                eprintln!(
                    "hippius-miner-agent: heartbeat: guest firmwares refused by the schema, \
                     emitting v8"
                );
                None
            }
            Ok(Err(_)) => None,
            Err(_) => {
                eprintln!(
                    "hippius-miner-agent: heartbeat: guest-firmware read timed out, emitting v8"
                );
                None
            }
        }
    }

    /// Build + sign ONE `v2` graceful-exit heartbeat (transport (B)).
    ///
    /// Identical sampling to [`build`](Self::build) — the SAME live host
    /// metrics, VM counts, timestamp, and monotonic `sequence` — but the
    /// body is the `v2` form with `graceful_exit_requested = true`. The
    /// miner-agent emits exactly one of these to piggyback its
    /// graceful-exit intent on the liveness channel; vali accepts the
    /// heartbeat (records liveness) AND quarantines the miner.
    ///
    /// The `sequence` is drawn from `seq` exactly as an ordinary
    /// heartbeat, so it is monotone relative to the periodic heartbeats —
    /// vali's replay gate accepts it (a non-increasing sequence would be
    /// refused). Pass the SAME on-disk `SequenceStore` the serve loop
    /// uses so the counter never regresses.
    pub async fn build_graceful_exit(
        &self,
        seq: &mut SequenceStore,
    ) -> Result<SignedMinerHeartbeat> {
        let sampled = self.sample(seq).await?;
        let heartbeat = MinerHeartbeat::graceful_exit(
            sampled.miner_id,
            sampled.timestamp_unix,
            sampled.sequence,
            sampled.vm_count_running,
            sampled.vm_count_total,
            sampled.cpu_load_1m_centi,
            sampled.memory_total_mib,
            sampled.memory_available_mib,
        );
        self.sign(heartbeat)
    }

    /// Sample host metrics + the CVM lifecycle, stamp the time, and draw
    /// the next monotonic `sequence` — the shared body of [`build`] and
    /// [`build_graceful_exit`]. Returns a `v1`-shaped [`MinerHeartbeat`]
    /// (the version/flag are set by the caller). A metrics-read failure
    /// aborts fail-closed BEFORE the sequence is drawn, so no number is
    /// burned on a partial build.
    async fn sample(&self, seq: &mut SequenceStore) -> Result<MinerHeartbeat> {
        let host = self.metrics.sample()?;

        // Tenant-only enumeration — the singleton Infra host-attestor is
        // EXCLUDED from the heartbeat's `vm_count_*` (it is not a tenant
        // VM and must never inflate vali's capacity / billing view).
        let phases = self
            .lifecycle
            .list_tenants()
            .await
            .map_err(|_| MinerAgentError::HeartbeatBuild("lifecycle"))?;
        let vm_count_total = u32::try_from(phases.len()).unwrap_or(u32::MAX);
        let vm_count_running = u32::try_from(
            phases
                .iter()
                .filter(|(_, phase)| matches!(phase, CvmPhase::Running))
                .count(),
        )
        .unwrap_or(u32::MAX);

        let timestamp_unix = now_unix()?;
        // Draw + persist the sequence LAST, so a build that fails on an
        // earlier step does not burn a sequence number.
        let sequence = seq.next()?;

        Ok(MinerHeartbeat {
            schema_version: SCHEMA_VERSION,
            miner_id: self.miner_id.clone(),
            timestamp_unix,
            sequence,
            vm_count_running,
            vm_count_total,
            cpu_load_1m_centi: host.cpu_load_1m_centi,
            memory_total_mib: host.memory_total_mib,
            memory_available_mib: host.memory_available_mib,
            domain: DOMAIN.to_string(),
            graceful_exit_requested: false,
            cvm_cpu_budget: 0,
            cvm_memory_mb_budget: 0,
            asid_capacity: 0,
            asid_used: 0,
            disk: DiskDeclaration::default(),
            host_health: HostHealthDeclaration::default(),
            agent_version: String::new(),
            storage: Default::default(),
            host_software: Default::default(),
            guest_firmwares: Vec::new(),
        })
    }

    /// Canonical-encode + Ed25519-sign a heartbeat into a wire envelope.
    fn sign(&self, heartbeat: MinerHeartbeat) -> Result<SignedMinerHeartbeat> {
        let body = heartbeat
            .canonical()
            .map_err(|_| MinerAgentError::HeartbeatBuild("encode"))?;
        let sig = self.identity.sign(&body).to_bytes().to_vec();
        Ok(SignedMinerHeartbeat { body, sig })
    }
}

/// The current wall-clock as Unix seconds. No `chrono` — `SystemTime`
/// only. A clock before the Unix epoch is fail-closed.
fn now_unix() -> Result<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| MinerAgentError::HeartbeatBuild("clock"))?
        .as_secs();
    i64::try_from(secs).map_err(|_| MinerAgentError::HeartbeatBuild("clock"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::heartbeat::metrics::{HostMetrics, MockMetricsSource};
    use crate::lifecycle::{HostResources, MockLaunchDigest, MockLibvirtDriver};
    use hippius_types::heartbeat::SignedMinerHeartbeat as Hb;
    use tempfile::tempdir;

    fn lifecycle() -> Arc<CvmLifecycle> {
        // The builder only calls `lifecycle.list()` — nothing is ever
        // launched in these tests, so the digest computer is unused;
        // a `failing()` mock is a fine placeholder.
        Arc::new(CvmLifecycle::new(
            Arc::new(MockLibvirtDriver::default()),
            Arc::new(MockLaunchDigest::failing()),
            HostResources {
                total_cpus: 16,
                total_memory_mb: 65_536,
                total_disk_gb: 0,
            },
        ))
    }

    fn builder(metrics: Arc<dyn MetricsSource>) -> HeartbeatBuilder {
        HeartbeatBuilder::new(
            "miner-a".to_string(),
            Arc::new(MinerIdentity::generate().unwrap()),
            lifecycle(),
            metrics,
        )
    }

    #[test]
    fn sequence_store_starts_at_zero_when_absent() {
        let dir = tempdir().unwrap();
        let store = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        assert_eq!(store.last(), 0);
    }

    #[test]
    fn sequence_store_is_monotone_and_persists() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("hb.seq");
        let mut store = SequenceStore::open(&path).unwrap();
        assert_eq!(store.next().unwrap(), 1);
        assert_eq!(store.next().unwrap(), 2);
        assert_eq!(store.next().unwrap(), 3);
        // A fresh open recovers the persisted counter — the next draw
        // continues from 4, surviving a "restart".
        let mut reopened = SequenceStore::open(&path).unwrap();
        assert_eq!(reopened.last(), 3);
        assert_eq!(reopened.next().unwrap(), 4);
    }

    #[test]
    fn sequence_store_rejects_a_corrupt_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("hb.seq");
        std::fs::write(&path, "not-a-number").unwrap();
        assert!(matches!(
            SequenceStore::open(&path),
            Err(MinerAgentError::HeartbeatSequence("parse"))
        ));
    }

    #[tokio::test]
    async fn build_produces_a_signed_verifiable_heartbeat() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()));
        let signed = b.build(&mut seq).await.unwrap();

        // The envelope decodes + the signature verifies under the
        // builder's identity — a real, valid heartbeat.
        let hb: Hb = ciborium::de::from_reader(signed.canonical().unwrap().as_slice()).unwrap();
        assert_eq!(hb.body, signed.body);
        assert_eq!(signed.sig.len(), 64);
    }

    #[tokio::test]
    async fn consecutive_builds_have_monotone_sequences() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()));
        let first = b.build(&mut seq).await.unwrap();
        let second = b.build(&mut seq).await.unwrap();
        // Decode the inner bodies — the second sequence must exceed
        // the first.
        let d1: MinerHeartbeat = decode(&first.body);
        let d2: MinerHeartbeat = decode(&second.body);
        assert!(d2.sequence > d1.sequence);
    }

    #[tokio::test]
    async fn build_folds_in_the_sampled_metrics() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let m = HostMetrics {
            cpu_load_1m_centi: 333,
            memory_total_mib: 12_345,
            memory_available_mib: 6_789,
        };
        let b = builder(Arc::new(MockMetricsSource::new(m)));
        let signed = b.build(&mut seq).await.unwrap();
        let hb: MinerHeartbeat = decode(&signed.body);
        assert_eq!(hb.cpu_load_1m_centi, 333);
        assert_eq!(hb.memory_total_mib, 12_345);
        assert_eq!(hb.memory_available_mib, 6_789);
        assert_eq!(hb.miner_id, "miner-a");
    }

    #[tokio::test]
    async fn build_graceful_exit_produces_a_signed_v2_heartbeat_with_the_flag() {
        use ciborium::value::Value;
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let m = HostMetrics {
            cpu_load_1m_centi: 50,
            memory_total_mib: 100,
            memory_available_mib: 40,
        };
        let b = builder(Arc::new(MockMetricsSource::new(m)));
        let signed = b.build_graceful_exit(&mut seq).await.unwrap();

        // The body is v2 (schema_version 2) and carries the flag true,
        // alongside the SAME live metrics an ordinary heartbeat samples.
        let v: Value = ciborium::de::from_reader(signed.body.as_slice()).unwrap();
        let entries = match v {
            Value::Map(e) => e,
            _ => panic!("body is not a map"),
        };
        let get = |key: &str| -> &Value {
            entries
                .iter()
                .find_map(|(k, val)| match k {
                    Value::Text(t) if t == key => Some(val),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing {key}"))
        };
        assert_eq!(get("schema_version"), &Value::Integer(2.into()));
        assert_eq!(get("graceful_exit_requested"), &Value::Bool(true));
        assert_eq!(get("cpu_load_1m_centi"), &Value::Integer(50.into()));
        assert_eq!(entries.len(), 11);
        assert_eq!(signed.sig.len(), 64);
    }

    #[tokio::test]
    async fn graceful_exit_sequence_is_monotone_after_ordinary_heartbeats() {
        // The graceful-exit heartbeat draws from the SAME sequence store,
        // so its sequence strictly exceeds the prior ordinary ones — vali
        // accepts it (a non-increasing sequence would be a replay).
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()));
        let first = b.build(&mut seq).await.unwrap();
        let exit = b.build_graceful_exit(&mut seq).await.unwrap();
        let d1: MinerHeartbeat = decode(&first.body);
        // `decode` ignores the flag/version, but `sequence` is read.
        let d2: MinerHeartbeat = decode(&exit.body);
        assert!(d2.sequence > d1.sequence);
    }

    #[tokio::test]
    async fn a_metrics_failure_aborts_the_build_and_does_not_burn_a_sequence() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::failing()));
        assert!(matches!(
            b.build(&mut seq).await,
            Err(MinerAgentError::HeartbeatBuild("metrics"))
        ));
        // The metric read failed before the sequence was drawn — the
        // counter is untouched, so no number is wasted.
        assert_eq!(seq.last(), 0);
    }

    /// The body's top-level `(key, value)` map — test helper.
    fn body_map(body: &[u8]) -> Vec<(String, ciborium::value::Value)> {
        let v: ciborium::value::Value = ciborium::de::from_reader(body).unwrap();
        match v {
            ciborium::value::Value::Map(e) => e
                .into_iter()
                .map(|(k, v)| match k {
                    ciborium::value::Value::Text(t) => (t, v),
                    _ => panic!("non-text key"),
                })
                .collect(),
            _ => panic!("body is not a CBOR map"),
        }
    }

    fn int(map: &[(String, ciborium::value::Value)], key: &str) -> Option<i128> {
        map.iter().find(|(k, _)| k == key).map(|(_, v)| match v {
            ciborium::value::Value::Integer(i) => (*i).into(),
            _ => panic!("{key} is not an integer"),
        })
    }

    fn declarer(asids: crate::sev_asid::AsidUsage) -> CapacityDeclarer {
        CapacityDeclarer {
            cvm_cpu_budget: 44,
            cvm_memory_mb_budget: 120_000,
            asids: Arc::new(crate::sev_asid::FixedAsidSource(asids)),
        }
    }

    struct FixedDisk(DiskReading);
    impl DiskSource for FixedDisk {
        fn read(&self) -> DiskReading {
            self.0
        }
    }

    fn disk_declarer(reading: DiskReading) -> DiskDeclarer {
        DiskDeclarer {
            cvm_disk_gb_budget: 3_000,
            source: Arc::new(FixedDisk(reading)),
        }
    }

    #[tokio::test]
    async fn with_the_disk_declaration_the_periodic_heartbeat_is_v4() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()))
            .with_capacity_declaration(declarer(crate::sev_asid::AsidUsage {
                capacity: 99,
                used: 2,
            }))
            .with_disk_declaration(disk_declarer(DiskReading {
                data_total_gb: 3_500,
                data_available_gb: 2_900,
                staging_available_gb: 400,
            }));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(4));
        assert_eq!(map.len(), 19);
        assert_eq!(int(&map, "cvm_cpu_budget"), Some(44));
        assert_eq!(int(&map, "cvm_disk_gb_budget"), Some(3_000));
        assert_eq!(int(&map, "data_disk_total_gb"), Some(3_500));
        assert_eq!(int(&map, "data_disk_available_gb"), Some(2_900));
        assert_eq!(int(&map, "staging_disk_available_gb"), Some(400));
    }

    #[tokio::test]
    async fn the_disk_declaration_alone_does_not_change_the_version() {
        // v4 is a superset of v3: without the capacity declarer the
        // builder stays v1 (the config refuses this combination anyway).
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()))
            .with_disk_declaration(disk_declarer(DiskReading::default()));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(1));
    }

    #[tokio::test]
    async fn an_incoherent_disk_reading_is_declared_unknown_not_fatal() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()))
            .with_capacity_declaration(declarer(crate::sev_asid::AsidUsage::default()))
            .with_disk_declaration(disk_declarer(DiskReading {
                data_total_gb: 100,
                data_available_gb: 101,
                staging_available_gb: 7,
            }));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(4));
        assert_eq!(int(&map, "data_disk_total_gb"), Some(0));
        assert_eq!(int(&map, "data_disk_available_gb"), Some(0));
        assert_eq!(int(&map, "staging_disk_available_gb"), Some(7));
        assert_eq!(int(&map, "cvm_disk_gb_budget"), Some(3_000));
    }

    #[test]
    fn statvfs_disk_source_reads_a_real_filesystem() {
        let dir = tempdir().unwrap();
        let r = StatvfsDiskSource {
            data_root: dir.path().to_path_buf(),
            staging_root: dir.path().to_path_buf(),
        }
        .read();
        assert!(r.data_total_gb >= r.data_available_gb);
        // No disks and nothing reserved beyond a concurrent test's churn:
        // the same filesystem, within a (rounded) GiB.
        assert!(r.staging_available_gb.abs_diff(r.data_available_gb) <= 2);
        // An unreadable root is unknown, not an error.
        let gone = StatvfsDiskSource {
            data_root: dir.path().join("missing"),
            staging_root: dir.path().join("missing"),
        }
        .read();
        assert_eq!(gone, DiskReading::default());
    }

    #[test]
    fn the_declared_available_space_is_net_of_the_disks_promises() {
        let dir = tempdir().unwrap();
        let (_, free) = crate::lifecycle::disk_space::fs_bytes(dir.path()).unwrap();
        let data = crate::lifecycle::data_disk::data_dir(dir.path());
        std::fs::create_dir_all(&data).unwrap();
        let f = std::fs::File::create(data.join("vm-a.img")).unwrap();
        f.set_len(free.saturating_sub(2 << 30)).unwrap();
        let r = StatvfsDiskSource {
            data_root: dir.path().to_path_buf(),
            staging_root: dir.path().to_path_buf(),
        }
        .read();
        // Raw `f_bavail` did not move (the disk is sparse); the declared
        // figure did.
        assert!(r.data_available_gb <= 2, "{r:?}");
        assert!(r.staging_available_gb > 2 || free < (3 << 30), "{r:?}");
    }

    struct FixedHostHealth(HostHealthDeclaration);
    #[async_trait::async_trait]
    impl HostHealthSource for FixedHostHealth {
        async fn read(&self) -> HostHealthDeclaration {
            self.0
        }
    }

    #[tokio::test]
    async fn with_the_host_health_source_the_periodic_heartbeat_is_v5() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()))
            .with_capacity_declaration(declarer(crate::sev_asid::AsidUsage {
                capacity: 99,
                used: 4,
            }))
            .with_disk_declaration(disk_declarer(DiskReading {
                data_total_gb: 3_500,
                data_available_gb: 2_900,
                staging_available_gb: 400,
            }))
            .with_host_health(Arc::new(FixedHostHealth(HostHealthDeclaration {
                snp_enabled: true,
                cpus_offline: 24,
                snp_launches_since_boot: 97,
                df_flush_failures: 3,
            })));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(5));
        assert_eq!(map.len(), 23);
        assert_eq!(int(&map, "asid_used"), Some(4));
        assert_eq!(int(&map, "data_disk_total_gb"), Some(3_500));
        assert_eq!(int(&map, "cpus_offline"), Some(24));
        assert_eq!(int(&map, "snp_launches_since_boot"), Some(97));
        assert_eq!(int(&map, "df_flush_failures"), Some(3));
        let snp = map
            .iter()
            .find(|(k, _)| k == "snp_enabled")
            .map(|(_, v)| v.clone());
        assert_eq!(snp, Some(ciborium::value::Value::Bool(true)));
    }

    fn v5_builder() -> HeartbeatBuilder {
        builder(Arc::new(MockMetricsSource::default()))
            .with_capacity_declaration(declarer(crate::sev_asid::AsidUsage {
                capacity: 99,
                used: 4,
            }))
            .with_disk_declaration(disk_declarer(DiskReading {
                data_total_gb: 3_500,
                data_available_gb: 2_900,
                staging_available_gb: 400,
            }))
            .with_host_health(Arc::new(FixedHostHealth(HostHealthDeclaration {
                snp_enabled: true,
                cpus_offline: 0,
                snp_launches_since_boot: 7,
                df_flush_failures: 0,
            })))
    }

    fn text(map: &[(String, ciborium::value::Value)], key: &str) -> Option<String> {
        map.iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| match v {
                ciborium::value::Value::Text(t) => Some(t.clone()),
                _ => None,
            })
    }

    #[tokio::test]
    async fn with_the_agent_version_the_periodic_heartbeat_is_v6() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = v5_builder().with_agent_version(crate::release::RELEASE_TAG.to_string());
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(6));
        assert_eq!(map.len(), 24);
        assert_eq!(
            text(&map, "agent_version").as_deref(),
            Some(crate::release::RELEASE_TAG)
        );
        assert_eq!(int(&map, "snp_launches_since_boot"), Some(7));
        assert_eq!(int(&map, "asid_used"), Some(4));
    }

    #[tokio::test]
    async fn without_the_agent_version_the_heartbeat_stays_v5() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let map = body_map(&v5_builder().build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(5));
        assert_eq!(text(&map, "agent_version"), None);
    }

    #[tokio::test]
    async fn a_malformed_release_tag_degrades_to_v5_instead_of_failing() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        for bad in ["", "v1 2", "x".repeat(33).as_str()] {
            let b = v5_builder().with_agent_version(bad.to_string());
            let map = body_map(&b.build(&mut seq).await.unwrap().body);
            assert_eq!(int(&map, "schema_version"), Some(5), "{bad:?}");
        }
    }

    struct FixedStorage(hippius_types::storage_report::StorageReport);
    impl StorageSource for FixedStorage {
        fn read(&self) -> hippius_types::storage_report::StorageReport {
            self.0.clone()
        }
    }

    fn one_pool_report() -> hippius_types::storage_report::StorageReport {
        use hippius_types::storage_report::{DiskPoolReport, PoolClass, PoolState, StorageReport};
        StorageReport {
            disk_pools: vec![DiskPoolReport {
                id: "default".into(),
                class: PoolClass::Undeclared,
                total_gb: 3_500,
                available_gb: 2_900,
                budget_gb: 3_000,
                committed_gb: 80,
                os_disks: true,
                state: PoolState::Active,
                error: String::new(),
            }],
            dedicated_disks: Vec::new(),
            storage_config_revision: 0,
        }
    }

    #[tokio::test]
    async fn with_the_storage_report_the_periodic_heartbeat_is_v7() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(FixedStorage(one_pool_report())));
        let signed = b.build(&mut seq).await.unwrap();
        let map = body_map(&signed.body);
        assert_eq!(int(&map, "schema_version"), Some(7));
        assert_eq!(map.len(), 27);
        assert_eq!(int(&map, "storage_config_revision"), Some(0));
        // The v4 scalars still ride along, unchanged.
        assert_eq!(int(&map, "data_disk_total_gb"), Some(3_500));
        // The report decodes back exactly.
        let v: ciborium::value::Value = ciborium::de::from_reader(signed.body.as_slice()).unwrap();
        let ciborium::value::Value::Map(entries) = v else {
            panic!("not a map")
        };
        assert_eq!(
            hippius_types::storage_report::StorageReport::from_entries(&entries).unwrap(),
            one_pool_report()
        );
    }

    #[tokio::test]
    async fn a_storage_report_the_schema_refuses_degrades_to_v6() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let mut bad = one_pool_report();
        bad.disk_pools.clear();
        let b = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(FixedStorage(bad)));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(6));
    }

    /// A storage read that blocks until the test releases it.
    struct StuckStorage(std::sync::Mutex<std::sync::mpsc::Receiver<()>>);
    impl StorageSource for StuckStorage {
        fn read(&self) -> hippius_types::storage_report::StorageReport {
            let _ = self.0.lock().unwrap().recv();
            one_pool_report()
        }
    }

    #[tokio::test]
    async fn a_stuck_storage_read_degrades_to_v6_instead_of_holding_the_heartbeat() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let (release, stuck) = std::sync::mpsc::channel();
        let b = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(StuckStorage(std::sync::Mutex::new(stuck))));
        let b = HeartbeatBuilder {
            storage_timeout: std::time::Duration::from_millis(50),
            ..b
        };
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(6));
        // While the stuck read runs, the next build starts no second one.
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(6));
        release.send(()).unwrap();
        // Once it returns, the report is read again.
        for _ in 0..200 {
            if !b
                .storage_inflight
                .load(std::sync::atomic::Ordering::Acquire)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!b
            .storage_inflight
            .load(std::sync::atomic::Ordering::Acquire));
        release.send(()).unwrap();
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(7));
    }

    #[tokio::test]
    async fn the_storage_report_without_an_agent_version_stays_v5() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = v5_builder().with_storage_report(Arc::new(FixedStorage(one_pool_report())));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(5));
    }

    struct FixedHostSoftware(hippius_types::heartbeat::HostSoftwareDeclaration);
    impl HostSoftwareSource for FixedHostSoftware {
        fn read(&self) -> hippius_types::heartbeat::HostSoftwareDeclaration {
            self.0.clone()
        }
    }

    fn host_software() -> hippius_types::heartbeat::HostSoftwareDeclaration {
        hippius_types::heartbeat::HostSoftwareDeclaration {
            kernel_release: "6.8.0-147-generic".into(),
            os: "Ubuntu 26.04 LTS".into(),
            os_version_id: "26.04".into(),
        }
    }

    #[tokio::test]
    async fn with_the_host_software_the_periodic_heartbeat_is_v8() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(FixedStorage(one_pool_report())))
            .with_host_software(Arc::new(FixedHostSoftware(host_software())));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(8));
        assert_eq!(map.len(), 30);
        assert_eq!(
            text(&map, "host_kernel_release").as_deref(),
            Some("6.8.0-147-generic")
        );
        assert_eq!(text(&map, "host_os").as_deref(), Some("Ubuntu 26.04 LTS"));
        assert_eq!(text(&map, "host_os_version_id").as_deref(), Some("26.04"));
        assert_eq!(text(&map, "agent_version").as_deref(), Some("v1.2.3"));
        assert_eq!(int(&map, "storage_config_revision"), Some(0));
    }

    #[tokio::test]
    async fn host_software_the_schema_refuses_degrades_to_v7() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let mut bad = host_software();
        bad.os = "x".repeat(hippius_types::heartbeat::MAX_HOST_SOFTWARE_LEN + 1);
        let b = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(FixedStorage(one_pool_report())))
            .with_host_software(Arc::new(FixedHostSoftware(bad)));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(7));
        assert_eq!(text(&map, "host_os"), None);
    }

    #[tokio::test]
    async fn host_software_without_a_storage_report_stays_v6() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let mut bad_storage = one_pool_report();
        bad_storage.disk_pools.clear();
        for b in [
            v5_builder()
                .with_agent_version("v1.2.3".into())
                .with_host_software(Arc::new(FixedHostSoftware(host_software()))),
            v5_builder()
                .with_agent_version("v1.2.3".into())
                .with_storage_report(Arc::new(FixedStorage(bad_storage.clone())))
                .with_host_software(Arc::new(FixedHostSoftware(host_software()))),
        ] {
            let map = body_map(&b.build(&mut seq).await.unwrap().body);
            assert_eq!(int(&map, "schema_version"), Some(6));
        }
    }

    #[tokio::test]
    async fn the_real_host_software_source_builds_a_valid_v8() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        std::fs::write(dir.path().join("osrelease"), "6.8.0-147-generic\n").unwrap();
        std::fs::write(
            dir.path().join("os-release"),
            "PRETTY_NAME=\"Ubuntu\u{1b}[2J 26.04\"\nVERSION_ID=\"26.04\"\n",
        )
        .unwrap();
        let source = super::super::host_software::SysHostSoftwareSource {
            kernel_release: dir.path().join("osrelease"),
            os_release: vec![dir.path().join("os-release")],
        };
        let b = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(FixedStorage(one_pool_report())))
            .with_host_software(Arc::new(source));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(8));
        assert_eq!(text(&map, "host_os").as_deref(), Some("Ubuntu?[2J 26.04"));
    }

    struct FixedFirmwares(Vec<hippius_types::guest_firmware::GuestFirmware>);
    impl GuestFirmwareSource for FixedFirmwares {
        fn read(&self) -> Vec<hippius_types::guest_firmware::GuestFirmware> {
            self.0.clone()
        }
    }

    fn firmware(path: &str) -> hippius_types::guest_firmware::GuestFirmware {
        hippius_types::guest_firmware::GuestFirmware {
            path: path.into(),
            sha256: "ab".repeat(32),
        }
    }

    fn v8_builder() -> HeartbeatBuilder {
        v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(FixedStorage(one_pool_report())))
            .with_host_software(Arc::new(FixedHostSoftware(host_software())))
    }

    /// v8/v9 configured WITHOUT a storage report: they ride on vali's
    /// "storage not reported" marker, gated on `capability`.
    fn marker_builder(capability: &crate::heartbeat::StorageMarkerCapability) -> HeartbeatBuilder {
        v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_host_software(Arc::new(FixedHostSoftware(host_software())))
            .with_guest_firmwares(Arc::new(FixedFirmwares(vec![firmware(
                "/var/lib/hippius-miner/ovmf.fd",
            )])))
            .with_storage_marker(capability.clone())
    }

    const ANNOUNCED: &[u8] =
        br#"{"created":true,"capabilities":["heartbeat-storage-not-reported"]}"#;

    #[tokio::test]
    async fn a_vali_that_does_not_announce_the_marker_never_gets_it() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let capability = crate::heartbeat::StorageMarkerCapability::new();
        let b = marker_builder(&capability);
        // Nothing heard from vali yet, then today's response (no field).
        for body in [None, Some(&br#"{"created":true}"#[..])] {
            if let Some(body) = body {
                capability.observe(body);
            }
            let map = body_map(&b.build(&mut seq).await.unwrap().body);
            assert_eq!(int(&map, "schema_version"), Some(6));
            assert_eq!(int(&map, "storage_config_revision"), None);
            assert!(firmware_paths(&map).is_none());
        }
    }

    #[tokio::test]
    async fn once_vali_announces_it_the_v9_parts_ride_on_the_marker() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let capability = crate::heartbeat::StorageMarkerCapability::new();
        let b = marker_builder(&capability);
        capability.observe(ANNOUNCED);
        let signed = b.build(&mut seq).await.unwrap();
        let map = body_map(&signed.body);
        assert_eq!(int(&map, "schema_version"), Some(9));
        assert_eq!(
            int(&map, "storage_config_revision"),
            Some(i128::from(u64::MAX))
        );
        assert_eq!(
            firmware_paths(&map),
            Some(vec!["/var/lib/hippius-miner/ovmf.fd".to_string()])
        );
        // The wire storage part is exactly the marker.
        let entries: Vec<_> = map
            .iter()
            .map(|(k, v)| (ciborium::value::Value::Text(k.clone()), v.clone()))
            .collect();
        assert_eq!(
            hippius_types::storage_report::StorageReport::from_entries(&entries).unwrap(),
            crate::heartbeat::storage_marker::not_reported()
        );
        // A vali rolled back below #1980 stops announcing: back to v6.
        capability.observe(br#"{"created":true}"#);
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(6));
    }

    #[tokio::test]
    async fn a_configured_storage_report_is_never_replaced_by_the_marker() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let capability = crate::heartbeat::StorageMarkerCapability::new();
        capability.observe(ANNOUNCED);
        let b = v8_builder().with_storage_marker(capability.clone());
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(8));
        assert_eq!(int(&map, "storage_config_revision"), Some(0));
        // …nor when that report fails: v6, never the marker.
        let failing = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(FixedStorage(
                hippius_types::storage_report::StorageReport {
                    disk_pools: Vec::new(),
                    dedicated_disks: Vec::new(),
                    storage_config_revision: 0,
                },
            )))
            .with_host_software(Arc::new(FixedHostSoftware(host_software())))
            .with_storage_marker(capability);
        let map = body_map(&failing.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(6));
    }

    #[tokio::test]
    async fn the_marker_without_host_software_is_v6() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let capability = crate::heartbeat::StorageMarkerCapability::new();
        capability.observe(ANNOUNCED);
        let mut bad = host_software();
        bad.os = "x".repeat(hippius_types::heartbeat::MAX_HOST_SOFTWARE_LEN + 1);
        let b = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_host_software(Arc::new(FixedHostSoftware(bad)))
            .with_storage_marker(capability);
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(6));
    }

    fn firmware_paths(map: &[(String, ciborium::value::Value)]) -> Option<Vec<String>> {
        map.iter()
            .find(|(k, _)| k == "guest_firmwares")
            .map(|(_, v)| match v {
                ciborium::value::Value::Array(items) => items
                    .iter()
                    .map(|item| match item {
                        ciborium::value::Value::Map(e) => e
                            .iter()
                            .find_map(|(k, v)| match (k, v) {
                                (
                                    ciborium::value::Value::Text(k),
                                    ciborium::value::Value::Text(v),
                                ) if k == "path" => Some(v.clone()),
                                _ => None,
                            })
                            .unwrap(),
                        _ => panic!("firmware is not a map"),
                    })
                    .collect(),
                _ => panic!("guest_firmwares is not an array"),
            })
    }

    #[tokio::test]
    async fn with_guest_firmwares_the_periodic_heartbeat_is_v9() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = v8_builder().with_guest_firmwares(Arc::new(FixedFirmwares(vec![
            firmware("/var/lib/hippius-miner/ovmf-static-acpi.fd"),
            firmware("/var/lib/hippius-miner/ovmf.fd"),
        ])));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(9));
        assert_eq!(map.len(), 31);
        assert_eq!(
            firmware_paths(&map).unwrap(),
            vec![
                "/var/lib/hippius-miner/ovmf-static-acpi.fd".to_string(),
                "/var/lib/hippius-miner/ovmf.fd".to_string(),
            ]
        );
        assert_eq!(text(&map, "host_os").as_deref(), Some("Ubuntu 26.04 LTS"));
    }

    #[tokio::test]
    async fn no_firmware_is_still_a_v9_with_an_empty_list() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = v8_builder().with_guest_firmwares(Arc::new(FixedFirmwares(Vec::new())));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(9));
        assert_eq!(firmware_paths(&map), Some(Vec::new()));
    }

    #[tokio::test]
    async fn a_firmware_list_the_schema_refuses_degrades_to_v8() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let nine: Vec<_> = (0..=hippius_types::guest_firmware::MAX_GUEST_FIRMWARES)
            .map(|i| firmware(&format!("/f/ovmf-{i}.fd")))
            .collect();
        for list in [
            nine,
            vec![firmware("/b.fd"), firmware("/a.fd")],
            vec![firmware("relative.fd")],
        ] {
            let b = v8_builder().with_guest_firmwares(Arc::new(FixedFirmwares(list)));
            let map = body_map(&b.build(&mut seq).await.unwrap().body);
            assert_eq!(int(&map, "schema_version"), Some(8));
            assert_eq!(firmware_paths(&map), None);
        }
    }

    #[tokio::test]
    async fn guest_firmwares_without_the_host_software_never_emit_v9() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let src = || Arc::new(FixedFirmwares(vec![firmware("/a.fd")]));
        for (b, version) in [
            (
                v5_builder()
                    .with_agent_version("v1.2.3".into())
                    .with_storage_report(Arc::new(FixedStorage(one_pool_report())))
                    .with_guest_firmwares(src()),
                7,
            ),
            (
                v5_builder()
                    .with_agent_version("v1.2.3".into())
                    .with_guest_firmwares(src()),
                6,
            ),
        ] {
            let map = body_map(&b.build(&mut seq).await.unwrap().body);
            assert_eq!(int(&map, "schema_version"), Some(version));
        }
    }

    #[tokio::test]
    async fn a_slow_firmware_read_degrades_to_v8() {
        struct Slow;
        impl GuestFirmwareSource for Slow {
            fn read(&self) -> Vec<hippius_types::guest_firmware::GuestFirmware> {
                std::thread::sleep(std::time::Duration::from_millis(300));
                Vec::new()
            }
        }
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let mut b = v8_builder().with_guest_firmwares(Arc::new(Slow));
        b.storage_timeout = std::time::Duration::from_millis(100);
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(8));
        // The read still running blocks the next beat's read too: v8 again.
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(8));
    }

    #[tokio::test]
    async fn the_real_firmware_source_builds_a_valid_v9() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let fw = dir.path().join("fw");
        std::fs::create_dir(&fw).unwrap();
        std::fs::write(fw.join("ovmf.fd"), b"legacy").unwrap();
        let glob = super::super::guest_firmware::FirmwareGlob::parse(&format!(
            "{}/ovmf*.fd",
            fw.display()
        ))
        .unwrap();
        let b = v8_builder().with_guest_firmwares(Arc::new(
            super::super::guest_firmware::FileGuestFirmwareSource::new(vec![glob]),
        ));
        let signed = b.build(&mut seq).await.unwrap();
        let map = body_map(&signed.body);
        assert_eq!(int(&map, "schema_version"), Some(9));
        assert_eq!(
            firmware_paths(&map).unwrap(),
            vec![format!("{}/ovmf.fd", fw.display())]
        );
    }

    #[test]
    fn the_v4_disk_figures_are_the_default_pools_alone() {
        use crate::config::{
            PoolClassConfig, StorageDesiredStateConfig, StoragePoolConfig, StorageSection,
        };
        let dir = tempdir().unwrap();
        let hdd = tempdir().unwrap();
        let pool = |id: &str, path: &std::path::Path, budget_gb: u64| StoragePoolConfig {
            id: id.into(),
            path: path.to_path_buf(),
            class: PoolClassConfig::Hdd,
            budget_gb,
            os_disks: true,
            state: StorageDesiredStateConfig::Active,
        };
        let pools = crate::storage::StoragePools::from_config(
            &StorageSection {
                data_disk_root: dir.path().to_path_buf(),
                state_disk_root: dir.path().to_path_buf(),
                pools: vec![
                    pool("default", dir.path(), 3000),
                    pool("hdd0", hdd.path(), 9000),
                ],
                dedicated_disks: Vec::new(),
            },
            3000,
        );
        let reporter = crate::storage::StorageReporter::new(
            Arc::new(crate::storage::state::StorageState::with_pools(pools)),
            dir.path().to_path_buf(),
        );
        let reading = StatvfsDiskSource {
            data_root: dir.path().to_path_buf(),
            staging_root: dir.path().to_path_buf(),
        }
        .read();
        let reports = reporter.pool_reports();
        let default = reports.iter().find(|p| p.id == "default").unwrap();
        assert!(reading.data_total_gb > 0);
        assert_eq!(reading.data_total_gb, default.total_gb);
    }

    #[tokio::test]
    async fn the_real_reporter_on_an_implicit_pool_builds_a_valid_v7() {
        // The production reporter over a temp data root with no
        // `[[storage.pools]]` and no dedicated disks.
        let dir = tempdir().unwrap();
        let pools = Arc::new(crate::storage::StoragePools::implicit(
            dir.path().to_path_buf(),
            0,
        ));
        let reporter = crate::storage::StorageReporter::new(
            Arc::new(crate::storage::state::StorageState::with_pools(
                (*pools).clone(),
            )),
            dir.path().to_path_buf(),
        );
        let report = reporter.report();
        assert_eq!(report.validate(), Ok(()));
        assert_eq!(report.disk_pools.len(), 1);
        let pool = &report.disk_pools[0];
        assert_eq!(pool.id, "default");
        assert_eq!(pool.state, hippius_types::storage_report::PoolState::Active);
        assert!(pool.total_gb > 0 || pool.available_gb == 0);
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = v5_builder()
            .with_agent_version("v1.2.3".into())
            .with_storage_report(Arc::new(reporter));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(7));
    }

    #[tokio::test]
    async fn the_agent_version_without_the_host_health_source_stays_v4() {
        // v6 is a superset of v5: no version jump (the config refuses this).
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()))
            .with_capacity_declaration(declarer(crate::sev_asid::AsidUsage::default()))
            .with_disk_declaration(disk_declarer(DiskReading::default()))
            .with_agent_version("v1.2.3".into());
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(4));
    }

    #[tokio::test]
    async fn the_host_health_source_without_the_disk_declaration_stays_v3() {
        // v5 is a superset of v4: without the disk declarer the builder
        // does not jump a version (the config refuses this anyway).
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default()))
            .with_capacity_declaration(declarer(crate::sev_asid::AsidUsage::default()))
            .with_host_health(Arc::new(FixedHostHealth(HostHealthDeclaration::default())));
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(3));
    }

    #[tokio::test]
    async fn without_the_capacity_flag_the_periodic_heartbeat_stays_v1() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let signed = builder(Arc::new(MockMetricsSource::default()))
            .build(&mut seq)
            .await
            .unwrap();
        let map = body_map(&signed.body);
        assert_eq!(int(&map, "schema_version"), Some(1));
        assert_eq!(map.len(), 10);
        for key in [
            "cvm_cpu_budget",
            "cvm_memory_mb_budget",
            "asid_capacity",
            "asid_used",
        ] {
            assert_eq!(int(&map, key), None, "{key} leaked into a v1 heartbeat");
        }
    }

    #[tokio::test]
    async fn with_the_capacity_declaration_the_periodic_heartbeat_is_v3() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default())).with_capacity_declaration(
            declarer(crate::sev_asid::AsidUsage {
                capacity: 99,
                used: 2,
            }),
        );
        let signed = b.build(&mut seq).await.unwrap();
        let map = body_map(&signed.body);
        assert_eq!(int(&map, "schema_version"), Some(3));
        assert_eq!(map.len(), 15);
        assert_eq!(int(&map, "cvm_cpu_budget"), Some(44));
        assert_eq!(int(&map, "cvm_memory_mb_budget"), Some(120_000));
        assert_eq!(int(&map, "asid_capacity"), Some(99));
        assert_eq!(int(&map, "asid_used"), Some(2));
        assert!(map
            .iter()
            .any(|(k, v)| k == "graceful_exit_requested"
                && *v == ciborium::value::Value::Bool(false)));
    }

    #[tokio::test]
    async fn an_incoherent_asid_reading_is_declared_unknown_not_fatal() {
        // used > capacity would fail the schema's own validation; the
        // heartbeat must still go out, with the pair declared unknown.
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default())).with_capacity_declaration(
            declarer(crate::sev_asid::AsidUsage {
                capacity: 99,
                used: 100,
            }),
        );
        let map = body_map(&b.build(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(3));
        assert_eq!(int(&map, "asid_capacity"), Some(0));
        assert_eq!(int(&map, "asid_used"), Some(0));
        assert_eq!(int(&map, "cvm_cpu_budget"), Some(44));
    }

    #[tokio::test]
    async fn graceful_exit_stays_v2_even_with_the_capacity_declaration() {
        let dir = tempdir().unwrap();
        let mut seq = SequenceStore::open(&dir.path().join("hb.seq")).unwrap();
        let b = builder(Arc::new(MockMetricsSource::default())).with_capacity_declaration(
            declarer(crate::sev_asid::AsidUsage {
                capacity: 99,
                used: 2,
            }),
        );
        let map = body_map(&b.build_graceful_exit(&mut seq).await.unwrap().body);
        assert_eq!(int(&map, "schema_version"), Some(2));
        assert_eq!(map.len(), 11);
    }

    /// Decode an inner heartbeat body — test helper.
    fn decode(body: &[u8]) -> MinerHeartbeat {
        let v: ciborium::value::Value = ciborium::de::from_reader(body).unwrap();
        let entries = match v {
            ciborium::value::Value::Map(e) => e,
            _ => panic!("body is not a CBOR map"),
        };
        let get_int = |key: &str| -> i128 {
            for (k, val) in &entries {
                if matches!(k, ciborium::value::Value::Text(t) if t == key) {
                    if let ciborium::value::Value::Integer(i) = val {
                        return (*i).into();
                    }
                }
            }
            panic!("missing integer field {key}");
        };
        let sequence = get_int("sequence") as u64;
        let timestamp_unix = get_int("timestamp_unix") as i64;
        let vm_count_running = get_int("vm_count_running") as u32;
        let vm_count_total = get_int("vm_count_total") as u32;
        let cpu_load_1m_centi = get_int("cpu_load_1m_centi") as u32;
        let memory_total_mib = get_int("memory_total_mib") as u32;
        let memory_available_mib = get_int("memory_available_mib") as u32;
        let schema_version = get_int("schema_version") as u8;
        let mut miner_id = String::new();
        for (k, val) in &entries {
            if matches!(k, ciborium::value::Value::Text(t) if t == "miner_id") {
                if let ciborium::value::Value::Text(t) = val {
                    miner_id = t.clone();
                }
            }
        }
        MinerHeartbeat {
            schema_version,
            miner_id,
            timestamp_unix,
            sequence,
            vm_count_running,
            vm_count_total,
            cpu_load_1m_centi,
            memory_total_mib,
            memory_available_mib,
            domain: DOMAIN.to_string(),
            graceful_exit_requested: false,
            cvm_cpu_budget: 0,
            cvm_memory_mb_budget: 0,
            asid_capacity: 0,
            asid_used: 0,
            disk: DiskDeclaration::default(),
            host_health: HostHealthDeclaration::default(),
            agent_version: String::new(),
            storage: Default::default(),
            host_software: Default::default(),
            guest_firmwares: Vec::new(),
        }
    }
}
