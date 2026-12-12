//! What a `v9` heartbeat advertises about the guest firmwares (OVMF
//! images) this host holds: each matching file's path and the SHA-256 of
//! its bytes (docs/design/guest-upgrade-firmware-target.md §7.2).
//!
//! A non-authoritative availability hint for vali, never a security input: the
//! KBS and the launch-digest recompute still decide what a VM may boot.
//!
//! The agent only READS these files. It never writes, moves or deletes
//! one: each is opened read-only, hashed, and closed. A hash is cached by
//! `(dev, inode, size, mtime)`, so a heartbeat re-hashes only a file that
//! changed. An unreadable or oversized file, or one whose path the wire
//! schema would refuse, is left out; it never fails the heartbeat. At most
//! [`MAX_GUEST_FIRMWARES`] files are advertised, the first ones by path.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hippius_types::guest_firmware::{
    is_valid_guest_firmware_path, GuestFirmware, MAX_GUEST_FIRMWARES,
};
use sha2::{Digest, Sha256};

/// The default `[heartbeat] guest_firmware_globs`.
pub const DEFAULT_GUEST_FIRMWARE_GLOB: &str = "/var/lib/hippius-miner/ovmf*.fd";

/// At most this many globs in `[heartbeat] guest_firmware_globs`.
pub const MAX_GUEST_FIRMWARE_GLOBS: usize = 8;

/// A file larger than this is not a firmware image (OVMF is a few MiB);
/// it is left out instead of hashed.
pub const MAX_GUEST_FIRMWARE_BYTES: u64 = 64 * 1024 * 1024;

/// The seam the `v9` list is read through.
pub trait GuestFirmwareSource: Send + Sync {
    /// The advertised firmwares: well-formed, sorted by path, unique, at
    /// most [`MAX_GUEST_FIRMWARES`]. Never fails: an unreadable file is
    /// left out, and an empty list is a valid report.
    fn read(&self) -> Vec<GuestFirmware>;
}

/// One `[heartbeat] guest_firmware_globs` entry: an absolute directory and
/// a file-name pattern with at most one `*` (any run of characters).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareGlob {
    dir: PathBuf,
    prefix: String,
    /// `None` when the pattern has no `*` and must match exactly.
    suffix: Option<String>,
}

impl FirmwareGlob {
    /// Parse a glob: an absolute path whose LAST component may hold one
    /// `*`. `Err` carries a stable config-error class.
    pub fn parse(glob: &str) -> Result<Self, &'static str> {
        if !glob.starts_with('/') {
            return Err("heartbeat.guest_firmware_globs-not-absolute");
        }
        let (dir, name) = glob
            .rsplit_once('/')
            .ok_or("heartbeat.guest_firmware_globs-not-absolute")?;
        let dir = if dir.is_empty() { "/" } else { dir };
        if name.is_empty() || dir.contains('*') || name.matches('*').count() > 1 {
            return Err("heartbeat.guest_firmware_globs-bad-pattern");
        }
        if dir.split('/').any(|s| s == "..") || name == ".." {
            return Err("heartbeat.guest_firmware_globs-bad-pattern");
        }
        let (prefix, suffix) = match name.split_once('*') {
            Some((p, s)) => (p.to_string(), Some(s.to_string())),
            None => (name.to_string(), None),
        };
        Ok(Self {
            dir: PathBuf::from(dir),
            prefix,
            suffix,
        })
    }

    fn matches(&self, name: &str) -> bool {
        match &self.suffix {
            None => name == self.prefix,
            Some(suffix) => {
                name.len() >= self.prefix.len() + suffix.len()
                    && name.starts_with(&self.prefix)
                    && name.ends_with(suffix.as_str())
            }
        }
    }

    /// The matching paths in the directory; none when it cannot be read.
    fn candidates(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                self.matches(&name).then(|| self.dir.join(name))
            })
            .collect()
    }
}

/// The identity of a file's contents for the cache: a different value
/// means the file may have changed and is re-hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl FileKey {
    fn of(meta: &std::fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        }
    }
}

/// `true` when `path` still names the file identified by `key`. The
/// descriptor's own metadata cannot see a file renamed over the path (it
/// still points at the old inode), so the path is stat'ed again.
fn path_still_is(path: &Path, key: FileKey) -> bool {
    std::fs::metadata(path).is_ok_and(|m| FileKey::of(&m) == key)
}

/// Production [`GuestFirmwareSource`]: the regular files matching the
/// configured globs, hashed with a cache keyed by file identity
/// `(dev, inode, size, mtime)`.
#[derive(Debug)]
pub struct FileGuestFirmwareSource {
    globs: Vec<FirmwareGlob>,
    cache: Mutex<HashMap<FileKey, String>>,
    /// Counts actual hashes (cache misses), for the tests.
    hashed: std::sync::atomic::AtomicU64,
}

impl FileGuestFirmwareSource {
    pub fn new(globs: Vec<FirmwareGlob>) -> Self {
        Self {
            globs,
            cache: Mutex::new(HashMap::new()),
            hashed: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// How many files this source has hashed (cache misses) so far.
    pub fn hash_count(&self) -> u64 {
        self.hashed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The identity and SHA-256 of `path`, from the cache when that
    /// identity was hashed before.
    /// `None` when it cannot be read, is not a regular file, is too large,
    /// or changed while it was hashed.
    fn sha256(
        &self,
        path: &Path,
        cache: &mut HashMap<FileKey, String>,
    ) -> Option<(FileKey, String)> {
        // Read-only open: `File::open` never creates, truncates or writes.
        let mut file = File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX_GUEST_FIRMWARE_BYTES {
            return None;
        }
        let key = FileKey::of(&meta);
        if let Some(sha) = cache.get(&key) {
            // Hashed before under this identity; the path must still name it.
            return path_still_is(path, key).then(|| (key, sha.clone()));
        }
        self.hashed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_GUEST_FIRMWARE_BYTES {
                return None;
            }
            hasher.update(&buf[..n]);
        }
        // A file rewritten in place while it was read hashes to bytes it
        // never held: leave it out this beat, and cache nothing.
        let after = file.metadata().ok()?;
        if FileKey::of(&after) != key || total != key.size {
            return None;
        }
        let sha = hex::encode(hasher.finalize());
        cache.insert(key, sha.clone());
        // A file renamed over the path while it was read: the bytes hashed
        // are no longer what the path holds. Keep the hash (it is right for
        // its inode) but do not advertise it for this path this beat.
        path_still_is(path, key).then_some((key, sha))
    }
}

impl GuestFirmwareSource for FileGuestFirmwareSource {
    fn read(&self) -> Vec<GuestFirmware> {
        let mut cache = match self.cache.lock() {
            Ok(c) => c,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Sorted and unique across globs, and only paths the wire accepts.
        let candidates: BTreeSet<String> = self
            .globs
            .iter()
            .flat_map(FirmwareGlob::candidates)
            .filter_map(|p| p.into_os_string().into_string().ok())
            .filter(|p| is_valid_guest_firmware_path(p))
            .collect();
        let mut out = Vec::new();
        let mut seen: Vec<FileKey> = Vec::new();
        let mut skipped = 0usize;
        for path in &candidates {
            if out.len() == MAX_GUEST_FIRMWARES {
                skipped += 1;
                continue;
            }
            if let Some((key, sha256)) = self.sha256(Path::new(path), &mut cache) {
                seen.push(key);
                out.push(GuestFirmware {
                    path: path.clone(),
                    sha256,
                });
            }
        }
        if skipped > 0 {
            eprintln!(
                "hippius-miner-agent: heartbeat: {skipped} more guest firmware file(s) match \
                 the globs; advertising the first {MAX_GUEST_FIRMWARES} by path"
            );
        }
        // Forget files that no longer match, so the cache stays bounded.
        cache.retain(|key, _| seen.contains(key));
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn source(dir: &Path, pattern: &str) -> FileGuestFirmwareSource {
        let glob = format!("{}/{pattern}", dir.display());
        FileGuestFirmwareSource::new(vec![FirmwareGlob::parse(&glob).unwrap()])
    }

    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn hashes_the_matching_files_sorted_by_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ovmf.fd"), b"fw-a").unwrap();
        std::fs::write(dir.path().join("ovmf-static-acpi.fd"), b"fw-b").unwrap();
        std::fs::write(dir.path().join("ovmf.fd.bak"), b"no").unwrap();
        std::fs::write(dir.path().join("other.fd"), b"no").unwrap();
        std::fs::create_dir(dir.path().join("ovmf-dir.fd")).unwrap();
        let list = source(dir.path(), "ovmf*.fd").read();
        let d = dir.path().display();
        assert_eq!(
            list,
            vec![
                GuestFirmware {
                    path: format!("{d}/ovmf-static-acpi.fd"),
                    sha256: sha(b"fw-b"),
                },
                GuestFirmware {
                    path: format!("{d}/ovmf.fd"),
                    sha256: sha(b"fw-a"),
                },
            ]
        );
        assert!(hippius_types::guest_firmware::validate(&list).is_ok());
    }

    #[test]
    fn caches_by_inode_and_mtime_and_rehashes_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ovmf.fd");
        std::fs::write(&file, b"v1").unwrap();
        let src = source(dir.path(), "ovmf*.fd");
        assert_eq!(src.read()[0].sha256, sha(b"v1"));
        assert_eq!(src.read()[0].sha256, sha(b"v1"));
        assert_eq!(src.hash_count(), 1, "an unchanged file is hashed once");

        // Same size, new bytes, new mtime: re-hashed.
        std::fs::write(&file, b"v2").unwrap();
        let f = File::options().write(true).open(&file).unwrap();
        f.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .unwrap();
        drop(f);
        assert_eq!(src.read()[0].sha256, sha(b"v2"));
        assert_eq!(src.hash_count(), 2);

        // Replaced by a new file (new inode): re-hashed.
        let tmp = dir.path().join("staging");
        std::fs::write(&tmp, b"v3-longer").unwrap();
        std::fs::rename(&tmp, &file).unwrap();
        assert_eq!(src.read()[0].sha256, sha(b"v3-longer"));
        assert_eq!(src.hash_count(), 3);
        assert_eq!(src.read()[0].sha256, sha(b"v3-longer"));
        assert_eq!(src.hash_count(), 3);
    }

    #[test]
    fn caps_the_list_at_eight_by_path() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..12 {
            std::fs::write(dir.path().join(format!("ovmf-{i:02}.fd")), [i as u8]).unwrap();
        }
        let src = source(dir.path(), "ovmf*.fd");
        let list = src.read();
        assert_eq!(list.len(), MAX_GUEST_FIRMWARES);
        assert!(list[0].path.ends_with("ovmf-00.fd"));
        assert!(list[7].path.ends_with("ovmf-07.fd"));
        assert_eq!(src.hash_count(), 8, "files past the cap are never hashed");
        assert!(hippius_types::guest_firmware::validate(&list).is_ok());
    }

    #[test]
    fn an_unreadable_file_is_left_out_and_the_cap_fills_from_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..9 {
            std::fs::write(dir.path().join(format!("ovmf-{i}.fd")), [i as u8]).unwrap();
        }
        // A dangling symlink sorts first and cannot be opened.
        std::os::unix::fs::symlink(
            dir.path().join("gone"),
            dir.path().join("ovmf-0-dangling.fd"),
        )
        .unwrap();
        let list = source(dir.path(), "ovmf*.fd").read();
        assert_eq!(list.len(), MAX_GUEST_FIRMWARES);
        assert!(list.iter().all(|f| !f.path.contains("dangling")));
    }

    #[test]
    fn a_missing_directory_or_no_match_is_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        assert!(source(&dir.path().join("absent"), "ovmf*.fd")
            .read()
            .is_empty());
        assert!(source(dir.path(), "ovmf*.fd").read().is_empty());
    }

    #[test]
    fn an_oversized_file_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let f = File::create(dir.path().join("ovmf-big.fd")).unwrap();
        f.set_len(MAX_GUEST_FIRMWARE_BYTES + 1).unwrap();
        drop(f);
        let src = source(dir.path(), "ovmf*.fd");
        assert!(src.read().is_empty());
        assert_eq!(src.hash_count(), 0);
    }

    #[test]
    fn a_path_the_schema_refuses_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ovmf ok.fd"), b"space").unwrap();
        std::fs::write(dir.path().join("ovmf.fd"), b"fine").unwrap();
        let list = source(dir.path(), "ovmf*.fd").read();
        assert_eq!(list.len(), 1);
        assert!(list[0].path.ends_with("/ovmf.fd"));
    }

    #[test]
    fn reads_a_read_only_file_and_never_changes_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ovmf.fd");
        std::fs::write(&file, b"rom").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let before = std::fs::metadata(&file).unwrap();
        let list = source(dir.path(), "ovmf*.fd").read();
        assert_eq!(list[0].sha256, sha(b"rom"));
        let after = std::fs::metadata(&file).unwrap();
        assert_eq!(FileKey::of(&before), FileKey::of(&after));
        assert_eq!(before.permissions().mode(), after.permissions().mode());
        assert_eq!(std::fs::read(&file).unwrap(), b"rom");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn several_globs_merge_sorted_and_unique() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ovmf.fd"), b"a").unwrap();
        std::fs::write(dir.path().join("fw-b.bin"), b"b").unwrap();
        let d = dir.path().display();
        let src = FileGuestFirmwareSource::new(vec![
            FirmwareGlob::parse(&format!("{d}/ovmf*.fd")).unwrap(),
            FirmwareGlob::parse(&format!("{d}/ovmf.fd")).unwrap(),
            FirmwareGlob::parse(&format!("{d}/fw-*.bin")).unwrap(),
        ]);
        let paths: Vec<_> = src.read().into_iter().map(|f| f.path).collect();
        assert_eq!(paths, vec![format!("{d}/fw-b.bin"), format!("{d}/ovmf.fd")]);
    }

    #[test]
    fn a_rename_or_a_hard_link_of_the_same_file_is_not_rehashed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ovmf-a.fd"), b"same").unwrap();
        let src = source(dir.path(), "ovmf*.fd");
        assert_eq!(src.read().len(), 1);
        std::fs::rename(dir.path().join("ovmf-a.fd"), dir.path().join("ovmf-b.fd")).unwrap();
        std::fs::hard_link(dir.path().join("ovmf-b.fd"), dir.path().join("ovmf-c.fd")).unwrap();
        let list = src.read();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|f| f.sha256 == sha(b"same")));
        assert_eq!(src.hash_count(), 1);
    }

    #[test]
    fn a_path_renamed_over_after_the_open_is_not_vouched_for() {
        // The race of a file replaced while it is hashed: the identity read
        // from the descriptor no longer matches what the path names.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ovmf.fd");
        std::fs::write(&path, b"old").unwrap();
        let opened = File::open(&path).unwrap();
        let key = FileKey::of(&opened.metadata().unwrap());
        assert!(path_still_is(&path, key));
        let tmp = dir.path().join("staging");
        std::fs::write(&tmp, b"new").unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        assert_eq!(FileKey::of(&opened.metadata().unwrap()), key);
        assert!(!path_still_is(&path, key));
        assert!(!path_still_is(&dir.path().join("absent"), key));
    }

    #[test]
    fn the_cache_forgets_removed_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ovmf-a.fd"), b"a").unwrap();
        std::fs::write(dir.path().join("ovmf-b.fd"), b"b").unwrap();
        let src = source(dir.path(), "ovmf*.fd");
        assert_eq!(src.read().len(), 2);
        std::fs::remove_file(dir.path().join("ovmf-a.fd")).unwrap();
        assert_eq!(src.read().len(), 1);
        assert_eq!(src.cache.lock().unwrap().len(), 1);
    }

    #[test]
    fn glob_parsing() {
        let g = FirmwareGlob::parse(DEFAULT_GUEST_FIRMWARE_GLOB).unwrap();
        assert_eq!(g.dir, PathBuf::from("/var/lib/hippius-miner"));
        assert!(g.matches("ovmf.fd"));
        assert!(g.matches("ovmf-static-acpi.fd"));
        assert!(!g.matches("ovmf.fd.bak"));
        assert!(!g.matches("xovmf.fd"));
        assert!(!g.matches("ovmf"));
        let exact = FirmwareGlob::parse("/var/lib/hippius-miner/ovmf.fd").unwrap();
        assert!(exact.matches("ovmf.fd"));
        assert!(!exact.matches("ovmf-2.fd"));
        assert!(FirmwareGlob::parse("/ovmf*.fd").is_ok());
        for bad in [
            "ovmf*.fd",
            "relative/ovmf*.fd",
            "/var/*/ovmf.fd",
            "/var/lib/ovmf**.fd",
            "/var/lib/*ovmf*.fd",
            "/var/lib/",
            "/var/../ovmf*.fd",
        ] {
            assert!(FirmwareGlob::parse(bad).is_err(), "{bad}");
        }
    }
}
