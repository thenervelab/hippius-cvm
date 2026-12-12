//! What a `v8` heartbeat reports about the host's software: the running
//! kernel's release (`uname -r`) and the OS (`/etc/os-release`
//! `PRETTY_NAME` and `VERSION_ID`).
//!
//! Self-reported and unverifiable — vali only displays it, labelled as
//! such. Every value goes through
//! [`hippius_types::heartbeat::sanitize_host_software_text`] (trimmed,
//! printable ASCII, at most 128 bytes), so the schema always accepts it;
//! an unreadable source is an empty string, never a failed heartbeat.

use std::io::Read;
use std::path::{Path, PathBuf};

use hippius_types::heartbeat::{sanitize_host_software_text, HostSoftwareDeclaration};

/// The most bytes read from any one source file. An os-release file is a
/// few hundred bytes; the cap keeps a strange one from costing memory.
const MAX_SOURCE_BYTES: u64 = 16 * 1024;

/// The seam the `v8` declaration reads the host through.
pub trait HostSoftwareSource: Send + Sync {
    /// Read the host software. Never fails: an unreadable field is empty.
    fn read(&self) -> HostSoftwareDeclaration;
}

/// Production [`HostSoftwareSource`]: `/proc/sys/kernel/osrelease` (the
/// same string `uname -r` prints) and the first os-release file that
/// exists (`/etc/os-release`, then `/usr/lib/os-release`, as
/// os-release(5) says).
#[derive(Debug, Clone)]
pub struct SysHostSoftwareSource {
    /// `/proc/sys/kernel/osrelease`.
    pub kernel_release: PathBuf,
    /// The os-release candidates, in order.
    pub os_release: Vec<PathBuf>,
}

impl Default for SysHostSoftwareSource {
    fn default() -> Self {
        Self {
            kernel_release: PathBuf::from("/proc/sys/kernel/osrelease"),
            os_release: vec![
                PathBuf::from("/etc/os-release"),
                PathBuf::from("/usr/lib/os-release"),
            ],
        }
    }
}

impl HostSoftwareSource for SysHostSoftwareSource {
    fn read(&self) -> HostSoftwareDeclaration {
        let kernel_release = read_bounded(&self.kernel_release)
            .map(|k| sanitize_host_software_text(&k))
            .unwrap_or_default();
        let os_release = self
            .os_release
            .iter()
            .find_map(|p| read_bounded(p))
            .unwrap_or_default();
        HostSoftwareDeclaration {
            kernel_release,
            os: os_release_value(&os_release, "PRETTY_NAME"),
            os_version_id: os_release_value(&os_release, "VERSION_ID"),
        }
    }
}

/// The first [`MAX_SOURCE_BYTES`] of `path`, lossily decoded; `None` when
/// it cannot be opened or read.
fn read_bounded(path: &Path) -> Option<String> {
    let mut raw = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_SOURCE_BYTES)
        .read_to_end(&mut raw)
        .ok()?;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

/// The sanitized value of `key` in an os-release file: the first
/// `KEY=value` line, one pair of matching surrounding quotes removed.
/// Empty when the key is absent.
pub(crate) fn os_release_value(content: &str, key: &str) -> String {
    let Some(value) = content
        .lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim())
    else {
        return String::new();
    };
    let unquoted = ['"', '\'']
        .iter()
        .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)))
        .unwrap_or(value);
    sanitize_host_software_text(unquoted)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use hippius_types::heartbeat::MAX_HOST_SOFTWARE_LEN;

    fn source(dir: &Path, kernel: Option<&[u8]>, os: &[(&str, &[u8])]) -> SysHostSoftwareSource {
        let kernel_path = dir.join("osrelease");
        if let Some(k) = kernel {
            std::fs::write(&kernel_path, k).unwrap();
        }
        let mut os_release = Vec::new();
        for (name, body) in os {
            let p = dir.join(name);
            if !body.is_empty() {
                std::fs::write(&p, body).unwrap();
            }
            os_release.push(p);
        }
        SysHostSoftwareSource {
            kernel_release: kernel_path,
            os_release,
        }
    }

    #[test]
    fn reads_the_kernel_release_and_the_os() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(
            dir.path(),
            Some(b"6.8.0-147-generic\n"),
            &[(
                "os-release",
                b"NAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nPRETTY_NAME=\"Ubuntu 26.04 LTS\"\nID=ubuntu\n",
            )],
        );
        let hs = src.read();
        assert_eq!(hs.kernel_release, "6.8.0-147-generic");
        assert_eq!(hs.os, "Ubuntu 26.04 LTS");
        assert_eq!(hs.os_version_id, "26.04");
        assert!(hs.is_valid());
    }

    #[test]
    fn falls_back_to_usr_lib_os_release() {
        let dir = tempfile::tempdir().unwrap();
        let src = source(
            dir.path(),
            Some(b"6.12.101\n"),
            &[
                ("etc-os-release", b""),
                (
                    "usr-lib-os-release",
                    b"PRETTY_NAME='Debian GNU/Linux 13 (trixie)'\nVERSION_ID=13\n",
                ),
            ],
        );
        let hs = src.read();
        assert_eq!(hs.os, "Debian GNU/Linux 13 (trixie)");
        assert_eq!(hs.os_version_id, "13");
    }

    #[test]
    fn unreadable_sources_are_empty_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let hs = source(dir.path(), None, &[("missing", b"")]).read();
        assert_eq!(hs, HostSoftwareDeclaration::default());
        assert!(hs.is_valid());
        // An os-release without the keys.
        let hs = source(dir.path(), Some(b"6.8\n"), &[("os", b"ID=ubuntu\n")]).read();
        assert_eq!(hs.os, "");
        assert_eq!(hs.os_version_id, "");
    }

    #[test]
    fn hostile_values_are_sanitized_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let long = "A".repeat(10 * MAX_HOST_SOFTWARE_LEN);
        let os = format!("PRETTY_NAME=\"Ubu\x1b[31mntu\tcaf\u{e9}\"\nVERSION_ID={long}\n");
        let src = source(
            dir.path(),
            Some(b"6.8.0\xff\x00-evil\r\n"),
            &[("os-release", os.as_bytes())],
        );
        let hs = src.read();
        assert!(hs.is_valid(), "{hs:?}");
        assert_eq!(hs.os, "Ubu?[31mntu?caf?");
        assert_eq!(hs.os_version_id.len(), MAX_HOST_SOFTWARE_LEN);
        assert!(hs.kernel_release.starts_with("6.8.0"));
        assert!(hs.kernel_release.ends_with("-evil"));
    }

    #[test]
    fn an_oversized_source_is_read_only_up_to_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        // The key sits past the read cap, so it is never seen.
        let mut os = "#".repeat(usize::try_from(MAX_SOURCE_BYTES).unwrap());
        os.push_str("\nPRETTY_NAME=late\n");
        let hs = source(dir.path(), Some(b"6.8\n"), &[("os-release", os.as_bytes())]).read();
        assert_eq!(hs.os, "");
    }

    #[test]
    fn os_release_value_takes_the_first_line_and_strips_one_quote_pair() {
        let c = "PRETTY_NAME=\"first\"\nPRETTY_NAME=\"second\"\nVERSION_ID='\"x\"'\n";
        assert_eq!(os_release_value(c, "PRETTY_NAME"), "first");
        assert_eq!(os_release_value(c, "VERSION_ID"), "\"x\"");
        assert_eq!(os_release_value(c, "NAME"), "");
    }
}
