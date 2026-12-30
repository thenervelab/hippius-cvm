//! Known-answer test for the SEV-SNP libvirt domain XML.
//!
//! Freezes `QemuConfig::to_libvirt_xml` against a pinned document for
//! a fixed input so an accidental edit to the template — or to the
//! SEV-SNP launch-security block — fails CI loudly.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use hippius_miner_agent::lifecycle::dhcp_reservation::DhcpReservation;
use hippius_miner_agent::orders::NetSpec;
use hippius_miner_agent::snp_config::{install_for_tests, SnpCpuConfig};
use hippius_miner_agent::{DomainUuid, QemuConfig, VmId};

/// Issue #116 — `QemuConfig::to_libvirt_xml` now reads the SEV-SNP
/// C-bit position + physical-address reduction from
/// `snp_config::global()`, which probes the host CPU via `CPUID
/// 0x8000001f`. CI runners (and most dev hosts) are not AMD EPYCs,
/// so the probe would fail and `to_libvirt_xml` would panic. We
/// pre-seed the process-global cache with the Genoa / Turin values
/// (the entire current fleet) so the KAT runs deterministically and
/// matches the hardcoded numbers it pins on the next two lines.
///
/// Idempotent — `OnceLock::set` short-circuits after the first
/// successful set; tests in different modules of the same process
/// all converge on the same `51 / 1` value (no test in the
/// workspace wants a different shape).
fn seed_snp_probe() {
    install_for_tests(SnpCpuConfig {
        cbitpos: 51,
        reduced_phys_bits: 1,
    });
}

/// The pinned domain XML for [`kat_config`].
const EXPECTED_XML: &str = "\
<domain type='kvm'>
  <name>hippius-tenant-kat-cvm</name>
  <uuid>00000000-0000-4000-8000-000000000000</uuid>
  <memory unit='MiB'>2048</memory>
  <currentMemory unit='MiB'>2048</currentMemory>
  <memoryBacking>
    <source type='memfd'/>
    <access mode='shared'/>
  </memoryBacking>
  <vcpu placement='static'>2</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <loader type='rom'>/var/lib/hippius-miner/ovmf/ovmf.fd</loader>
    <kernel>/var/lib/hippius-miner/staging/vmlinuz</kernel>
    <initrd>/var/lib/hippius-miner/staging/initrd.cpio</initrd>
    <cmdline>quiet panic=0 console=ttyS0</cmdline>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <cpu mode='host-passthrough'/>
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <launchSecurity type='sev-snp' kernelHashes='yes'>
    <cbitpos>51</cbitpos>
    <reducedPhysBits>1</reducedPhysBits>
    <policy>0x30000</policy>
  </launchSecurity>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw' cache='none'/>
      <source file='/var/lib/hippius-miner/cvm/kat-cvm.img'/>
      <backingStore/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw' cache='none'/>
      <source file='/var/lib/hippius-miner/staging/rootfs.img'/>
      <backingStore/>
      <target dev='vdb' bus='virtio'/>
      <readonly/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw' cache='none'/>
      <source file='/var/lib/hippius-miner/staging/rootfs.verity'/>
      <backingStore/>
      <target dev='vdc' bus='virtio'/>
      <readonly/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw' cache='none'/>
      <source file='/var/lib/hippius-miner/state/kat-cvm.raw'/>
      <backingStore/>
      <target dev='vdd' bus='virtio'/>
    </disk>
    <interface type='network'>
      <source network='default'/>
      <model type='virtio'/>
      <driver name='qemu'/>
    </interface>
    <serial type='pty'>
      <target type='isa-serial' port='0'/>
    </serial>
    <console type='pty'>
      <target type='serial' port='0'/>
    </console>
    <controller type='usb' model='none'/>
    <memballoon model='none'/>
    <vsock model='virtio'>
      <cid auto='no' address='5'/>
    </vsock>
  </devices>
</domain>
";

fn kat_config() -> QemuConfig {
    seed_snp_probe();
    QemuConfig {
        vm_id: VmId::new("kat-cvm").unwrap(),
        domain_uuid: DomainUuid::parse("00000000-0000-4000-8000-000000000000").unwrap(),
        ovmf_path: PathBuf::from("/var/lib/hippius-miner/ovmf/ovmf.fd"),
        kernel_path: PathBuf::from("/var/lib/hippius-miner/staging/vmlinuz"),
        initrd_path: PathBuf::from("/var/lib/hippius-miner/staging/initrd.cpio"),
        cmdline: "quiet panic=0 console=ttyS0".to_string(),
        luks_disk_path: PathBuf::from("/var/lib/hippius-miner/cvm/kat-cvm.img"),
        luks_disk_size_gb: 10,
        rootfs_data_path: PathBuf::from("/var/lib/hippius-miner/staging/rootfs.img"),
        rootfs_hash_path: PathBuf::from("/var/lib/hippius-miner/staging/rootfs.verity"),
        state_disk_path: PathBuf::from("/var/lib/hippius-miner/state/kat-cvm.raw"),
        data_disk_path: None,
        data_disk_size_gb: 0,
        cpu_count: 2,
        memory_mb: 2048,
        golden: false,
        cid: 5,
        net: None,
        dhcp: None,
        extra_disks: Vec::new(),
    }
}

#[test]
fn domain_xml_matches_known_answer() {
    assert_eq!(
        kat_config().to_libvirt_xml(),
        EXPECTED_XML,
        "the libvirt domain XML changed — if intentional, re-pin \
         EXPECTED_XML and re-review the SEV-SNP launch parameters"
    );
}

#[test]
fn domain_xml_always_pins_sev_snp() {
    // The struct cannot describe a non-confidential domain, and
    // `kernelHashes='yes'` keeps the guest's measurement equal to the
    // pre-flight digest.
    let xml = kat_config().to_libvirt_xml();
    assert!(xml.contains("<launchSecurity type='sev-snp' kernelHashes='yes'>"));
}

#[test]
fn domain_xml_escapes_a_hostile_path() {
    // A path carrying XML metacharacters must not break out of its
    // element — no XML injection via a launch path.
    let mut cfg = kat_config();
    cfg.kernel_path = PathBuf::from("/var/lib/hippius-miner/x'<inject>");
    let xml = cfg.to_libvirt_xml();
    assert!(xml.contains("x&apos;&lt;inject&gt;"));
    assert!(!xml.contains("<inject>"));
    assert!(!xml.contains("x'<inject>"));
}

#[test]
fn validate_then_render_is_consistent() {
    let cfg = kat_config();
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg.domain_name().unwrap().as_str(),
        "hippius-tenant-kat-cvm"
    );
}

/// [`EXPECTED_XML`] with a `net` spec: only the `<interface>` differs.
const EXPECTED_NET_INTERFACE: &str = "\
    <interface type='network'>
      <source network='default'/>
      <target dev='hvt5'/>
      <model type='virtio'/>
      <driver name='qemu'/>
      <bandwidth>
        <inbound average='30517' peak='30517' burst='305'/>
        <outbound average='30517' peak='30517' burst='305'/>
      </bandwidth>
      <port isolated='yes'/>
      <filterref filter='clean-traffic'>
        <parameter name='CTRL_IP_LEARNING' value='dhcp'/>
        <parameter name='DHCPSERVER' value='192.168.122.1'/>
      </filterref>
    </interface>
";

const LEGACY_INTERFACE: &str = "\
    <interface type='network'>
      <source network='default'/>
      <model type='virtio'/>
      <driver name='qemu'/>
    </interface>
";

#[test]
fn domain_xml_with_net_matches_known_answer() {
    let mut cfg = kat_config();
    cfg.net = Some(NetSpec {
        cap_mbps: Some(250),
        isolate: true,
        sandbox_bridge: false,
    });
    assert_eq!(
        cfg.to_libvirt_xml(),
        EXPECTED_XML.replace(LEGACY_INTERFACE, EXPECTED_NET_INTERFACE),
        "the net-spec <interface> changed — if intentional, re-pin \
         EXPECTED_NET_INTERFACE"
    );
    assert!(EXPECTED_XML.contains(LEGACY_INTERFACE));
}

/// [`EXPECTED_NET_INTERFACE`] on the dedicated sandbox bridge (`HIGH-2`).
const EXPECTED_SANDBOX_INTERFACE: &str = "\
    <interface type='network'>
      <source network='hippius-sandbox'/>
      <target dev='hvs5'/>
      <model type='virtio'/>
      <driver name='qemu'/>
      <bandwidth>
        <inbound average='6103' peak='6103' burst='64'/>
        <outbound average='6103' peak='6103' burst='64'/>
      </bandwidth>
      <port isolated='yes'/>
      <filterref filter='clean-traffic'>
        <parameter name='CTRL_IP_LEARNING' value='dhcp'/>
        <parameter name='DHCPSERVER' value='192.168.123.1'/>
      </filterref>
    </interface>
";

#[test]
fn domain_xml_with_sandbox_bridge_matches_known_answer() {
    let mut cfg = kat_config();
    cfg.net = Some(NetSpec {
        cap_mbps: Some(50),
        isolate: true,
        sandbox_bridge: true,
    });
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg.to_libvirt_xml(),
        EXPECTED_XML.replace(LEGACY_INTERFACE, EXPECTED_SANDBOX_INTERFACE),
    );
}

#[test]
fn validate_refuses_sandbox_bridge_without_isolation() {
    let mut cfg = kat_config();
    cfg.net = Some(NetSpec {
        cap_mbps: Some(50),
        isolate: false,
        sandbox_bridge: true,
    });
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        hippius_miner_agent::MinerAgentError::LaunchInput("sandbox-bridge-must-isolate")
            .to_string()
    );
}

/// [`EXPECTED_NET_INTERFACE`] with the launch's DHCP reservation: the
/// MAC is pinned and the filter's IP is the reserved one, not learned.
const EXPECTED_RESERVED_INTERFACE: &str = "\
    <interface type='network'>
      <mac address='02:68:76:12:34:56'/>
      <source network='default'/>
      <target dev='hvt5'/>
      <model type='virtio'/>
      <driver name='qemu'/>
      <bandwidth>
        <inbound average='30517' peak='30517' burst='305'/>
        <outbound average='30517' peak='30517' burst='305'/>
      </bandwidth>
      <port isolated='yes'/>
      <filterref filter='clean-traffic'>
        <parameter name='IP' value='192.168.122.57'/>
      </filterref>
    </interface>
";

fn reservation() -> DhcpReservation {
    DhcpReservation {
        mac: "02:68:76:12:34:56".to_string(),
        ip: "192.168.122.57".parse().unwrap(),
    }
}

#[test]
fn domain_xml_with_a_dhcp_reservation_matches_known_answer() {
    let mut cfg = kat_config();
    cfg.net = Some(NetSpec {
        cap_mbps: Some(250),
        isolate: true,
        sandbox_bridge: false,
    });
    cfg.dhcp = Some(reservation());
    assert_eq!(
        cfg.to_libvirt_xml(),
        EXPECTED_XML.replace(LEGACY_INTERFACE, EXPECTED_RESERVED_INTERFACE),
        "the reserved <interface> changed — if intentional, re-pin \
         EXPECTED_RESERVED_INTERFACE"
    );
}

#[test]
fn a_dhcp_reservation_without_a_net_spec_changes_nothing() {
    let mut cfg = kat_config();
    cfg.dhcp = Some(reservation());
    assert_eq!(cfg.to_libvirt_xml(), EXPECTED_XML);
}

#[test]
fn net_without_cap_or_isolation_keeps_the_tap_name_and_filter() {
    let mut cfg = kat_config();
    cfg.cid = 65_535;
    cfg.net = Some(NetSpec {
        cap_mbps: None,
        isolate: false,
        sandbox_bridge: false,
    });
    let xml = cfg.to_libvirt_xml();
    // IFNAMSIZ - 1 = 15: the largest CID still fits.
    assert!(xml.contains("<target dev='hvt65535'/>"), "{xml}");
    assert!(xml.contains("<filterref filter='clean-traffic'>"), "{xml}");
    assert!(!xml.contains("<bandwidth>"), "{xml}");
    assert!(!xml.contains("<port isolated"), "{xml}");
}

#[test]
fn validate_bounds_the_net_cap() {
    for (cap, ok) in [
        (Some(1), true),
        (Some(100_000), true),
        (None, true),
        (Some(0), false),
        (Some(100_001), false),
    ] {
        let mut cfg = kat_config();
        cfg.net = Some(NetSpec {
            cap_mbps: cap,
            isolate: true,
            sandbox_bridge: false,
        });
        assert_eq!(cfg.validate().is_ok(), ok, "{cap:?}");
    }
}

/// The dedicated disks of [`dedicated_config`]: between the OS disks and
/// the NIC, by by-id path, with only the virtual serial for identity.
const EXPECTED_DEDICATED_DISKS: &str = "\
    <disk type='block' device='disk'>
      <driver name='qemu' type='raw' cache='none' io='native' discard='ignore'/>
      <source dev='/dev/disk/by-id/wwn-0x5000c500a1b2c3d4'/>
      <backingStore/>
      <target dev='vdf' bus='virtio'/>
      <serial>hippius-x0</serial>
    </disk>
    <disk type='block' device='disk'>
      <driver name='qemu' type='raw' cache='none' io='native' discard='ignore'/>
      <source dev='/dev/disk/by-id/ata-ST18000NM000J_ZR5ABCDE'/>
      <backingStore/>
      <target dev='vdg' bus='virtio'/>
      <serial>hippius-x2</serial>
    </disk>
";

fn dedicated_config() -> QemuConfig {
    use hippius_miner_agent::storage::assignment::AttachDisk;
    let mut cfg = kat_config();
    cfg.extra_disks = vec![
        AttachDisk {
            slot: "x0".into(),
            disk_id: "wwn-0x5000c500a1b2c3d4".into(),
        },
        AttachDisk {
            slot: "x2".into(),
            disk_id: "ata-ST18000NM000J_ZR5ABCDE".into(),
        },
    ];
    cfg
}

#[test]
fn dedicated_disks_render_as_raw_block_devices_with_a_virtual_serial_only() {
    let cfg = dedicated_config();
    assert!(cfg.validate().is_ok());
    let xml = cfg.to_libvirt_xml();
    // Exactly the KAT with the two disks inserted after the state disk.
    let anchor = "      <target dev='vdd' bus='virtio'/>\n    </disk>\n";
    // (The const's first line loses its indent to the `\` continuation.)
    let expected = EXPECTED_XML.replacen(
        anchor,
        &format!("{anchor}    {EXPECTED_DEDICATED_DISKS}"),
        1,
    );
    assert_eq!(xml, expected);
    // No device name collides with the OS, rootfs, verity and state disks.
    for dev in ["vda", "vdb", "vdc", "vdd", "vdf", "vdg"] {
        assert_eq!(
            xml.matches(&format!("<target dev='{dev}'")).count(),
            1,
            "{dev}"
        );
    }
    // Without dedicated disks: the KAT, byte for byte.
    assert!(!kat_config().to_libvirt_xml().contains("type='block'"));
}

#[test]
fn dedicated_disks_follow_a_legacy_data_disk_without_colliding() {
    let mut cfg = dedicated_config();
    cfg.data_disk_path = Some(PathBuf::from("/var/lib/hippius-miner/data/kat-cvm.img"));
    cfg.data_disk_size_gb = 20;
    let xml = cfg.to_libvirt_xml();
    let vde = xml.find("<target dev='vde'").unwrap();
    let vdf = xml.find("<target dev='vdf'").unwrap();
    assert!(vde < vdf);
    for dev in ["vda", "vdb", "vdc", "vdd", "vde", "vdf", "vdg"] {
        assert_eq!(
            xml.matches(&format!("<target dev='{dev}'")).count(),
            1,
            "{dev}"
        );
    }
}

#[test]
fn validate_refuses_a_dedicated_disk_list_it_cannot_render_safely() {
    use hippius_miner_agent::storage::assignment::AttachDisk;
    let code = |disks: Vec<AttachDisk>| {
        let mut cfg = kat_config();
        cfg.extra_disks = disks;
        match cfg.validate() {
            Err(hippius_miner_agent::MinerAgentError::LaunchInput(c)) => c,
            other => panic!("{:?}", other.err()),
        }
    };
    let d = |slot: &str, id: &str| AttachDisk {
        slot: slot.into(),
        disk_id: id.into(),
    };
    assert_eq!(code(vec![d("x0", "/dev/sdb")]), "extra-disk");
    assert_eq!(code(vec![d("x0", "wwn-0x1'/><x")]), "extra-disk");
    assert_eq!(code(vec![d("x99", "wwn-0x1")]), "extra-disk");
    assert_eq!(
        code(vec![d("x0", "wwn-0x1"), d("x0", "wwn-0x2")]),
        "extra-disk-duplicate"
    );
    assert_eq!(
        code(vec![d("x0", "wwn-0x1"), d("x1", "wwn-0x1")]),
        "extra-disk-duplicate"
    );
    let nine = (0..9)
        .map(|i| d(&format!("x{i}"), &format!("wwn-0x{i}")))
        .collect();
    assert_eq!(code(nine), "extra-disks-too-many");
}

#[test]
fn golden_vda_starting_with_qcow2_magic_still_renders_raw_and_every_disk_has_backing_store() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = dir.path().join("golden-vda.img");
    let mut header = b"QFI\xfb\x00\x00\x00\x03".to_vec();
    header.extend_from_slice(&[0u8; 512]);
    std::fs::write(&overlay, &header).unwrap();

    let mut cfg = dedicated_config();
    cfg.golden = true;
    cfg.luks_disk_path = overlay;
    assert!(cfg.validate().is_ok());

    let xml = cfg.to_libvirt_xml();
    assert!(
        !xml.contains("type='qcow2'"),
        "golden vda must never probe guest-writable bytes as qcow2: {xml}"
    );
    assert!(xml.contains("<driver name='qemu' type='raw' cache='none'/>"));

    let disk_count = xml.matches("<disk ").count();
    assert_eq!(disk_count, 6);
    assert_eq!(xml.matches("<backingStore/>").count(), disk_count);
    for block in xml.split("<disk ").skip(1) {
        let body = block.split("</disk>").next().unwrap();
        assert!(
            body.contains("<backingStore/>"),
            "missing <backingStore/> in disk block: {body}"
        );
    }

    // Legacy configuration with vde also carries <backingStore/> on every disk.
    let mut legacy_with_vde = dedicated_config();
    legacy_with_vde.data_disk_path = Some(PathBuf::from("/var/lib/hippius-miner/data/kat-cvm.img"));
    legacy_with_vde.data_disk_size_gb = 20;
    let legacy_xml = legacy_with_vde.to_libvirt_xml();
    assert_eq!(legacy_xml.matches("<disk ").count(), 7);
    assert_eq!(legacy_xml.matches("<backingStore/>").count(), 7);
}

#[test]
fn domain_xml_disables_usb_and_omits_graphics_video_ccid_gpu_scsi() {
    let mut golden = kat_config();
    golden.golden = true;
    golden.luks_disk_path = PathBuf::from("/var/lib/hippius-miner/overlay/kat-cvm.img");

    for (mode, cfg) in [
        ("luks-single-disk", kat_config()),
        ("golden-verity", golden),
    ] {
        assert!(cfg.validate().is_ok(), "{mode}");
        let xml = cfg.to_libvirt_xml();
        assert!(
            xml.contains(
                "    <controller type='usb' model='none'/>\n    <memballoon model='none'/>"
            ),
            "{mode}: expected USB controller disabled before memballoon: {xml}"
        );
        for forbidden in [
            "<graphics",
            "<video",
            "usb-ccid",
            "virtio-gpu",
            "virtio-scsi",
        ] {
            assert!(
                !xml.contains(forbidden),
                "{mode}: forbidden device {forbidden} present in XML: {xml}"
            );
        }
    }
}

#[test]
fn every_interface_disables_vhost_net_cve_2026_137688() {
    let mut tenant_net = kat_config();
    tenant_net.net = Some(NetSpec {
        cap_mbps: Some(250),
        isolate: true,
        sandbox_bridge: false,
    });

    let mut sandbox_net = kat_config();
    sandbox_net.net = Some(NetSpec {
        cap_mbps: Some(50),
        isolate: true,
        sandbox_bridge: true,
    });

    let mut reserved_net = kat_config();
    reserved_net.net = Some(NetSpec {
        cap_mbps: Some(250),
        isolate: true,
        sandbox_bridge: false,
    });
    reserved_net.dhcp = Some(reservation());

    for (label, cfg) in [
        ("legacy-none", kat_config()),
        ("tenant-net", tenant_net),
        ("sandbox-net", sandbox_net),
        ("dhcp-reserved-net", reserved_net),
    ] {
        assert!(cfg.validate().is_ok(), "{label}");
        let xml = cfg.to_libvirt_xml();
        assert_eq!(
            xml.matches("<interface type='network'>").count(),
            1,
            "{label}"
        );
        let iface = xml
            .split("<interface type='network'>")
            .nth(1)
            .unwrap()
            .split("</interface>")
            .next()
            .unwrap();
        assert!(
            iface.contains("<model type='virtio'/>\n      <driver name='qemu'/>"),
            "{label}: missing <driver name='qemu'/> in <interface>: {iface}"
        );
        assert!(
            !xml.contains("<driver name='vhost'"),
            "{label}: forbidden vhost driver in domain XML: {xml}"
        );
    }
}
