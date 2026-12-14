//! The nft ruleset of a local-mode policy (`docs/design/egress-and-bandwidth.md`
//! §6.2), rendered as text for one `nft -f` transaction. Pure: the
//! caller resolves the uplink and the exempt taps.
//!
//! Two tables, both owned by the agent and replaced whole on every load.
//! Each is created empty, deleted and redefined in the same transaction,
//! so a load works whether or not the table exists and never touches
//! another table (libvirt's, NetBird's, UFW's).
//!
//! - `inet hippius_guest` sees routed traffic. `forward` drops IPv6 from
//!   the guest bridge, anything routed from it to an interface other
//!   than the uplink (including `virbr0 -> virbr0` L3 gateway hairpinning,
//!   the host's `wt0`, docker or other bridges), every non-public IPv4
//!   bogon/RFC1918/CGNAT/loopback/link-local/multicast destination routed
//!   out the uplink (`guest-private-egress`), and operator-configured blocked
//!   public IPv4 addresses (`@blocked_v4`, `guest-hippius-infra`). `input`
//!   lets guests reach the host only for DHCP and DNS on the bridge
//!   address; host sshd and the agent's `:9700` on `wt0` are dropped.
//! - `bridge hippius_guest_br` sees each frame on its tap (§6.1 without
//!   the mark: a bridge-family chain matches the tap as `iifname`). It
//!   drops outbound TCP `{ 25, 465, 587, 2525 }` except from exempt
//!   `(tap, MAC)` pairs, meters DNS to the bridge address per tap, and
//!   meters outbound TCP 22 SYN rate per tap.
//!
//! Every base chain has policy accept and only drops, so the order
//! against other tables' chains does not matter: a drop in any base
//! chain is final, and an accept here is not. With `local_action =
//! count` the same rules only count.
//!
//! An exemption is keyed on the tap and the MAC libvirt gave the VM's
//! NIC: tap names are reused after a VM stops, and the MAC keeps the
//! next VM on that tap from inheriting the exemption until the next
//! re-render.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::error::{MinerAgentError, Result};
use crate::orders::types::{NetPolicyLocalAction, NetPolicyMode, NetPolicyOrder};

/// The agent's routed-traffic table, `inet` family.
pub const INET_TABLE: &str = "hippius_guest";
/// The agent's per-tap table, `bridge` family.
pub const BRIDGE_TABLE: &str = "hippius_guest_br";
/// The libvirt `default` network's bridge (`networking-bridge.yml`).
pub const GUEST_BRIDGE: &str = "virbr0";
/// The bridge's own address: guests' gateway, DHCP server and resolver.
pub const GUEST_BRIDGE_ADDR: &str = "192.168.122.1";
/// The dedicated `hippius-sandbox` network's bridge (HIGH-2).
pub const SANDBOX_BRIDGE: &str = "virbr-sbx";
/// The sandbox bridge's own address: sandboxes' gateway, DHCP and resolver.
pub const SANDBOX_BRIDGE_ADDR: &str = "192.168.123.1";
/// Tenant tap name patterns: libvirt's automatic `vnetN`, deterministic
/// tenant `hvt<cid>`, and isolated sandbox `hvs<cid>`.
pub const GUEST_TAP_PATTERNS: [&str; 3] = ["vnet*", "hvt*", "hvs*"];
/// The bridge table's set of exempt `(tap, MAC)` pairs.
pub const SMTP_SET: &str = "smtp_allowed";
/// The inet table's set of denied public IPv4 addresses / prefixes.
pub const BLOCKED_V4_SET: &str = "blocked_v4";
/// Per-tap DNS byte budget, KB/s (§6.2).
pub const DNS_LIMIT_KBYTES: u32 = 16;
/// Per-tap outbound SSH SYN rate budget, SYNs/minute.
pub const SSH_SYN_LIMIT_PER_MIN: u32 = 30;
/// Per-tap outbound SSH SYN burst, packets.
pub const SSH_SYN_BURST: u32 = 15;
/// Per-sandbox-tap DHCP request rate budget, packets/minute.
pub const SANDBOX_DHCP_LIMIT_PER_MIN: u32 = 30;
/// Per-sandbox-tap DHCP request burst, packets.
pub const SANDBOX_DHCP_BURST: u32 = 15;
/// Per-sandbox-IP new-conntrack rate budget, connections/minute.
pub const SANDBOX_NEW_CT_LIMIT_PER_MIN: u32 = 1200;
/// Per-sandbox-IP new-conntrack burst, packets.
pub const SANDBOX_NEW_CT_BURST: u32 = 600;
/// Complete canonical non-public IPv4 blocks never routable out the
/// miner's uplink from a guest (`guest-private-egress`), matching
/// `vali`'s `_NOT_PUBLIC` (`224.0.0.0/3` covers `224/4` + `240/4`).
pub const PRIVATE_EGRESS_NETS: [&str; 14] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
];

/// A tap whose VM may send TCP `{ 25, 465, 587, 2525 }`, with the MAC of the VM's NIC.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SmtpTap {
    ifname: String,
    mac: String,
}

impl SmtpTap {
    /// Check `ifname` (a tenant tap name) and `mac` (lower-case
    /// colon-separated hex, as libvirt writes it).
    pub fn new(ifname: &str, mac: &str) -> Result<Self> {
        let tap_ok = super::is_ifname(ifname)
            && GUEST_TAP_PATTERNS
                .iter()
                .any(|p| ifname.starts_with(p.trim_end_matches('*')));
        let mac_ok = mac.len() == 17
            && mac.bytes().enumerate().all(|(i, b)| {
                if i % 3 == 2 {
                    b == b':'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }
            });
        if !tap_ok || !mac_ok {
            return Err(MinerAgentError::NetPolicyApply("tap"));
        }
        Ok(Self {
            ifname: ifname.to_string(),
            mac: mac.to_string(),
        })
    }
}

/// Refuse what this agent cannot render, before the order is persisted.
pub fn check_supported(order: &NetPolicyOrder) -> Result<()> {
    if order.policy_version > super::MAX_SUPPORTED_POLICY_VERSION {
        return Err(MinerAgentError::NetPolicyUnsupported("policy-version"));
    }
    match order.mode {
        NetPolicyMode::Local => Ok(()),
        NetPolicyMode::Edge => Err(MinerAgentError::NetPolicyUnsupported("edge-mode")),
    }
}

/// The ruleset for `order` (persisted with `content_sha256`), with
/// `uplink` the interface guests may be routed to and `smtp_taps` the
/// exempt taps that exist right now. `order.enforce` and the edge-mode
/// lists are not used in local mode.
pub fn render(
    order: &NetPolicyOrder,
    content_sha256: &str,
    uplink: &str,
    smtp_taps: &[SmtpTap],
) -> Result<String> {
    check_supported(order)?;
    if !super::is_uplink_name(uplink) {
        return Err(MinerAgentError::NetPolicyApply("uplink"));
    }
    if content_sha256.len() != 64 || !content_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MinerAgentError::NetPolicyStore("parse"));
    }
    let blocked_v4 = super::collapse_blocked_ipv4(&order.blocked_ipv4)
        .map_err(|_| MinerAgentError::NetPolicyApply("blocked-ipv4"))?;
    let verdict = match order.local_action {
        NetPolicyLocalAction::Count => "",
        NetPolicyLocalAction::Drop => " drop",
    };
    let action = match order.local_action {
        NetPolicyLocalAction::Count => "count",
        NetPolicyLocalAction::Drop => "drop",
    };
    let taps: BTreeSet<&SmtpTap> = smtp_taps.iter().collect();
    let br = GUEST_BRIDGE;
    let sbx_br = SANDBOX_BRIDGE;
    let bridges = format!("{{ \"{br}\", \"{sbx_br}\" }}");
    let addr = GUEST_BRIDGE_ADDR;
    let sbx_addr = SANDBOX_BRIDGE_ADDR;
    let addrs = format!("{{ {addr}, {sbx_addr} }}");
    let pps = order.dns_limit_pps;
    let private_nets = PRIVATE_EGRESS_NETS.join(", ");

    let mut out = String::new();
    // `fmt::Write` for a `String` never fails.
    let mut line = |text: String| {
        let _ = writeln!(out, "{text}");
    };
    line(format!(
        "# hippius-miner-agent net policy: revision {}, local mode, {action}.",
        order.revision
    ));
    line(format!(
        "# content sha256 {content_sha256}. Generated, do not edit."
    ));
    line(format!("table inet {INET_TABLE}"));
    line(format!("delete table inet {INET_TABLE}"));
    line(format!("table inet {INET_TABLE} {{"));
    line(format!("\tset {BLOCKED_V4_SET} {{"));
    line("\t\ttype ipv4_addr".into());
    line("\t\tflags interval".into());
    if !blocked_v4.is_empty() {
        line(format!("\t\telements = {{ {} }}", blocked_v4.join(", ")));
    }
    line("\t}".into());
    line("\tset sandbox_new_ct {".into());
    line("\t\ttype ipv4_addr".into());
    line("\t\tsize 4096".into());
    line("\t\tflags dynamic,timeout".into());
    line("\t\ttimeout 1m".into());
    line("\t}".into());
    line("\tchain forward {".into());
    line("\t\ttype filter hook forward priority filter - 10; policy accept;".into());
    line(format!(
        "\t\tiifname {bridges} meta nfproto ipv6 counter{verdict} comment \"guest-ipv6\""
    ));
    line(format!(
        "\t\tiifname {bridges} oifname != \"{uplink}\" counter{verdict} comment \"guest-not-uplink\""
    ));
    line(format!(
        "\t\tiifname {bridges} oifname \"{uplink}\" ip daddr {{ {private_nets} }} counter{verdict} comment \"guest-private-egress\""
    ));
    line(format!(
        "\t\tiifname {bridges} oifname \"{uplink}\" ip daddr @{BLOCKED_V4_SET} counter{verdict} comment \"guest-hippius-infra\""
    ));
    line(format!(
        "\t\tiifname \"{sbx_br}\" ip daddr != {sbx_addr} meta l4proto {{ tcp, udp }} th dport 53 counter{verdict} comment \"sandbox-direct-dns\""
    ));
    line(format!(
        "\t\tiifname \"{sbx_br}\" ct state new update @sandbox_new_ct {{ ip saddr limit rate over {SANDBOX_NEW_CT_LIMIT_PER_MIN}/minute burst {SANDBOX_NEW_CT_BURST} packets }} counter{verdict} comment \"sandbox-ct-rate\""
    ));
    line("\t}".into());
    line("\tchain input {".into());
    line("\t\ttype filter hook input priority filter - 10; policy accept;".into());
    line(format!("\t\tiifname != {bridges} accept"));
    line("\t\tct direction reply accept".into());
    line(format!(
        "\t\tmeta nfproto ipv6 counter{verdict} comment \"guest-host-ipv6\""
    ));
    line("\t\tudp dport 67 accept comment \"guest-dhcp\"".into());
    line(format!(
        "\t\tiifname \"{br}\" ip daddr {addr} meta l4proto {{ tcp, udp }} th dport 53 accept comment \"guest-dns\""
    ));
    line(format!(
        "\t\tiifname \"{sbx_br}\" ip daddr {sbx_addr} meta l4proto {{ tcp, udp }} th dport 53 accept comment \"sandbox-dns\""
    ));
    line(format!("\t\tcounter{verdict} comment \"guest-host\""));
    line("\t}".into());
    line("}".into());
    line(format!("table bridge {BRIDGE_TABLE}"));
    line(format!("delete table bridge {BRIDGE_TABLE}"));
    line(format!("table bridge {BRIDGE_TABLE} {{"));
    line(format!("\tset {SMTP_SET} {{"));
    line("\t\ttype ifname . ether_addr".into());
    if !taps.is_empty() {
        let elements: Vec<String> = taps
            .iter()
            .map(|t| format!("\"{}\" . {}", t.ifname, t.mac))
            .collect();
        line(format!("\t\telements = {{ {} }}", elements.join(", ")));
    }
    line("\t}".into());
    for meter in ["dns_pps", "dns_bytes", "ssh_syn_rate", "sandbox_dhcp"] {
        line(format!("\tset {meter} {{"));
        line("\t\ttype ifname".into());
        line("\t\tsize 4096".into());
        line("\t\tflags dynamic,timeout".into());
        line("\t\ttimeout 1m".into());
        line("\t}".into());
    }
    line("\tchain prerouting {".into());
    line("\t\ttype filter hook prerouting priority filter - 10; policy accept;".into());
    line(format!(
        "\t\tiifname \"hvs*\" arp saddr ip {sbx_addr} counter{verdict} comment \"sandbox-arp-gw-spoof\""
    ));
    line(format!(
        "\t\tiifname \"hvs*\" udp dport 67 update @sandbox_dhcp {{ iifname limit rate over {SANDBOX_DHCP_LIMIT_PER_MIN}/minute burst {SANDBOX_DHCP_BURST} packets }} counter{verdict} comment \"sandbox-dhcp-rate\""
    ));
    for pattern in GUEST_TAP_PATTERNS {
        line(format!("\t\tiifname \"{pattern}\" jump guest"));
    }
    line("\t}".into());
    line("\tchain forward {".into());
    line("\t\ttype filter hook forward priority filter - 10; policy accept;".into());
    line(format!(
        "\t\tiifname \"hvs*\" counter{verdict} comment \"sandbox-l2-isolate\""
    ));
    line(format!(
        "\t\toifname \"hvs*\" counter{verdict} comment \"sandbox-l2-isolate-in\""
    ));
    line("\t}".into());
    line("\tchain guest {".into());
    line(format!(
        "\t\tmeta l4proto tcp th dport {{ 25, 465, 587, 2525 }} iifname . ether saddr != @{SMTP_SET} counter{verdict} comment \"guest-smtp\""
    ));
    line(format!(
        "\t\tip daddr {addrs} meta l4proto {{ tcp, udp }} th dport 53 update @dns_pps {{ iifname limit rate over {pps}/second }} counter{verdict} comment \"guest-dns-pps\""
    ));
    line(format!(
        "\t\tip daddr {addrs} meta l4proto {{ tcp, udp }} th dport 53 update @dns_bytes {{ iifname limit rate over {DNS_LIMIT_KBYTES} kbytes/second }} counter{verdict} comment \"guest-dns-bytes\""
    ));
    line(format!(
        "\t\ttcp dport 22 tcp flags syn / syn,ack update @ssh_syn_rate {{ iifname limit rate over {SSH_SYN_LIMIT_PER_MIN}/minute burst {SSH_SYN_BURST} packets }} counter{verdict} comment \"guest-ssh-scan\""
    ));
    line("\t}".into());
    line("}".into());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netpolicy::tests::policy;

    const SHA: &str = "3b4668ab7a5a55b7e53a78e8fcbca74431bc2947354643f1e0100c83f01d14ec";

    /// Compare with `tests/data/netpolicy/<name>.nft`, which CI also
    /// loads with `nft -c`. `NETPOLICY_UPDATE_GOLDEN=1` rewrites it.
    fn assert_golden(name: &str, actual: &str) {
        let path = format!(
            "{}/tests/data/netpolicy/{name}.nft",
            env!("CARGO_MANIFEST_DIR")
        );
        if std::env::var_os("NETPOLICY_UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, actual).unwrap();
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(actual, expected, "{path}");
    }

    #[test]
    fn count_mode_matches_its_golden() {
        let p = policy(7);
        assert_golden("local-count", &render(&p, SHA, "eth0", &[]).unwrap());
    }

    #[test]
    fn drop_mode_with_exemptions_matches_its_golden() {
        let mut p = policy(8);
        p.policy_version = 2;
        p.local_action = NetPolicyLocalAction::Drop;
        p.blocked_ipv4 = vec![
            "9.9.9.5".into(),
            "9.9.9.0/24".into(),
            "1.1.1.1".into(),
            "8.8.4.4".into(),
            "8.8.4.5".into(),
        ];
        let taps = [
            SmtpTap::new("vnet7", "52:54:00:aa:bb:07").unwrap(),
            SmtpTap::new("hvt12", "52:54:00:aa:bb:0c").unwrap(),
        ];
        assert_golden(
            "local-drop-smtp",
            &render(&p, SHA, "enp1s0f0", &taps).unwrap(),
        );
    }

    #[test]
    fn exemption_order_and_duplicates_do_not_change_the_text() {
        let a = SmtpTap::new("vnet1", "52:54:00:00:00:01").unwrap();
        let b = SmtpTap::new("vnet2", "52:54:00:00:00:02").unwrap();
        let p = policy(1);
        assert_eq!(
            render(&p, SHA, "eth0", &[a.clone(), b.clone()]).unwrap(),
            render(&p, SHA, "eth0", &[b, a.clone(), a]).unwrap()
        );
    }

    #[test]
    fn count_mode_drops_nothing_and_drop_mode_drops_every_rule() {
        let count = render(&policy(1), SHA, "eth0", &[]).unwrap();
        assert!(!count.contains(" drop"), "{count}");
        let mut p = policy(1);
        p.local_action = NetPolicyLocalAction::Drop;
        let dropping = render(&p, SHA, "eth0", &[]).unwrap();
        assert_eq!(dropping.matches("counter drop").count(), 16, "{dropping}");
        assert_eq!(count.matches("counter").count(), 16);
    }

    #[test]
    fn v2_smtp_private_egress_blocked_v4_and_ssh_scan_rules_are_rendered() {
        let mut p = policy(1);
        p.policy_version = 2;
        p.local_action = NetPolicyLocalAction::Drop;
        p.blocked_ipv4 = vec!["8.8.8.8".into(), "8.8.8.0/24".into()];
        let taps = [SmtpTap::new("hvs9", "02:68:77:00:00:09").unwrap()];
        let text = render(&p, SHA, "bond0", &taps).unwrap();
        assert!(
            text.contains(
                "iifname { \"virbr0\", \"virbr-sbx\" } oifname != \"bond0\" counter drop \
                 comment \"guest-not-uplink\""
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "iifname { \"virbr0\", \"virbr-sbx\" } oifname \"bond0\" ip daddr { 0.0.0.0/8, \
                 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, \
                 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, \
                 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 } counter drop \
                 comment \"guest-private-egress\""
            ),
            "{text}"
        );
        assert!(text.contains("elements = { 8.8.8.0/24 }"), "{text}");
        assert!(
            text.contains(
                "iifname { \"virbr0\", \"virbr-sbx\" } oifname \"bond0\" ip daddr @blocked_v4 \
                 counter drop comment \"guest-hippius-infra\""
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "iifname \"virbr-sbx\" ip daddr 192.168.123.1 meta l4proto { tcp, udp } \
                 th dport 53 accept comment \"sandbox-dns\""
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "iifname \"hvs*\" arp saddr ip 192.168.123.1 counter drop \
                 comment \"sandbox-arp-gw-spoof\""
            ),
            "{text}"
        );
        assert!(
            text.contains("iifname \"hvs*\" counter drop comment \"sandbox-l2-isolate\""),
            "{text}"
        );
        assert!(
            text.contains("oifname \"hvs*\" counter drop comment \"sandbox-l2-isolate-in\""),
            "{text}"
        );
        assert!(
            text.contains(
                "meta l4proto tcp th dport { 25, 465, 587, 2525 } iifname . ether saddr != \
                 @smtp_allowed counter drop comment \"guest-smtp\""
            ),
            "{text}"
        );
        assert!(text.contains("set ssh_syn_rate {"), "{text}");
        assert!(
            text.contains(
                "tcp dport 22 tcp flags syn / syn,ack update @ssh_syn_rate { iifname limit rate \
                 over 30/minute burst 15 packets } counter drop comment \"guest-ssh-scan\""
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "iifname \"virbr-sbx\" ip daddr != 192.168.123.1 meta l4proto { tcp, udp } \
                 th dport 53 counter drop comment \"sandbox-direct-dns\""
            ),
            "{text}"
        );
        assert!(text.contains("set sandbox_new_ct {"), "{text}");
        assert!(
            text.contains(
                "iifname \"virbr-sbx\" ct state new update @sandbox_new_ct { ip saddr limit rate \
                 over 1200/minute burst 600 packets } counter drop comment \"sandbox-ct-rate\""
            ),
            "{text}"
        );
        assert!(text.contains("set sandbox_dhcp {"), "{text}");
        assert!(
            text.contains(
                "iifname \"hvs*\" udp dport 67 update @sandbox_dhcp { iifname limit rate over \
                 30/minute burst 15 packets } counter drop comment \"sandbox-dhcp-rate\""
            ),
            "{text}"
        );
    }

    #[test]
    fn edge_mode_and_future_policy_versions_are_refused() {
        let mut p = policy(1);
        p.mode = NetPolicyMode::Edge;
        assert_eq!(
            check_supported(&p).unwrap_err().to_string(),
            "net-policy-unsupported/edge-mode"
        );
        assert_eq!(
            render(&p, SHA, "eth0", &[]).unwrap_err().to_string(),
            "net-policy-unsupported/edge-mode"
        );

        let mut v3 = policy(1);
        v3.policy_version = 3;
        assert_eq!(
            check_supported(&v3).unwrap_err().to_string(),
            "net-policy-unsupported/policy-version"
        );
        assert_eq!(
            render(&v3, SHA, "eth0", &[]).unwrap_err().to_string(),
            "net-policy-unsupported/policy-version"
        );

        let mut bad_blocked = policy(1);
        bad_blocked.blocked_ipv4 = vec!["10.0.0.1".into()];
        assert_eq!(
            render(&bad_blocked, SHA, "eth0", &[])
                .unwrap_err()
                .to_string(),
            "net-policy-apply/blocked-ipv4"
        );
    }

    #[test]
    fn unsafe_inputs_are_refused() {
        let p = policy(1);
        for uplink in ["", "wt0", "virbr0", "vnet0", "lo", "eth0\"", "a b"] {
            assert_eq!(
                render(&p, SHA, uplink, &[]).unwrap_err().to_string(),
                "net-policy-apply/uplink",
                "{uplink:?}"
            );
        }
        assert!(render(&p, "zz", "eth0", &[]).is_err());
        for (tap, mac) in [
            ("eth0", "52:54:00:00:00:01"),
            ("vnet1\"", "52:54:00:00:00:01"),
            ("vnet1", "52:54:00:00:00:0G"),
            ("vnet1", "52:54:00:00:00:0A"),
            ("vnet1", "52-54-00-00-00-01"),
            ("vnet1", "52:54:00:00:00:01 "),
        ] {
            assert_eq!(
                SmtpTap::new(tap, mac).unwrap_err().to_string(),
                "net-policy-apply/tap",
                "{tap:?} {mac:?}"
            );
        }
    }

    #[test]
    fn the_dns_budget_comes_from_the_policy() {
        let mut p = policy(1);
        p.dns_limit_pps = 50;
        let text = render(&p, SHA, "eth0", &[]).unwrap();
        assert!(text.contains("limit rate over 50/second"), "{text}");
    }
}
