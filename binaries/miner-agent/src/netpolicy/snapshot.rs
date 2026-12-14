//! The drift compare's view of the loaded tables: what `nft list`
//! prints, minus what changes without anyone editing our rules.
//!
//! [`normalise`] is applied to the reading taken right after a load and
//! to every later one, so only a real edit tells them apart. It removes:
//!
//! - **NetBird's injected accepts.** NetBird inserts allow rules for its
//!   overlay into every foreign `input` / `forward` base chain on the
//!   host, ours included, and inserts them again after each reload. Only
//!   the two forms it is known to add are ignored (see
//!   [`is_netbird_accept`]); any other foreign rule is drift and is
//!   removed by the reload.
//! - **Dynamic meter state.** The DNS and SSH SYN meters' `elements` and
//!   the `# count N` comment change with guest traffic.
//! - **Element order.** An anonymous set (`{ "a", "b" }`) may be printed
//!   in another order than it was written; its elements are sorted.
//!
//! ## Why NetBird's accepts may stay (instead of moving hooks)
//!
//! The edge agent moved its filtering to `prerouting` so NetBird would
//! leave it alone. The guest rules cannot: they decide on the output
//! interface (`oifname != <uplink>`), which `prerouting` does not know
//! yet, and on packets addressed to the host, which only `input` sees.
//! The two accepts cannot let a guest past those rules, wherever in the
//! chain NetBird puts them:
//!
//! - `iifname "wt0" accept` only matches packets that came in on the
//!   overlay. Every guest rule matches `iifname "virbr0"`, and `input`
//!   already accepts anything not from `virbr0` first.
//! - `oifname "wt0" ct state established,related accept` matches a guest
//!   packet towards the overlay only on a flow already in conntrack. A
//!   guest's new connection to the overlay is dropped in `forward`, so
//!   its entry is never confirmed. A flow opened from the overlay to a
//!   guest is refused by libvirt's NAT rules. Entries left from `count`
//!   mode are flushed when a stricter policy loads
//!   (`conntrack -D -s 192.168.122.0/24`).

/// `text` as the drift compare sees it (see the module docs).
pub fn normalise(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    // The `set … {` block being read, kept whole until its `}` so a
    // dynamic set's elements can be dropped.
    let mut set_block: Option<Vec<String>> = None;
    for raw in text.lines() {
        let line = strip_count_comment(raw.trim_end());
        if let Some(block) = set_block.as_mut() {
            block.push(line.to_string());
            if line.trim() == "}" && braces_balanced(block) {
                let block = set_block.take().unwrap_or_default();
                out.extend(normalise_set(block));
            }
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("set ") && trimmed.ends_with('{') {
            set_block = Some(vec![line.to_string()]);
            continue;
        }
        if is_netbird_accept(trimmed) {
            continue;
        }
        out.push(sort_anonymous_sets(line));
    }
    // An unterminated block (a truncated listing) is kept as read.
    if let Some(block) = set_block {
        out.extend(block);
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

/// Whether `rule` is one of the allow rules NetBird inserts into
/// foreign base chains: `iifname "wt<N>" accept`, or `oifname "wt<N>" ct
/// state established,related accept`, each with or without a counter.
pub fn is_netbird_accept(rule: &str) -> bool {
    let tokens: Vec<&str> = without_counter(rule);
    match tokens.as_slice() {
        ["iifname", ifname, "accept"] => is_overlay(ifname),
        ["oifname", ifname, "ct", "state", states, "accept"] => {
            is_overlay(ifname) && matches!(*states, "established,related" | "related,established")
        }
        _ => false,
    }
}

/// `rule`'s tokens without `counter` and its `packets N bytes M`.
fn without_counter(rule: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut tokens = rule.split_whitespace().peekable();
    while let Some(token) = tokens.next() {
        if token == "counter" {
            if tokens.peek() == Some(&"packets") {
                // packets N bytes M
                for _ in 0..4 {
                    tokens.next();
                }
            }
            continue;
        }
        out.push(token);
    }
    out
}

/// `"wt<digits>"`, NetBird's interface.
fn is_overlay(quoted: &str) -> bool {
    quoted
        .strip_prefix("\"wt")
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `line` without a trailing `# count N` (a dynamic set's fill).
fn strip_count_comment(line: &str) -> &str {
    match line.rfind("# count ") {
        Some(at)
            if line[at + "# count ".len()..]
                .bytes()
                .all(|b| b.is_ascii_digit()) =>
        {
            line[..at].trim_end()
        }
        _ => line,
    }
}

fn braces_balanced(block: &[String]) -> bool {
    let (open, close) = block.iter().fold((0usize, 0usize), |(o, c), l| {
        (o + l.matches('{').count(), c + l.matches('}').count())
    });
    open == close
}

/// A whole `set` block: a dynamic set loses its `elements`; any other
/// keeps them collapsed onto one canonical sorted line so multi-line or
/// hash-reordered `nft list set` outputs never look like drift.
fn normalise_set(block: Vec<String>) -> Vec<String> {
    let dynamic = block
        .iter()
        .any(|l| l.trim_start().starts_with("flags ") && l.contains("dynamic"));
    let mut out = Vec::new();
    let mut in_elements = false;
    let mut depth = 0i64;
    let mut elements_indent = String::new();
    let mut elements_buf: Vec<String> = Vec::new();
    for line in block {
        if !in_elements && line.trim_start().starts_with("elements = {") {
            in_elements = true;
            depth = 0;
            let trimmed_len = line.trim_start().len();
            elements_indent = line[..line.len() - trimmed_len].to_string();
            elements_buf.clear();
        }
        if in_elements {
            depth += line.matches('{').count() as i64 - line.matches('}').count() as i64;
            if !dynamic {
                elements_buf.push(line);
            }
            if depth <= 0 {
                if !dynamic {
                    out.push(normalise_static_elements(&elements_indent, &elements_buf));
                    elements_buf.clear();
                }
                in_elements = false;
            }
            continue;
        }
        out.push(line);
    }
    if in_elements && !dynamic {
        out.extend(elements_buf);
    }
    out
}

fn normalise_static_elements(indent: &str, lines: &[String]) -> String {
    let joined = lines.join(" ");
    let Some(open) = joined.find('{') else {
        return joined;
    };
    let Some(close) = joined.rfind('}') else {
        return joined;
    };
    if close <= open {
        return joined;
    }
    let inner = &joined[open + 1..close];
    let mut items: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    items.sort_unstable();
    if items.is_empty() {
        format!("{indent}elements = {{ }}")
    } else {
        format!("{indent}elements = {{ {} }}", items.join(", "))
    }
}

/// Sort the elements of every one-line `{ a, b, … }` in `line`.
fn sort_anonymous_sets(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open) = rest.find("{ ") {
        let after = &rest[open + 2..];
        let Some(close) = after.find(" }") else {
            break;
        };
        let inner = &after[..close];
        out.push_str(&rest[..open + 2]);
        if inner.contains('{') || !inner.contains(", ") {
            out.push_str(inner);
        } else {
            let mut items: Vec<&str> = inner.split(", ").collect();
            items.sort_unstable();
            out.push_str(&items.join(", "));
        }
        out.push_str(" }");
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// `nft list table inet hippius_guest` on a live host after NetBird
    /// re-injected its accepts (counters as `nft -s` prints them).
    pub(crate) const LIVE_INET: &str = "\
table inet hippius_guest {
	set blocked_v4 {
		type ipv4_addr
		flags interval
		elements = { 1.1.1.1, 8.8.4.4/31,
			     9.9.9.0/24 }
	}
	set sandbox_new_ct {
		type ipv4_addr
		size 4096 # count 2
		flags dynamic,timeout
		timeout 1m
		elements = { 192.168.123.17 limit rate over 1200/minute burst 600 packets timeout 1m expires 48s120ms,
		             192.168.123.42 limit rate over 1200/minute burst 600 packets timeout 1m expires 31s005ms }
	}
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		oifname \"wt0\" ct state established,related counter accept
		iifname \"wt0\" counter accept
		iifname { \"virbr-sbx\", \"virbr0\" } meta nfproto ipv6 counter comment \"guest-ipv6\"
		iifname { \"virbr-sbx\", \"virbr0\" } oifname != \"bond_public\" counter comment \"guest-not-uplink\"
		iifname { \"virbr-sbx\", \"virbr0\" } oifname \"bond_public\" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 } counter comment \"guest-private-egress\"
		iifname { \"virbr-sbx\", \"virbr0\" } oifname \"bond_public\" ip daddr @blocked_v4 counter comment \"guest-hippius-infra\"
		iifname \"virbr-sbx\" ip daddr != 192.168.123.1 meta l4proto { udp, tcp } th dport 53 counter comment \"sandbox-direct-dns\"
		iifname \"virbr-sbx\" ct state new update @sandbox_new_ct { ip saddr limit rate over 1200/minute burst 600 packets } counter comment \"sandbox-ct-rate\"
	}
	chain input {
		type filter hook input priority filter - 10; policy accept;
		iifname \"wt0\" counter accept
		iifname != { \"virbr-sbx\", \"virbr0\" } accept
		ct direction reply accept
		meta nfproto ipv6 counter comment \"guest-host-ipv6\"
		udp dport 67 accept comment \"guest-dhcp\"
		iifname \"virbr0\" ip daddr 192.168.122.1 meta l4proto { tcp, udp } th dport 53 accept comment \"guest-dns\"
		iifname \"virbr-sbx\" ip daddr 192.168.123.1 meta l4proto { tcp, udp } th dport 53 accept comment \"sandbox-dns\"
		counter comment \"guest-host\"
	}
}
";

    /// The same table right after the agent loaded it.
    pub(crate) const LOADED_INET: &str = "\
table inet hippius_guest {
	set blocked_v4 {
		type ipv4_addr
		flags interval
		elements = { 1.1.1.1, 8.8.4.4/31,
			     9.9.9.0/24 }
	}
	set sandbox_new_ct {
		type ipv4_addr
		size 4096
		flags dynamic,timeout
		timeout 1m
	}
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		iifname { \"virbr0\", \"virbr-sbx\" } meta nfproto ipv6 counter comment \"guest-ipv6\"
		iifname { \"virbr0\", \"virbr-sbx\" } oifname != \"bond_public\" counter comment \"guest-not-uplink\"
		iifname { \"virbr0\", \"virbr-sbx\" } oifname \"bond_public\" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 } counter comment \"guest-private-egress\"
		iifname { \"virbr0\", \"virbr-sbx\" } oifname \"bond_public\" ip daddr @blocked_v4 counter comment \"guest-hippius-infra\"
		iifname \"virbr-sbx\" ip daddr != 192.168.123.1 meta l4proto { tcp, udp } th dport 53 counter comment \"sandbox-direct-dns\"
		iifname \"virbr-sbx\" ct state new update @sandbox_new_ct { ip saddr limit rate over 1200/minute burst 600 packets } counter comment \"sandbox-ct-rate\"
	}
	chain input {
		type filter hook input priority filter - 10; policy accept;
		iifname != { \"virbr0\", \"virbr-sbx\" } accept
		ct direction reply accept
		meta nfproto ipv6 counter comment \"guest-host-ipv6\"
		udp dport 67 accept comment \"guest-dhcp\"
		iifname \"virbr0\" ip daddr 192.168.122.1 meta l4proto { tcp, udp } th dport 53 accept comment \"guest-dns\"
		iifname \"virbr-sbx\" ip daddr 192.168.123.1 meta l4proto { tcp, udp } th dport 53 accept comment \"sandbox-dns\"
		counter comment \"guest-host\"
	}
}
";

    pub(crate) const LOADED_METER: &str = "\
table bridge hippius_guest_br {
	set dns_pps {
		type ifname
		size 4096
		flags dynamic,timeout
		timeout 1m
	}
	set ssh_syn_rate {
		type ifname
		size 4096
		flags dynamic,timeout
		timeout 1m
	}
	set sandbox_dhcp {
		type ifname
		size 4096
		flags dynamic,timeout
		timeout 1m
	}
	chain prerouting {
		type filter hook prerouting priority filter - 10; policy accept;
		iifname \"hvs*\" arp saddr ip 192.168.123.1 counter comment \"sandbox-arp-gw-spoof\"
		iifname \"hvs*\" udp dport 67 update @sandbox_dhcp { iifname limit rate over 30/minute burst 15 packets } counter comment \"sandbox-dhcp-rate\"
	}
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		iifname \"hvs*\" counter comment \"sandbox-l2-isolate\"
		oifname \"hvs*\" counter comment \"sandbox-l2-isolate-in\"
	}
	chain guest {
		tcp dport { 25, 465, 587, 2525 } iifname . ether saddr != @smtp_allowed counter comment \"guest-smtp\"
		ip daddr { 192.168.122.1, 192.168.123.1 } meta l4proto { tcp, udp } th dport 53 update @dns_pps { iifname limit rate over 20/second burst 5 packets } counter comment \"guest-dns-pps\"
		tcp dport 22 tcp flags syn / syn,ack update @ssh_syn_rate { iifname limit rate over 30/minute burst 15 packets } counter comment \"guest-ssh-scan\"
	}
}
";

    /// The meters once guests have asked for DNS, DHCP and opened outbound SSH,
    /// with the anonymous SMTP port set printed in another hash order.
    pub(crate) const LIVE_METER: &str = "\
table bridge hippius_guest_br {
	set dns_pps {
		type ifname
		size 4096 # count 1
		flags dynamic,timeout
		timeout 1m
		elements = { \"vnet33\" limit rate over 20/second timeout 1m expires 35s409ms }
	}
	set ssh_syn_rate {
		type ifname
		size 4096 # count 2
		flags dynamic,timeout
		timeout 1m
		elements = { \"vnet33\" limit rate over 30/minute burst 15 packets timeout 1m expires 52s101ms,
		             \"hvt12\" limit rate over 30/minute burst 15 packets timeout 1m expires 19s800ms }
	}
	set sandbox_dhcp {
		type ifname
		size 4096 # count 1
		flags dynamic,timeout
		timeout 1m
		elements = { \"hvs5\" limit rate over 30/minute burst 15 packets timeout 1m expires 55s010ms }
	}
	chain prerouting {
		type filter hook prerouting priority filter - 10; policy accept;
		iifname \"hvs*\" arp saddr ip 192.168.123.1 counter comment \"sandbox-arp-gw-spoof\"
		iifname \"hvs*\" udp dport 67 update @sandbox_dhcp { iifname limit rate over 30/minute burst 15 packets } counter comment \"sandbox-dhcp-rate\"
	}
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		iifname \"hvs*\" counter comment \"sandbox-l2-isolate\"
		oifname \"hvs*\" counter comment \"sandbox-l2-isolate-in\"
	}
	chain guest {
		tcp dport { 465, 2525, 587, 25 } iifname . ether saddr != @smtp_allowed counter comment \"guest-smtp\"
		ip daddr { 192.168.122.1, 192.168.123.1 } meta l4proto { udp, tcp } th dport 53 update @dns_pps { iifname limit rate over 20/second burst 5 packets } counter comment \"guest-dns-pps\"
		tcp dport 22 tcp flags syn / syn,ack update @ssh_syn_rate { iifname limit rate over 30/minute burst 15 packets } counter comment \"guest-ssh-scan\"
	}
}
";

    #[test]
    fn the_live_tables_compare_equal_to_the_loaded_ones() {
        assert_eq!(normalise(LIVE_INET), normalise(LOADED_INET));
        assert_eq!(normalise(LIVE_METER), normalise(LOADED_METER));
    }

    #[test]
    fn a_real_edit_is_still_drift() {
        let loaded = normalise(LOADED_INET);
        // Our rule removed.
        assert_ne!(
            normalise(&LIVE_INET.replace("\t\tcounter comment \"guest-host\"\n", "")),
            loaded
        );
        // A foreign accept that is not NetBird's known form.
        assert_ne!(
            normalise(&LIVE_INET.replace(
                "iifname \"wt0\" counter accept",
                "oifname \"wt0\" counter accept"
            )),
            loaded
        );
        assert_ne!(
            normalise(&LIVE_INET.replace(
                "iifname \"wt0\" counter accept",
                "ip saddr 192.168.122.0/24 accept"
            )),
            loaded
        );
        // A different uplink.
        assert_ne!(normalise(&LIVE_INET.replace("bond_public", "eno1")), loaded);
        // Missing private-egress prefix or flushed blocked_v4 element is drift.
        assert_ne!(
            normalise(&LIVE_INET.replace("169.254.0.0/16, ", "")),
            loaded
        );
        assert_ne!(normalise(&LIVE_INET.replace("1.1.1.1, ", "")), loaded);
        // Edits to SMTP ports or the SSH SYN meter rule are drift.
        let bridge_loaded = normalise(LOADED_METER);
        assert_ne!(
            normalise(&LIVE_METER.replace("465, 2525, 587, 25", "25")),
            bridge_loaded
        );
        assert_ne!(
            normalise(&LIVE_METER.replace("30/minute", "60/minute")),
            bridge_loaded
        );
        assert_ne!(
            normalise(&LIVE_INET.replace("1200/minute", "2400/minute")),
            loaded
        );
        assert_ne!(
            normalise(&LIVE_INET.replace("sandbox-direct-dns", "sandbox-dns-tampered")),
            loaded
        );
    }

    #[test]
    fn a_static_sets_elements_count_and_are_order_free() {
        let set = |elements: &str| {
            format!(
                "table bridge t {{\n\tset smtp_allowed {{\n\t\ttype ifname . ether_addr\n\
                 \t\telements = {{ {elements} }}\n\t}}\n}}\n"
            )
        };
        let a = "\"vnet4\" . 52:54:00:12:34:56, \"hvt9\" . 52:54:00:12:34:57";
        let b = "\"hvt9\" . 52:54:00:12:34:57, \"vnet4\" . 52:54:00:12:34:56";
        let multiline = "\"vnet4\" . 52:54:00:12:34:56,\n\t\t\t     \"hvt9\" . 52:54:00:12:34:57";
        assert_eq!(normalise(&set(a)), normalise(&set(b)));
        assert_eq!(normalise(&set(a)), normalise(&set(multiline)));
        assert_ne!(
            normalise(&set(a)),
            normalise(&set("\"vnet4\" . 52:54:00:12:34:56"))
        );

        let blocked = |elements: &str| {
            format!(
                "table inet t {{\n\tset blocked_v4 {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\
                 \t\telements = {{ {elements} }}\n\t}}\n}}\n"
            )
        };
        assert_eq!(
            normalise(&blocked("1.1.1.1, 8.8.4.4/31, 9.9.9.0/24")),
            normalise(&blocked("9.9.9.0/24,\n\t\t\t     1.1.1.1, 8.8.4.4/31"))
        );
    }

    #[test]
    fn netbird_forms() {
        for rule in [
            "iifname \"wt0\" accept",
            "iifname \"wt0\" counter accept",
            "iifname \"wt1\" counter packets 12 bytes 3456 accept",
            "oifname \"wt0\" ct state established,related counter accept",
            "oifname \"wt0\" ct state related,established accept",
        ] {
            assert!(is_netbird_accept(rule), "{rule}");
        }
        for rule in [
            "oifname \"wt0\" accept",
            "oifname \"wt0\" ct state new accept",
            "iifname \"virbr0\" accept",
            "iifname \"wtx\" accept",
            "iifname \"wt0\" drop",
            "iifname \"wt0\" accept comment \"guest-x\"",
        ] {
            assert!(!is_netbird_accept(rule), "{rule}");
        }
    }
}
