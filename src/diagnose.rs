// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::io::{self, IsTerminal};
use std::net::Ipv6Addr;

use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::route::RouteMessage;

use crate::cli::{ColorMode, DiagnoseConfig};
use crate::filter::{
    conflicting_gateways, extract_interface_gateways, format_route_protocol, is_link_local_ipv6,
    match_guard_route, match_wan_prefix_route, match_wan_slaac_address, GuardRoute, LinkInfo,
    MatchedWanPrefix,
};
use crate::rt_protos::ProtoTable;

/// Determine whether ANSI colors should be emitted for stdout.
pub fn should_use_color(mode: ColorMode) -> bool {
    match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => {
            if env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
                return false;
            }
            if env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0" && !v.is_empty()) {
                return true;
            }
            io::stdout().is_terminal()
        }
    }
}

struct Palette {
    color: bool,
}

impl Palette {
    fn wrap(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(&self, text: &str) -> String {
        self.wrap("1", text)
    }

    fn cyan(&self, text: &str) -> String {
        self.wrap("36", text)
    }

    fn green(&self, text: &str) -> String {
        self.wrap("32", text)
    }

    fn yellow(&self, text: &str) -> String {
        self.wrap("33", text)
    }

    fn red(&self, text: &str) -> String {
        self.wrap("31", text)
    }
}

/// Render a human-friendly diagnostic summary of links, WAN `/64` prefixes,
/// gateway safety, active guard routes, and `rt_protos` mapping.
pub fn render_report(
    links: &[LinkInfo],
    addrs: &[AddressMessage],
    routes: &[RouteMessage],
    protos: &ProtoTable,
    cfg: &DiagnoseConfig,
    use_color: bool,
) -> String {
    let p = Palette { color: use_color };
    let mut out = String::new();

    // 1. rt_protos mapping line
    match protos.name_for(cfg.proto) {
        Some(name) => {
            let _ = writeln!(
                out,
                "rt_protos: proto {} -> {} ({})",
                cfg.proto,
                p.bold(name),
                p.green("mapped")
            );
        }
        None => {
            let _ = writeln!(
                out,
                "rt_protos: proto {} ({}; install /etc/iproute2/rt_protos.d/wan6-loopguard.conf)",
                cfg.proto,
                p.yellow("unmapped")
            );
        }
    }

    let guards: Vec<GuardRoute> = routes.iter().filter_map(match_guard_route).collect();

    // Filter interfaces: either the explicit `-i` target or all non-loopback links.
    let mut selected: Vec<&LinkInfo> = links
        .iter()
        .filter(|link| match &cfg.interface {
            Some(target) => link.name == *target,
            None => !link.is_loopback(),
        })
        .collect();
    selected.sort_by_key(|a| a.index);

    let _ = writeln!(out, "\nInterfaces:");

    if selected.is_empty() {
        match &cfg.interface {
            Some(target) => {
                let _ = writeln!(out, "  {}  {}", p.bold(target), p.red("NOT FOUND"));
            }
            None => {
                let _ = writeln!(out, "  {}", p.cyan("(no non-loopback interfaces found)"));
            }
        }
        return out;
    }

    let max_name_len = selected
        .iter()
        .map(|l| l.name.len())
        .max()
        .unwrap_or(4)
        .max(4);

    for (i, link) in selected.iter().enumerate() {
        if i > 0 {
            let _ = writeln!(out);
        }

        let status = if link.is_susceptible() {
            p.yellow("susceptible (NOARP / POINTOPOINT)")
        } else if !link.is_up() {
            p.cyan("down, not susceptible")
        } else {
            p.cyan("ethernet/broadcast (NDP active, not susceptible)")
        };

        let padded_name = format!("{:<width$}", link.name, width = max_name_len);
        let _ = writeln!(
            out,
            "  {}  [{}]  {}",
            p.bold(&padded_name),
            link.format_flags(),
            status
        );

        let gateways = extract_interface_gateways(routes, link.index);

        // Collect matched kernel/RA global /64 prefixes (both on-link routes
        // and L=0 dynamic SLAAC addresses).
        let mut prefixes: BTreeMap<Ipv6Addr, Option<MatchedWanPrefix>> = BTreeMap::new();
        for msg in routes {
            if let Some(matched) = match_wan_prefix_route(msg, link.index) {
                prefixes
                    .entry(matched.prefix)
                    .and_modify(|existing| {
                        if let Some(ref mut cur) = existing {
                            cur.metric = match (cur.metric, matched.metric) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (Some(a), None) => Some(a),
                                (None, Some(b)) => Some(b),
                                (None, None) => None,
                            };
                        } else {
                            *existing = Some(matched.clone());
                        }
                    })
                    .or_insert(Some(matched));
            }
        }
        for addr in addrs {
            if let Some(prefix) = match_wan_slaac_address(addr, link.index) {
                prefixes.entry(prefix).or_insert(None);
            }
        }

        if prefixes.is_empty() {
            if link.is_susceptible() {
                let _ = writeln!(
                    out,
                    "    {}",
                    p.cyan("no kernel/RA global /64 prefix or SLAAC address currently present")
                );
            }
            continue;
        }

        for (&prefix, maybe_route) in &prefixes {
            let ra_metric = maybe_route.as_ref().and_then(|m| m.metric);
            let source_desc = match maybe_route {
                Some(matched) => {
                    let metric_desc = matched
                        .metric
                        .map(|m| format!("metric {m}"))
                        .unwrap_or_else(|| "metric ?".to_string());
                    format!(
                        "(proto {}, {metric_desc})",
                        format_route_protocol(matched.protocol)
                    )
                }
                None => "(SLAAC address, L=0 / off-link)".to_string(),
            };
            let _ = writeln!(out, "    prefix   {prefix}/64  {}", p.cyan(&source_desc));

            // Gateway safety line
            let conflicts = conflicting_gateways(prefix, &gateways);
            if !conflicts.is_empty() {
                let conflict_list = conflicts
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(
                    out,
                    "    gateway  {}  {}",
                    conflict_list,
                    p.red("CONFLICT (gateway inside WAN /64; refusing to blackhole)")
                );
            } else if let Some(def_gw) = gateways.iter().find(|g| g.is_default) {
                if is_link_local_ipv6(def_gw.gateway) {
                    let _ = writeln!(
                        out,
                        "    gateway  {}  {}",
                        def_gw.gateway,
                        p.green("OK (link-local)")
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    gateway  {}  {}",
                        def_gw.gateway,
                        p.green("OK (outside WAN /64)")
                    );
                }
            } else {
                let _ = writeln!(
                    out,
                    "    gateway  {}",
                    p.cyan("none in main table on this interface")
                );
            }

            // Guard route status line (consider any blackhole/unreachable guard on this /64)
            let matching_guards: Vec<&GuardRoute> =
                guards.iter().filter(|g| g.prefix == prefix).collect();

            if matching_guards.is_empty() {
                if link.is_susceptible() {
                    if let Some(rm) = ra_metric {
                        if rm <= cfg.metric {
                            let _ = writeln!(
                                out,
                                "    guard    none  {} {}",
                                p.red("UNPROTECTED"),
                                p.yellow(&format!(
                                    "(configured metric {} >= RA metric {rm}; pass -m < {rm})",
                                    cfg.metric
                                ))
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "    guard    none  {}",
                                p.red("UNPROTECTED (ping-pong loop risk)")
                            );
                        }
                    } else {
                        let _ = writeln!(
                            out,
                            "    guard    none  {}",
                            p.red("UNPROTECTED (ping-pong loop risk)")
                        );
                    }
                } else {
                    let _ = writeln!(
                        out,
                        "    guard    none  {}",
                        p.cyan("(not needed on broadcast/NDP interface)")
                    );
                }
            } else {
                for g in matching_guards {
                    let proto_label = protos.format_proto(g.proto);
                    match (g.metric, ra_metric) {
                        (Some(gm), Some(rm)) if gm < rm => {
                            let _ = writeln!(
                                out,
                                "    guard    {}  {} {}",
                                g.kind,
                                p.green("PROTECTED"),
                                p.cyan(&format!("(proto {proto_label}, metric {gm} < {rm})"))
                            );
                        }
                        (Some(gm), Some(rm)) => {
                            let _ = writeln!(
                                out,
                                "    guard    {}  {} {}",
                                g.kind,
                                p.yellow("METRIC TOO HIGH"),
                                p.cyan(&format!(
                                    "(proto {proto_label}, guard metric {gm} >= RA metric {rm})"
                                ))
                            );
                        }
                        (Some(gm), None) if maybe_route.is_none() => {
                            let _ = writeln!(
                                out,
                                "    guard    {}  {} {}",
                                g.kind,
                                p.green("PROTECTED"),
                                p.cyan(&format!("(proto {proto_label}, metric {gm})"))
                            );
                        }
                        _ => {
                            let m_str = g
                                .metric
                                .map(|m| format!("metric {m}"))
                                .unwrap_or_else(|| "metric ?".to_string());
                            let _ = writeln!(
                                out,
                                "    guard    {}  {} {}",
                                g.kind,
                                p.yellow("GUARD PRESENT (unknown metric)"),
                                p.cyan(&format!("(proto {proto_label}, {m_str})"))
                            );
                        }
                    }
                }
            }
        }
    }

    // Report any orphaned guard routes tagged with `cfg.proto` whose prefix is
    // not active on any non-loopback interface.
    let mut all_active_prefixes = std::collections::BTreeSet::new();
    for link in links.iter().filter(|l| !l.is_loopback()) {
        for msg in routes {
            if let Some(matched) = match_wan_prefix_route(msg, link.index) {
                all_active_prefixes.insert(matched.prefix);
            }
        }
        for addr in addrs {
            if let Some(prefix) = match_wan_slaac_address(addr, link.index) {
                all_active_prefixes.insert(prefix);
            }
        }
    }

    let orphaned: Vec<&GuardRoute> = guards
        .iter()
        .filter(|g| g.proto == cfg.proto && !all_active_prefixes.contains(&g.prefix))
        .collect();
    if !orphaned.is_empty() {
        let proto_label = protos.format_proto(cfg.proto);
        let _ = writeln!(out, "\nOrphaned guard routes (proto {proto_label}):");
        for g in orphaned {
            let metric_desc = g
                .metric
                .map(|m| format!("metric {m}"))
                .unwrap_or_else(|| "metric ?".to_string());
            let _ = writeln!(
                out,
                "  {} {}/64  {} {}",
                g.kind,
                g.prefix,
                p.yellow("ORPHANED"),
                p.cyan(&format!("({metric_desc}; no matching active WAN prefix)"))
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::link::LinkFlags;
    use netlink_packet_route::route::{
        RouteAddress, RouteAttribute, RouteHeader, RouteProtocol, RouteType,
    };
    use netlink_packet_route::AddressFamily;

    fn mk_route(
        dst: Option<(Ipv6Addr, u8)>,
        kind: RouteType,
        protocol: RouteProtocol,
        oif: Option<u32>,
        gw: Option<Ipv6Addr>,
        metric: Option<u32>,
    ) -> RouteMessage {
        let mut msg = RouteMessage::default();
        msg.header.address_family = AddressFamily::Inet6;
        msg.header.table = RouteHeader::RT_TABLE_MAIN;
        msg.header.kind = kind;
        msg.header.protocol = protocol;
        if let Some((addr, plen)) = dst {
            msg.header.destination_prefix_length = plen;
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet6(addr)));
        }
        if let Some(idx) = oif {
            msg.attributes.push(RouteAttribute::Oif(idx));
        }
        if let Some(g) = gw {
            msg.attributes
                .push(RouteAttribute::Gateway(RouteAddress::Inet6(g)));
        }
        if let Some(m) = metric {
            msg.attributes.push(RouteAttribute::Priority(m));
        }
        msg
    }

    #[test]
    fn renders_protected_unprotected_conflict_and_ethernet() {
        let links = vec![
            LinkInfo {
                index: 1,
                name: "lo".to_string(),
                flags: LinkFlags::Up | LinkFlags::Loopback | LinkFlags::Noarp,
            },
            LinkInfo {
                index: 2,
                name: "eth0".to_string(),
                flags: LinkFlags::Up | LinkFlags::Broadcast | LinkFlags::Multicast,
            },
            LinkInfo {
                index: 10,
                name: "ppp0".to_string(),
                flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp,
            },
            LinkInfo {
                index: 11,
                name: "ppp1".to_string(),
                flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp,
            },
            LinkInfo {
                index: 12,
                name: "ppp2".to_string(),
                flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp,
            },
        ];

        let routes = vec![
            // ppp0: protected
            mk_route(
                Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                Some(10),
                None,
                Some(256),
            ),
            mk_route(
                None,
                RouteType::Unicast,
                RouteProtocol::Ra,
                Some(10),
                Some("fe80::1".parse().unwrap()),
                Some(1024),
            ),
            mk_route(
                Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
                RouteType::BlackHole,
                RouteProtocol::Other(201),
                Some(1),
                None,
                Some(100),
            ),
            // ppp1: unprotected + gateway conflict
            mk_route(
                Some(("2001:db8:9:1200::".parse().unwrap(), 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                Some(11),
                None,
                Some(256),
            ),
            mk_route(
                None,
                RouteType::Unicast,
                RouteProtocol::Ra,
                Some(11),
                Some("2001:db8:9:1200::1".parse().unwrap()),
                Some(1024),
            ),
            // ppp2: guard metric too high
            mk_route(
                Some(("2001:db8:a:1::".parse().unwrap(), 64)),
                RouteType::Unicast,
                RouteProtocol::Ra,
                Some(12),
                None,
                Some(100),
            ),
            mk_route(
                Some(("2001:db8:a:1::".parse().unwrap(), 64)),
                RouteType::Unreachable,
                RouteProtocol::Other(201),
                Some(1),
                None,
                Some(200),
            ),
        ];

        let protos = ProtoTable::default();
        let cfg = DiagnoseConfig {
            interface: None,
            metric: 100,
            proto: 201,
            color: ColorMode::Never,
        };

        let plain = render_report(&links, &[], &routes, &protos, &cfg, false);
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains("  lo "));
        assert!(plain.contains("eth0"));
        assert!(plain.contains("not susceptible"));
        assert!(plain.contains("ppp0"));
        assert!(plain.contains("PROTECTED"));
        assert!(plain.contains("OK (link-local)"));
        assert!(plain.contains("ppp1"));
        assert!(plain.contains("CONFLICT"));
        assert!(plain.contains("UNPROTECTED"));
        assert!(plain.contains("ppp2"));
        assert!(plain.contains("METRIC TOO HIGH"));

        let colored = render_report(&links, &[], &routes, &protos, &cfg, true);
        assert!(colored.contains("\x1b[32mPROTECTED\x1b[0m"));
        assert!(colored.contains("\x1b[31mUNPROTECTED"));
        assert!(colored.contains("\x1b[36methernet/broadcast"));
    }

    #[test]
    fn renders_missing_interface_and_mapped_proto() {
        let protos = ProtoTable::from_entries(&[(201, "wan6-loopguard")]);

        let cfg = DiagnoseConfig {
            interface: Some("ppp9".to_string()),
            metric: 95,
            proto: 201,
            color: ColorMode::Never,
        };
        let out = render_report(&[], &[], &[], &protos, &cfg, false);
        assert!(out.contains("proto 201 -> wan6-loopguard (mapped)"));
        assert!(out.contains("ppp9  NOT FOUND"));
    }

    #[test]
    fn renders_orphaned_guards_and_predeploy_metric_hint() {
        let links = vec![LinkInfo {
            index: 10,
            name: "ppp0".to_string(),
            flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp,
        }];
        let routes = vec![
            // Active prefix with RA metric 80 <= configured metric 95
            mk_route(
                Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                Some(10),
                None,
                Some(80),
            ),
            // Stale orphaned guard route for a prefix that is no longer active
            mk_route(
                Some(("2001:db8:dead:beef::".parse().unwrap(), 64)),
                RouteType::BlackHole,
                RouteProtocol::Other(201),
                Some(1),
                None,
                Some(95),
            ),
        ];
        let protos = ProtoTable::from_entries(&[(201, "wan6-loopguard")]);
        let cfg = DiagnoseConfig {
            interface: None,
            metric: 95,
            proto: 201,
            color: ColorMode::Never,
        };
        let out = render_report(&links, &[], &routes, &protos, &cfg, false);
        assert!(out.contains("configured metric 95 >= RA metric 80"));
        assert!(out.contains("Orphaned guard routes"));
        assert!(out.contains("2001:db8:dead:beef::/64"));
        assert!(out.contains("ORPHANED"));
    }
}
