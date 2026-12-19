// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage, AddressScope};
use netlink_packet_route::link::{LinkFlags, LinkMessageBuffer};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteType,
};
use netlink_packet_route::AddressFamily;

/// Netlink `IFLA_IFNAME` attribute kind (`uapi/linux/if_link.h`).
const IFLA_IFNAME: u16 = 3;

use crate::cli::GuardRouteType;

/// Summary of a Linux network interface obtained from RTNETLINK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub index: u32,
    pub name: String,
    pub flags: LinkFlags,
}

impl LinkInfo {
    /// Extract only the fields `wan6-loopguard` needs (`ifi_index`,
    /// `ifi_flags`, and `IFLA_IFNAME`) from a raw `RTM_NEWLINK`/`RTM_DELLINK`
    /// payload.
    ///
    /// Skipping full `LinkMessage` attribute deserialization keeps link
    /// tracking immune to newer Linux kernel `IFLA_*` / `IFLA_AF_SPEC`
    /// extensions that older `netlink-packet-route` versions fail to decode.
    pub fn from_raw_link_payload(payload: &[u8]) -> Option<Self> {
        let buf = LinkMessageBuffer::new_checked(payload).ok()?;
        let index = buf.link_index();
        let flags = LinkFlags::from_bits_retain(buf.flags());
        let mut name = None;
        for nla in buf.attributes() {
            let nla = nla.ok()?;
            if nla.kind() == IFLA_IFNAME {
                let raw = nla.value();
                let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
                name = std::str::from_utf8(trimmed).ok().map(ToOwned::to_owned);
                break;
            }
        }
        Some(Self {
            index,
            name: name?,
            flags,
        })
    }

    pub fn is_loopback(&self) -> bool {
        self.flags.contains(LinkFlags::Loopback)
    }

    pub fn is_up(&self) -> bool {
        self.flags.contains(LinkFlags::Up)
    }

    /// True if this interface is susceptible to RFC 6164 Section 5.1 ping-pong
    /// routing loops (non-loopback interface with `IFF_NOARP` or
    /// `IFF_POINTOPOINT`).
    pub fn is_susceptible(&self) -> bool {
        !self.is_loopback()
            && (self.flags.contains(LinkFlags::Noarp)
                || self.flags.contains(LinkFlags::Pointopoint))
    }

    /// Format key flags in familiar `ip link` style (e.g. `UP, POINTOPOINT, NOARP`).
    pub fn format_flags(&self) -> String {
        let mut names = Vec::new();
        if self.flags.contains(LinkFlags::Up) {
            names.push("UP");
        }
        if self.flags.contains(LinkFlags::LowerUp) {
            names.push("LOWER_UP");
        }
        if self.flags.contains(LinkFlags::Broadcast) {
            names.push("BROADCAST");
        }
        if self.flags.contains(LinkFlags::Loopback) {
            names.push("LOOPBACK");
        }
        if self.flags.contains(LinkFlags::Pointopoint) {
            names.push("POINTOPOINT");
        }
        if self.flags.contains(LinkFlags::Noarp) {
            names.push("NOARP");
        }
        if self.flags.contains(LinkFlags::Multicast) {
            names.push("MULTICAST");
        }
        if names.is_empty() {
            "DOWN".to_string()
        } else {
            names.join(", ")
        }
    }
}

/// An active kernel/RA on-link global unicast `/64` route on a WAN interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedWanPrefix {
    pub prefix: Ipv6Addr,
    pub protocol: RouteProtocol,
    pub metric: Option<u32>,
}

/// An existing IPv6 `/64` `blackhole` or `unreachable` guard route in `main`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRoute {
    pub prefix: Ipv6Addr,
    pub kind: GuardRouteType,
    pub proto: u8,
    pub metric: Option<u32>,
}

/// An IPv6 gateway (`RTA_GATEWAY`) route on an interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayInfo {
    pub gateway: Ipv6Addr,
    pub is_default: bool,
}

/// A planned guard route installation or in-place type replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallOp {
    pub prefix: Ipv6Addr,
    /// `true` when replacing an existing guard route already tagged with our
    /// own protocol at the same metric (`NLM_F_CREATE | NLM_F_REPLACE`);
    /// `false` for a brand-new slot (`NLM_F_CREATE | NLM_F_EXCL`) so the
    /// kernel itself refuses to overwrite a foreign route.
    pub replace_existing: bool,
}

/// Desired set of Netlink route operations to synchronize guard routes with
/// current kernel state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcilePlan {
    /// Safe active WAN `/64` prefixes that should be guarded after applying
    /// this plan.
    pub desired_prefixes: BTreeSet<Ipv6Addr>,
    /// Prefixes that need a guard route installed or replaced in place.
    pub to_install: Vec<InstallOp>,
    /// Existing guard routes tagged with our protocol that are stale or
    /// mismatched in metric and should be deleted.
    pub to_delete: Vec<GuardRoute>,
    /// Matched prefixes skipped because a gateway on the same interface lies
    /// inside that `/64`.
    pub skipped_gateway_conflicts: Vec<(Ipv6Addr, Vec<Ipv6Addr>)>,
    /// Matched prefixes skipped because the kernel/RA route metric is `<=`
    /// the configured guard metric (guard could not take precedence and at
    /// equal metric `NLM_F_REPLACE` would clobber the kernel route).
    pub metric_warnings: Vec<(Ipv6Addr, u32)>,
    /// Matched prefixes skipped because a non-owned route already occupies
    /// `(prefix/64, desired_metric)` in `RT_TABLE_MAIN`.
    pub skipped_slot_conflicts: Vec<(Ipv6Addr, u8)>,
}

/// Returns `true` iff `addr` lies in the IANA IPv6 Global Unicast range `2000::/3`.
pub fn is_global_unicast_ipv6(addr: Ipv6Addr) -> bool {
    (addr.octets()[0] & 0xe0) == 0x20
}

/// Returns `true` iff `addr` lies in `fe80::/10` (IPv6 link-local).
pub fn is_link_local_ipv6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

/// Mask off the lower 64 bits to obtain the canonical `/64` network prefix.
pub fn ipv6_prefix_64(addr: Ipv6Addr) -> Ipv6Addr {
    let mut octets = addr.octets();
    octets[8..].fill(0);
    Ipv6Addr::from(octets)
}

/// Returns `true` iff `addr` falls within `prefix/64`.
pub fn addr_in_prefix_64(addr: Ipv6Addr, prefix: Ipv6Addr) -> bool {
    ipv6_prefix_64(addr) == ipv6_prefix_64(prefix)
}

/// Resolve the effective routing table ID for a `RouteMessage`, honoring
/// `RTA_TABLE` when present.
pub fn effective_table(msg: &RouteMessage) -> u32 {
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            RouteAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or_else(|| u32::from(msg.header.table))
}

/// Returns `true` iff the route belongs to `RT_TABLE_MAIN` (254).
pub fn is_main_table(msg: &RouteMessage) -> bool {
    effective_table(msg) == u32::from(RouteHeader::RT_TABLE_MAIN)
}

/// Returns `true` if a `RouteMessage` event could affect reconciliation for
/// `target_ifindex` (an IPv6 `main`-table unicast route referencing that
/// interface via `RTA_OIF` or `RTA_MULTIPATH`).
pub fn is_relevant_route_event(msg: &RouteMessage, target_ifindex: u32) -> bool {
    if msg.header.address_family != AddressFamily::Inet6
        || !is_main_table(msg)
        || msg.header.kind != RouteType::Unicast
    {
        return false;
    }

    msg.attributes.iter().any(|attr| match attr {
        RouteAttribute::Oif(oif) => *oif == target_ifindex,
        RouteAttribute::MultiPath(nhs) => nhs.iter().any(|nh| nh.interface_index == target_ifindex),
        _ => false,
    })
}

/// Match an on-link kernel/RA global unicast `/64` route on `target_ifindex`
/// (excluding source-specific SADR routes).
pub fn match_wan_prefix_route(msg: &RouteMessage, target_ifindex: u32) -> Option<MatchedWanPrefix> {
    if msg.header.address_family != AddressFamily::Inet6 {
        return None;
    }
    if !is_main_table(msg) {
        return None;
    }
    if msg.header.kind != RouteType::Unicast {
        return None;
    }
    if !matches!(
        msg.header.protocol,
        RouteProtocol::Kernel | RouteProtocol::Ra
    ) {
        return None;
    }
    if msg.header.destination_prefix_length != 64 || msg.header.source_prefix_length != 0 {
        return None;
    }

    let mut dst: Option<Ipv6Addr> = None;
    let mut oif: Option<u32> = None;
    let mut metric: Option<u32> = None;

    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Destination(RouteAddress::Inet6(addr)) => dst = Some(*addr),
            RouteAttribute::Oif(idx) => oif = Some(*idx),
            RouteAttribute::Priority(prio) => metric = Some(*prio),
            RouteAttribute::Gateway(_) | RouteAttribute::Via(_) => return None,
            _ => {}
        }
    }

    if oif != Some(target_ifindex) {
        return None;
    }

    let addr = dst?;
    if !is_global_unicast_ipv6(addr) {
        return None;
    }

    Some(MatchedWanPrefix {
        prefix: ipv6_prefix_64(addr),
        protocol: msg.header.protocol,
        metric,
    })
}

/// Match a dynamic (non-permanent, e.g. SLAAC) global unicast `/64` IPv6
/// address on `target_ifindex`.
///
/// This covers ISPs that send Router Advertisements with the on-link flag
/// cleared (`L=0`), where Linux assigns a dynamic `/64` SLAAC address without
/// installing an on-link `/64` prefix route (the ping-pong loop still occurs
/// via the default route).
pub fn match_wan_slaac_address(msg: &AddressMessage, target_ifindex: u32) -> Option<Ipv6Addr> {
    if msg.header.family != AddressFamily::Inet6
        || msg.header.index != target_ifindex
        || msg.header.prefix_len != 64
        || msg.header.scope != AddressScope::Universe
    {
        return None;
    }

    let mut flags = AddressFlags::from_bits_retain(u32::from(msg.header.flags.bits()));
    let mut addr: Option<Ipv6Addr> = None;

    for attr in &msg.attributes {
        match attr {
            AddressAttribute::Flags(f) => flags |= *f,
            AddressAttribute::Address(IpAddr::V6(a)) => addr = Some(*a),
            AddressAttribute::Local(IpAddr::V6(a)) if addr.is_none() => addr = Some(*a),
            _ => {}
        }
    }

    if flags.intersects(AddressFlags::Permanent | AddressFlags::Tentative | AddressFlags::Dadfailed)
    {
        return None;
    }

    let ipv6 = addr?;
    if !is_global_unicast_ipv6(ipv6) {
        return None;
    }

    Some(ipv6_prefix_64(ipv6))
}

/// Match any IPv6 `/64` `blackhole` or `unreachable` route in `RT_TABLE_MAIN`
/// (excluding source-specific SADR routes).
pub fn match_guard_route(msg: &RouteMessage) -> Option<GuardRoute> {
    if msg.header.address_family != AddressFamily::Inet6 {
        return None;
    }
    if !is_main_table(msg) {
        return None;
    }
    if msg.header.destination_prefix_length != 64 || msg.header.source_prefix_length != 0 {
        return None;
    }

    let kind = match msg.header.kind {
        RouteType::BlackHole => GuardRouteType::Blackhole,
        RouteType::Unreachable => GuardRouteType::Unreachable,
        _ => return None,
    };

    let mut dst: Option<Ipv6Addr> = None;
    let mut metric: Option<u32> = None;
    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Destination(RouteAddress::Inet6(addr)) => dst = Some(*addr),
            RouteAttribute::Priority(prio) => metric = Some(*prio),
            _ => {}
        }
    }

    let addr = dst?;
    Some(GuardRoute {
        prefix: ipv6_prefix_64(addr),
        kind,
        proto: u8::from(msg.header.protocol),
        metric,
    })
}

/// Extract all IPv6 gateway (`RTA_GATEWAY`, including `RTA_MULTIPATH`
/// nexthops) routes in `RT_TABLE_MAIN` on `target_ifindex`.
pub fn extract_interface_gateways(
    routes: &[RouteMessage],
    target_ifindex: u32,
) -> Vec<GatewayInfo> {
    let mut gateways = Vec::new();
    for msg in routes {
        if msg.header.address_family != AddressFamily::Inet6
            || !is_main_table(msg)
            || msg.header.kind != RouteType::Unicast
        {
            continue;
        }

        let is_default = msg.header.destination_prefix_length == 0;
        let mut oif: Option<u32> = None;
        let mut gw: Option<Ipv6Addr> = None;

        for attr in &msg.attributes {
            match attr {
                RouteAttribute::Oif(idx) => oif = Some(*idx),
                RouteAttribute::Gateway(RouteAddress::Inet6(addr)) => gw = Some(*addr),
                RouteAttribute::MultiPath(nhs) => {
                    for nh in nhs {
                        if nh.interface_index != target_ifindex {
                            continue;
                        }
                        for nh_attr in &nh.attributes {
                            if let RouteAttribute::Gateway(RouteAddress::Inet6(addr)) = nh_attr {
                                let info = GatewayInfo {
                                    gateway: *addr,
                                    is_default,
                                };
                                if !gateways.contains(&info) {
                                    gateways.push(info);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if oif == Some(target_ifindex) {
            if let Some(gateway) = gw {
                let info = GatewayInfo {
                    gateway,
                    is_default,
                };
                if !gateways.contains(&info) {
                    gateways.push(info);
                }
            }
        }
    }
    gateways
}

/// Return any gateways from `gateways` that fall inside `prefix/64`.
pub fn conflicting_gateways(prefix: Ipv6Addr, gateways: &[GatewayInfo]) -> Vec<Ipv6Addr> {
    let mut conflicts = Vec::new();
    for gw in gateways {
        if addr_in_prefix_64(gw.gateway, prefix) && !conflicts.contains(&gw.gateway) {
            conflicts.push(gw.gateway);
        }
    }
    conflicts
}

/// Return the protocol ID of any non-`desired_proto` route in `RT_TABLE_MAIN`
/// occupying `(prefix/64, desired_metric)` (ignoring SADR source-specific
/// routes). Linux IPv6 FIB keys routes within a `(table, dst/plen)` node by
/// metric alone, so installing at that metric would collide with it.
fn foreign_route_at_slot(
    routes: &[RouteMessage],
    prefix: Ipv6Addr,
    desired_metric: u32,
    desired_proto: u8,
) -> Option<u8> {
    for msg in routes {
        if msg.header.address_family != AddressFamily::Inet6
            || !is_main_table(msg)
            || msg.header.destination_prefix_length != 64
            || msg.header.source_prefix_length != 0
        {
            continue;
        }
        let proto = u8::from(msg.header.protocol);
        if proto == desired_proto {
            continue;
        }
        let mut dst: Option<Ipv6Addr> = None;
        let mut metric: Option<u32> = None;
        for attr in &msg.attributes {
            match attr {
                RouteAttribute::Destination(RouteAddress::Inet6(addr)) => dst = Some(*addr),
                RouteAttribute::Priority(prio) => metric = Some(*prio),
                _ => {}
            }
        }
        if dst.map(ipv6_prefix_64) == Some(prefix) && metric == Some(desired_metric) {
            return Some(proto);
        }
    }
    None
}

/// Compute a hitless reconciliation plan comparing active safe WAN `/64`
/// prefixes (from on-link kernel/RA routes and dynamic `L=0` SLAAC addresses)
/// against existing guard routes tagged with `desired_proto`.
///
/// Passing `target_ifindex = None` (e.g., interface absent or refused due to
/// missing `NOARP`/`POINTOPOINT` flags) schedules any existing routes tagged
/// with `desired_proto` for deletion.
pub fn compute_reconcile_plan(
    routes: &[RouteMessage],
    addrs: &[AddressMessage],
    target_ifindex: Option<u32>,
    desired_type: GuardRouteType,
    desired_metric: u32,
    desired_proto: u8,
) -> ReconcilePlan {
    let mut plan = ReconcilePlan::default();
    let mut desired_prefixes: BTreeSet<Ipv6Addr> = BTreeSet::new();

    if let Some(ifindex) = target_ifindex {
        let gateways = extract_interface_gateways(routes, ifindex);

        // Deduplicate matched prefixes, keeping the lowest observed kernel/RA
        // metric per prefix so metric warnings are deterministic.
        let mut active: BTreeMap<Ipv6Addr, Option<u32>> = BTreeMap::new();
        for msg in routes {
            if let Some(matched) = match_wan_prefix_route(msg, ifindex) {
                active
                    .entry(matched.prefix)
                    .and_modify(|existing| {
                        *existing = match (*existing, matched.metric) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                    })
                    .or_insert(matched.metric);
            }
        }
        // Also cover L=0 RAs (dynamic global /64 SLAAC address with no on-link route).
        for addr in addrs {
            if let Some(prefix) = match_wan_slaac_address(addr, ifindex) {
                active.entry(prefix).or_insert(None);
            }
        }

        for (prefix, ra_metric) in active {
            let conflicts = conflicting_gateways(prefix, &gateways);
            if !conflicts.is_empty() {
                plan.skipped_gateway_conflicts.push((prefix, conflicts));
                continue;
            }
            if let Some(m) = ra_metric {
                if m <= desired_metric {
                    plan.metric_warnings.push((prefix, m));
                    continue;
                }
            }
            if let Some(foreign_proto) =
                foreign_route_at_slot(routes, prefix, desired_metric, desired_proto)
            {
                plan.skipped_slot_conflicts.push((prefix, foreign_proto));
                continue;
            }
            desired_prefixes.insert(prefix);
        }
    }

    let existing_ours: Vec<GuardRoute> = routes
        .iter()
        .filter_map(match_guard_route)
        .filter(|g| g.proto == desired_proto)
        .collect();

    for prefix in &desired_prefixes {
        let existing_same_metric = existing_ours
            .iter()
            .find(|g| g.prefix == *prefix && g.metric == Some(desired_metric));
        match existing_same_metric {
            Some(g) if g.kind == desired_type => {}
            Some(_) => plan.to_install.push(InstallOp {
                prefix: *prefix,
                replace_existing: true,
            }),
            None => plan.to_install.push(InstallOp {
                prefix: *prefix,
                replace_existing: false,
            }),
        }
    }

    for guard in existing_ours {
        // When `guard.prefix` is still desired at the same metric (even if
        // `kind` changed, e.g. blackhole <-> unreachable), `RTM_NEWROUTE` with
        // `NLM_F_REPLACE` overwrites the `(prefix/64, metric)` slot in place.
        // Scheduling a delete here would remove the newly installed route
        // because Linux IPv6 `RTM_DELROUTE` does not filter on `rtm_type`.
        let same_slot_active =
            desired_prefixes.contains(&guard.prefix) && guard.metric == Some(desired_metric);
        if !same_slot_active {
            plan.to_delete.push(guard);
        }
    }

    plan.desired_prefixes = desired_prefixes;
    plan
}

/// Format a `RouteProtocol` cleanly for human logs and diagnostics.
pub fn format_route_protocol(proto: RouteProtocol) -> String {
    match proto {
        RouteProtocol::Kernel => "kernel".to_string(),
        RouteProtocol::Ra => "ra".to_string(),
        RouteProtocol::Static => "static".to_string(),
        RouteProtocol::Boot => "boot".to_string(),
        other => u8::from(other).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn make_v6_route(
        dst: Option<(Ipv6Addr, u8)>,
        kind: RouteType,
        protocol: RouteProtocol,
        table: u8,
        oif: Option<u32>,
        gateway: Option<Ipv6Addr>,
        metric: Option<u32>,
    ) -> RouteMessage {
        let mut msg = RouteMessage::default();
        msg.header.address_family = AddressFamily::Inet6;
        msg.header.kind = kind;
        msg.header.protocol = protocol;
        msg.header.table = table;
        if let Some((addr, plen)) = dst {
            msg.header.destination_prefix_length = plen;
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet6(addr)));
        }
        if let Some(idx) = oif {
            msg.attributes.push(RouteAttribute::Oif(idx));
        }
        if let Some(gw) = gateway {
            msg.attributes
                .push(RouteAttribute::Gateway(RouteAddress::Inet6(gw)));
        }
        if let Some(prio) = metric {
            msg.attributes.push(RouteAttribute::Priority(prio));
        }
        msg
    }

    #[test]
    fn matches_kernel_and_ra_global_64_routes() {
        let main = RouteHeader::RT_TABLE_MAIN;
        let r_kernel = make_v6_route(
            Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
            RouteType::Unicast,
            RouteProtocol::Kernel,
            main,
            Some(10),
            None,
            Some(256),
        );
        let r_ra = make_v6_route(
            Some(("3fff:1234:5678:9abc::".parse().unwrap(), 64)),
            RouteType::Unicast,
            RouteProtocol::Ra,
            main,
            Some(10),
            None,
            Some(256),
        );

        let m1 = match_wan_prefix_route(&r_kernel, 10).unwrap();
        assert_eq!(m1.prefix, "2001:db8:4:9c00::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(m1.protocol, RouteProtocol::Kernel);
        assert_eq!(m1.metric, Some(256));

        let m2 = match_wan_prefix_route(&r_ra, 10).unwrap();
        assert_eq!(
            m2.prefix,
            "3fff:1234:5678:9abc::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(m2.protocol, RouteProtocol::Ra);
    }

    #[test]
    fn ignores_non_matching_routes() {
        let main = RouteHeader::RT_TABLE_MAIN;

        // Own blackhole & unreachable routes
        let blackhole = make_v6_route(
            Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
            RouteType::BlackHole,
            RouteProtocol::Other(201),
            main,
            Some(1),
            None,
            Some(100),
        );
        assert!(match_wan_prefix_route(&blackhole, 10).is_none());

        // Local route
        let local = make_v6_route(
            Some(("2001:db8:4:9c00::1".parse().unwrap(), 128)),
            RouteType::Local,
            RouteProtocol::Kernel,
            255,
            Some(10),
            None,
            Some(0),
        );
        assert!(match_wan_prefix_route(&local, 10).is_none());

        // Link-local, ULA, multicast, reserved 20::/64 and 300::/64 (not in 2000::/3!)
        for addr in [
            "fe80::",
            "fd00:1234:5678:1::",
            "fc00::",
            "ff00::",
            "20::",
            "300::",
        ] {
            let r = make_v6_route(
                Some((addr.parse().unwrap(), 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                main,
                Some(10),
                None,
                Some(256),
            );
            assert!(
                match_wan_prefix_route(&r, 10).is_none(),
                "expected {addr}/64 to be ignored"
            );
        }

        // Default route (::/0 via fe80::1)
        let default_r = make_v6_route(
            None,
            RouteType::Unicast,
            RouteProtocol::Ra,
            main,
            Some(10),
            Some("fe80::1".parse().unwrap()),
            Some(1024),
        );
        assert!(match_wan_prefix_route(&default_r, 10).is_none());

        // Non-/64 prefixes (/48, /56, /128)
        for plen in [48, 56, 128] {
            let r = make_v6_route(
                Some(("2001:db8:abcd::".parse().unwrap(), plen)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                main,
                Some(10),
                None,
                Some(256),
            );
            assert!(match_wan_prefix_route(&r, 10).is_none());
        }

        // Wrong interface
        let wrong_oif = make_v6_route(
            Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
            RouteType::Unicast,
            RouteProtocol::Kernel,
            main,
            Some(11),
            None,
            Some(256),
        );
        assert!(match_wan_prefix_route(&wrong_oif, 10).is_none());

        // Gateway route (via)
        let via_route = make_v6_route(
            Some(("2001:db8:5:1::".parse().unwrap(), 64)),
            RouteType::Unicast,
            RouteProtocol::Kernel,
            main,
            Some(10),
            Some("fe80::1".parse().unwrap()),
            Some(256),
        );
        assert!(match_wan_prefix_route(&via_route, 10).is_none());

        // Static route
        let static_route = make_v6_route(
            Some(("2001:db8:5:2::".parse().unwrap(), 64)),
            RouteType::Unicast,
            RouteProtocol::Static,
            main,
            Some(10),
            None,
            Some(256),
        );
        assert!(match_wan_prefix_route(&static_route, 10).is_none());

        // Non-main routing table (policy routing)
        let mut custom_table = make_v6_route(
            Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
            RouteType::Unicast,
            RouteProtocol::Kernel,
            0,
            Some(10),
            None,
            Some(256),
        );
        custom_table.attributes.push(RouteAttribute::Table(100));
        assert!(match_wan_prefix_route(&custom_table, 10).is_none());

        // IPv4 route
        let mut v4 = RouteMessage::default();
        v4.header.address_family = AddressFamily::Inet;
        v4.header.table = main;
        v4.header.kind = RouteType::Unicast;
        v4.header.protocol = RouteProtocol::Kernel;
        v4.header.destination_prefix_length = 24;
        v4.attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet(
                Ipv4Addr::new(192, 0, 2, 0),
            )));
        v4.attributes.push(RouteAttribute::Oif(10));
        assert!(match_wan_prefix_route(&v4, 10).is_none());
    }

    #[test]
    fn reconcile_installs_missing_prunes_stale_and_keeps_active() {
        let main = RouteHeader::RT_TABLE_MAIN;
        let p_active: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        let p_new: Ipv6Addr = "2001:db8:2::".parse().unwrap();
        let p_stale: Ipv6Addr = "2001:db8:99::".parse().unwrap();

        let routes = vec![
            // Active + already guarded
            make_v6_route(
                Some((p_active, 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                main,
                Some(10),
                None,
                Some(256),
            ),
            make_v6_route(
                Some((p_active, 64)),
                RouteType::BlackHole,
                RouteProtocol::Other(201),
                main,
                Some(1),
                None,
                Some(95),
            ),
            // New prefix needing guard
            make_v6_route(
                Some((p_new, 64)),
                RouteType::Unicast,
                RouteProtocol::Ra,
                main,
                Some(10),
                None,
                Some(256),
            ),
            // Stale guard from previous PPPoE session
            make_v6_route(
                Some((p_stale, 64)),
                RouteType::BlackHole,
                RouteProtocol::Other(201),
                main,
                Some(1),
                None,
                Some(100),
            ),
            // Unrelated static blackhole (must never be deleted!)
            make_v6_route(
                Some(("2001:db8:dead::".parse().unwrap(), 64)),
                RouteType::BlackHole,
                RouteProtocol::Static,
                main,
                Some(1),
                None,
                Some(1024),
            ),
            // Safe link-local default gateway
            make_v6_route(
                None,
                RouteType::Unicast,
                RouteProtocol::Ra,
                main,
                Some(10),
                Some("fe80::1".parse().unwrap()),
                Some(1024),
            ),
        ];

        let plan =
            compute_reconcile_plan(&routes, &[], Some(10), GuardRouteType::Blackhole, 95, 201);

        assert_eq!(
            plan.to_install,
            vec![InstallOp {
                prefix: p_new,
                replace_existing: false,
            }]
        );
        assert_eq!(plan.to_delete.len(), 1);
        assert_eq!(plan.to_delete[0].prefix, p_stale);
        assert!(plan.skipped_gateway_conflicts.is_empty());
        assert!(plan.metric_warnings.is_empty());
        assert!(plan.skipped_slot_conflicts.is_empty());
    }

    #[test]
    fn reconcile_skips_global_gateway_conflict_equal_ra_metric_and_foreign_slot() {
        let main = RouteHeader::RT_TABLE_MAIN;
        let p_conflict: Ipv6Addr = "2001:db8:4:9c00::".parse().unwrap();
        let gw_inside: Ipv6Addr = "2001:db8:4:9c00::1".parse().unwrap();
        let p_low_metric: Ipv6Addr = "2001:db8:4:9d00::".parse().unwrap();
        let p_foreign_slot: Ipv6Addr = "2001:db8:4:9e00::".parse().unwrap();

        let routes = vec![
            make_v6_route(
                Some((p_conflict, 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                main,
                Some(10),
                None,
                Some(256),
            ),
            make_v6_route(
                None,
                RouteType::Unicast,
                RouteProtocol::Ra,
                main,
                Some(10),
                Some(gw_inside),
                Some(1024),
            ),
            // RA metric == desired metric (95): must be skipped, not clobbered!
            make_v6_route(
                Some((p_low_metric, 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                main,
                Some(10),
                None,
                Some(95),
            ),
            // Foreign proto static blackhole already at metric 95: must not be overwritten!
            make_v6_route(
                Some((p_foreign_slot, 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                main,
                Some(10),
                None,
                Some(256),
            ),
            make_v6_route(
                Some((p_foreign_slot, 64)),
                RouteType::BlackHole,
                RouteProtocol::Static,
                main,
                Some(1),
                None,
                Some(95),
            ),
        ];

        let plan =
            compute_reconcile_plan(&routes, &[], Some(10), GuardRouteType::Blackhole, 95, 201);

        assert!(plan.to_install.is_empty());
        assert_eq!(
            plan.skipped_gateway_conflicts,
            vec![(p_conflict, vec![gw_inside])]
        );
        assert_eq!(plan.metric_warnings, vec![(p_low_metric, 95)]);
        assert_eq!(
            plan.skipped_slot_conflicts,
            vec![(p_foreign_slot, u8::from(RouteProtocol::Static))]
        );
    }

    #[test]
    fn reconcile_replaces_when_type_or_metric_changes() {
        let main = RouteHeader::RT_TABLE_MAIN;
        let p: Ipv6Addr = "2001:db8:1::".parse().unwrap();

        let routes = vec![
            make_v6_route(
                Some((p, 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                main,
                Some(10),
                None,
                Some(256),
            ),
            // Existing route has old metric 150
            make_v6_route(
                Some((p, 64)),
                RouteType::BlackHole,
                RouteProtocol::Other(201),
                main,
                Some(1),
                None,
                Some(150),
            ),
        ];

        let plan =
            compute_reconcile_plan(&routes, &[], Some(10), GuardRouteType::Unreachable, 95, 201);

        assert_eq!(
            plan.to_install,
            vec![InstallOp {
                prefix: p,
                replace_existing: false,
            }]
        );
        assert_eq!(plan.to_delete.len(), 1);
        assert_eq!(plan.to_delete[0].metric, Some(150));
        assert_eq!(plan.to_delete[0].kind, GuardRouteType::Blackhole);
    }

    #[test]
    fn reconcile_replaces_in_place_when_only_type_changes_at_same_metric() {
        let main = RouteHeader::RT_TABLE_MAIN;
        let p: Ipv6Addr = "2001:db8:1::".parse().unwrap();

        let routes = vec![
            make_v6_route(
                Some((p, 64)),
                RouteType::Unicast,
                RouteProtocol::Kernel,
                main,
                Some(10),
                None,
                Some(256),
            ),
            // Existing guard at the exact same metric 95, different type
            make_v6_route(
                Some((p, 64)),
                RouteType::BlackHole,
                RouteProtocol::Other(201),
                main,
                Some(1),
                None,
                Some(95),
            ),
        ];

        let plan =
            compute_reconcile_plan(&routes, &[], Some(10), GuardRouteType::Unreachable, 95, 201);

        assert_eq!(
            plan.to_install,
            vec![InstallOp {
                prefix: p,
                replace_existing: true,
            }]
        );
        assert!(
            plan.to_delete.is_empty(),
            "same-metric type change must replace in place without deleting the new route"
        );
    }

    #[test]
    fn link_susceptibility_flags() {
        let ppp = LinkInfo {
            index: 10,
            name: "ppp0".to_string(),
            flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp | LinkFlags::Multicast,
        };
        assert!(ppp.is_susceptible());

        let eth = LinkInfo {
            index: 2,
            name: "eth0".to_string(),
            flags: LinkFlags::Up | LinkFlags::Broadcast | LinkFlags::Multicast,
        };
        assert!(!eth.is_susceptible());

        let lo = LinkInfo {
            index: 1,
            name: "lo".to_string(),
            flags: LinkFlags::Up | LinkFlags::Loopback | LinkFlags::Noarp,
        };
        assert!(!lo.is_susceptible());
        assert!(lo.is_loopback());
        assert!(lo.is_up());
        assert!(lo.format_flags().contains("LOOPBACK"));
    }

    #[test]
    fn parses_minimal_link_payload_ignoring_unparseable_ifla_attrs() {
        // 16-byte ifinfomsg header + IFLA_IFNAME("ppp0\0") + bogus IFLA_AF_SPEC(26)
        let mut payload = vec![0u8; 16];
        payload[4..8].copy_from_slice(&10u32.to_ne_bytes()); // ifi_index = 10
        let flags = (LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp).bits();
        payload[8..12].copy_from_slice(&flags.to_ne_bytes());

        // Bogus IFLA_AF_SPEC (kind = 26, len = 6, 2-byte truncated value + 2 pad bytes)
        // placed BEFORE IFLA_IFNAME to prove minimal parsing skips unknown/malformed attrs.
        payload.extend_from_slice(&6u16.to_ne_bytes());
        payload.extend_from_slice(&26u16.to_ne_bytes());
        payload.extend_from_slice(&[0xff, 0xff, 0x00, 0x00]);

        // IFLA_IFNAME (kind = 3, value = b"ppp0\0", len = 4 + 5 = 9, padded to 12)
        payload.extend_from_slice(&9u16.to_ne_bytes());
        payload.extend_from_slice(&3u16.to_ne_bytes());
        payload.extend_from_slice(b"ppp0\0\0\0\0");

        let info = LinkInfo::from_raw_link_payload(&payload).unwrap();
        assert_eq!(info.index, 10);
        assert_eq!(info.name, "ppp0");
        assert!(info.is_susceptible());
    }

    #[test]
    fn reconcile_prunes_all_ours_when_interface_absent() {
        let main = RouteHeader::RT_TABLE_MAIN;
        let routes = vec![
            make_v6_route(
                Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
                RouteType::BlackHole,
                RouteProtocol::Other(201),
                main,
                Some(1),
                None,
                Some(100),
            ),
            make_v6_route(
                Some(("2001:db8:4:9d00::".parse().unwrap(), 64)),
                RouteType::BlackHole,
                RouteProtocol::Static,
                main,
                Some(1),
                None,
                Some(1024),
            ),
        ];

        let plan = compute_reconcile_plan(&routes, &[], None, GuardRouteType::Blackhole, 100, 201);
        assert!(plan.to_install.is_empty());
        assert_eq!(plan.to_delete.len(), 1);
        assert_eq!(plan.to_delete[0].proto, 201);
    }

    #[test]
    fn relevant_route_event_filters_interface_and_table() {
        let main = RouteHeader::RT_TABLE_MAIN;
        let matching = make_v6_route(
            Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
            RouteType::Unicast,
            RouteProtocol::Kernel,
            main,
            Some(10),
            None,
            Some(256),
        );
        assert!(is_relevant_route_event(&matching, 10));
        assert!(!is_relevant_route_event(&matching, 11));

        let blackhole = make_v6_route(
            Some(("2001:db8:4:9c00::".parse().unwrap(), 64)),
            RouteType::BlackHole,
            RouteProtocol::Other(201),
            main,
            Some(10),
            None,
            Some(100),
        );
        assert!(!is_relevant_route_event(&blackhole, 10));
    }

    #[test]
    fn matches_l0_slaac_addresses_and_ignores_permanent_or_sadr() {
        use netlink_packet_route::route::RouteNextHop;

        let p_l0: Ipv6Addr = "2001:db8:cafe:1::".parse().unwrap();
        let addr_l0_host: Ipv6Addr = "2001:db8:cafe:1::1234".parse().unwrap();
        let mut slaac = AddressMessage::default();
        slaac.header.family = AddressFamily::Inet6;
        slaac.header.prefix_len = 64;
        slaac.header.scope = AddressScope::Universe;
        slaac.header.index = 10;
        slaac
            .attributes
            .push(AddressAttribute::Address(IpAddr::V6(addr_l0_host)));
        slaac
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Managetempaddr));

        // Permanent static /64 address must be ignored.
        let mut permanent = slaac.clone();
        permanent
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Permanent));

        assert_eq!(match_wan_slaac_address(&slaac, 10), Some(p_l0));
        assert_eq!(match_wan_slaac_address(&permanent, 10), None);

        // SADR route (source_prefix_length != 0) must be ignored by both matchers.
        let mut sadr = make_v6_route(
            Some((p_l0, 64)),
            RouteType::Unicast,
            RouteProtocol::Kernel,
            RouteHeader::RT_TABLE_MAIN,
            Some(10),
            None,
            Some(256),
        );
        sadr.header.source_prefix_length = 64;
        assert!(match_wan_prefix_route(&sadr, 10).is_none());

        let mut sadr_guard = make_v6_route(
            Some((p_l0, 64)),
            RouteType::BlackHole,
            RouteProtocol::Other(201),
            RouteHeader::RT_TABLE_MAIN,
            Some(1),
            None,
            Some(95),
        );
        sadr_guard.header.source_prefix_length = 64;
        assert!(match_guard_route(&sadr_guard).is_none());

        // Multipath gateway inside the L=0 /64 must trigger a conflict and skip installing.
        let gw_inside: Ipv6Addr = "2001:db8:cafe:1::1".parse().unwrap();
        let mut nh = RouteNextHop::default();
        nh.interface_index = 10;
        nh.attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet6(gw_inside)));

        let mut mp_default = RouteMessage::default();
        mp_default.header.address_family = AddressFamily::Inet6;
        mp_default.header.table = RouteHeader::RT_TABLE_MAIN;
        mp_default.header.kind = RouteType::Unicast;
        mp_default.header.protocol = RouteProtocol::Ra;
        mp_default
            .attributes
            .push(RouteAttribute::MultiPath(vec![nh]));

        assert!(is_relevant_route_event(&mp_default, 10));
        let plan_conflict = compute_reconcile_plan(
            &[mp_default],
            &[slaac.clone(), permanent.clone()],
            Some(10),
            GuardRouteType::Blackhole,
            95,
            201,
        );
        assert!(plan_conflict.to_install.is_empty());
        assert_eq!(
            plan_conflict.skipped_gateway_conflicts,
            vec![(p_l0, vec![gw_inside])]
        );

        // Without the conflicting gateway, the L=0 SLAAC address IS guarded.
        let plan_ok = compute_reconcile_plan(
            &[],
            &[slaac, permanent],
            Some(10),
            GuardRouteType::Blackhole,
            95,
            201,
        );
        assert_eq!(
            plan_ok.to_install,
            vec![InstallOp {
                prefix: p_l0,
                replace_existing: false,
            }]
        );
    }
}
