// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

use std::io;
use std::net::Ipv6Addr;
use std::os::unix::io::{AsRawFd, RawFd};

use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_REPLACE, NLM_F_REQUEST,
};
use netlink_packet_route::link::LinkMessage;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

use crate::cli::GuardRouteType;
use crate::filter::{match_guard_route, LinkInfo};

/// Size of the temporary receive buffer for Netlink datagrams.
const RECV_BUF_SIZE: usize = 64 * 1024;

/// Preferred kernel socket receive buffer for the multicast monitor socket.
const MONITOR_RCVBUF_BYTES: libc::c_int = 1024 * 1024;

/// Maximum retries when the kernel sets `NLM_F_DUMP_INTR` during a route/link dump.
const MAX_DUMP_RETRIES: usize = 3;

/// Multicast notifications parsed from the monitor socket.
#[derive(Debug)]
pub enum MonitorEvent {
    NewLink(LinkInfo),
    DelLink(LinkInfo),
    NewRoute(RouteMessage),
    DelRoute(RouteMessage),
}

/// Errors returned while draining the Netlink monitor socket.
#[derive(Debug)]
pub enum MonitorError {
    /// Kernel dropped one or more multicast notifications (`ENOBUFS`).
    /// Callers should trigger a full state reconciliation.
    Overflow,
    Io(io::Error),
}

/// Non-blocking multicast RTNETLINK socket subscribed to link and IPv6 route
/// events. Kept separate from the command socket so unsolicited notifications
/// never interleave with synchronous request/ACK exchanges.
pub struct MonitorSocket {
    sock: Socket,
}

impl MonitorSocket {
    fn open() -> io::Result<Self> {
        let mut sock = Socket::new(NETLINK_ROUTE)?;
        // Request a generous receive buffer to reduce ENOBUFS risk; ignore
        // clamp/permission failures gracefully.
        let _ = sock.set_rx_buf_sz(MONITOR_RCVBUF_BYTES);
        let groups = (libc::RTMGRP_LINK | libc::RTMGRP_IPV6_ROUTE) as u32;
        sock.bind(&SocketAddr::new(0, groups))?;
        sock.set_non_blocking(true)?;
        Ok(Self { sock })
    }

    /// Drain all currently queued Netlink datagrams without blocking.
    ///
    /// On `ENOBUFS` or datagram truncation (`MSG_TRUNC`), continues draining
    /// any remaining queued datagrams before returning `MonitorError::Overflow`
    /// so the caller's subsequent resync sees a clean socket.
    pub fn drain_events(&self) -> Result<Vec<MonitorEvent>, MonitorError> {
        let mut events = Vec::new();
        let mut buf = vec![0u8; RECV_BUF_SIZE];
        let mut overflowed = false;

        loop {
            let mut slice = buf.as_mut_slice();
            match self.sock.recv_from(&mut slice, libc::MSG_TRUNC) {
                Ok((n, _addr)) => {
                    if n == 0 {
                        break;
                    }
                    if n > buf.len() {
                        // Datagram was truncated; force a full resync after draining.
                        overflowed = true;
                        continue;
                    }
                    if !overflowed {
                        parse_monitor_datagram(&buf[..n], &mut events);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => {
                    overflowed = true;
                }
                Err(err) => return Err(MonitorError::Io(err)),
            }
        }

        if overflowed {
            return Err(MonitorError::Overflow);
        }

        Ok(events)
    }
}

impl AsRawFd for MonitorSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }
}

/// Synchronous RTNETLINK command client (unsubscribed from multicast groups).
pub struct NetlinkClient {
    sock: Socket,
    seq: u32,
}

impl NetlinkClient {
    /// Open a command-only Netlink client (used by `--diagnose`).
    pub fn open_command_only() -> io::Result<Self> {
        let mut sock = Socket::new(NETLINK_ROUTE)?;
        sock.bind_auto()?;
        let _ = sock.set_ext_ack(true);
        Ok(Self { sock, seq: 0 })
    }

    /// Open the monitor socket FIRST (subscribing to multicast groups before
    /// any initial dump to eliminate the startup race window), then open the
    /// synchronous command socket.
    pub fn open_with_monitor() -> io::Result<(Self, MonitorSocket)> {
        let monitor = MonitorSocket::open()?;
        let client = Self::open_command_only()?;
        Ok((client, monitor))
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        self.seq
    }

    /// Dump all network interfaces on the system via `RTM_GETLINK`.
    pub fn dump_links(&mut self) -> io::Result<Vec<LinkInfo>> {
        for attempt in 0..MAX_DUMP_RETRIES {
            let mut msg = LinkMessage::default();
            msg.header.interface_family = AddressFamily::Unspec;
            let (packets, interrupted) = self.send_dump(RouteNetlinkMessage::GetLink(msg))?;
            if interrupted && attempt + 1 < MAX_DUMP_RETRIES {
                continue;
            }
            let links = packets
                .into_iter()
                .filter_map(|p| match p {
                    RouteNetlinkMessage::NewLink(link) => LinkInfo::from_link_message(&link),
                    _ => None,
                })
                .collect();
            return Ok(links);
        }
        unreachable!()
    }

    /// Dump all IPv6 routes via `RTM_GETROUTE`.
    pub fn dump_ipv6_routes(&mut self) -> io::Result<Vec<RouteMessage>> {
        for attempt in 0..MAX_DUMP_RETRIES {
            let mut msg = RouteMessage::default();
            msg.header.address_family = AddressFamily::Inet6;
            let (packets, interrupted) = self.send_dump(RouteNetlinkMessage::GetRoute(msg))?;
            if interrupted && attempt + 1 < MAX_DUMP_RETRIES {
                continue;
            }
            let routes = packets
                .into_iter()
                .filter_map(|p| match p {
                    RouteNetlinkMessage::NewRoute(route) => Some(route),
                    _ => None,
                })
                .collect();
            return Ok(routes);
        }
        unreachable!()
    }

    /// Install or idempotently replace a `/64` guard route (`blackhole` or
    /// `unreachable`) in `RT_TABLE_MAIN`.
    pub fn replace_guard_route(
        &mut self,
        prefix: Ipv6Addr,
        kind: GuardRouteType,
        proto: u8,
        metric: u32,
    ) -> io::Result<()> {
        let msg = build_guard_route_message(prefix, kind, proto, Some(metric));
        self.send_ack(
            RouteNetlinkMessage::NewRoute(msg),
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK,
        )
    }

    /// Delete a `/64` guard route from `RT_TABLE_MAIN`, treating `ESRCH`
    /// (already absent) as benign.
    pub fn delete_guard_route(
        &mut self,
        prefix: Ipv6Addr,
        kind: GuardRouteType,
        proto: u8,
        metric: Option<u32>,
    ) -> io::Result<()> {
        let msg = build_guard_route_message(prefix, kind, proto, metric);
        match self.send_ack(
            RouteNetlinkMessage::DelRoute(msg),
            NLM_F_REQUEST | NLM_F_ACK,
        ) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::ESRCH) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Delete all IPv6 `/64` guard routes tagged with `proto`.
    pub fn flush_proto_routes<F>(
        &mut self,
        proto: u8,
        dry_run: bool,
        mut log_fn: F,
    ) -> io::Result<usize>
    where
        F: FnMut(&str),
    {
        let routes = self.dump_ipv6_routes()?;
        let mut count = 0usize;
        for guard in routes
            .iter()
            .filter_map(match_guard_route)
            .filter(|g| g.proto == proto)
        {
            let metric_str = guard
                .metric
                .map(|m| format!(" metric {m}"))
                .unwrap_or_default();
            if dry_run {
                log_fn(&format!(
                    "[dry-run] delete {} {}/64 proto {}{metric_str}",
                    guard.kind, guard.prefix, guard.proto
                ));
            } else {
                self.delete_guard_route(guard.prefix, guard.kind, guard.proto, guard.metric)?;
                log_fn(&format!(
                    "deleted {} {}/64 proto {}{metric_str}",
                    guard.kind, guard.prefix, guard.proto
                ));
            }
            count += 1;
        }
        Ok(count)
    }

    fn send_packet(&mut self, payload: RouteNetlinkMessage, flags: u16) -> io::Result<u32> {
        let seq = self.next_seq();
        let mut header = NetlinkHeader::default();
        header.sequence_number = seq;
        header.flags = flags;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(payload));
        packet.finalize();

        let mut buf = vec![0u8; packet.header.length as usize];
        packet.serialize(&mut buf);

        let kernel = SocketAddr::new(0, 0);
        loop {
            match self.sock.send_to(&buf, &kernel, 0) {
                Ok(_) => return Ok(seq),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn send_ack(&mut self, payload: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        let expected_seq = self.send_packet(payload, flags)?;
        let mut buf = vec![0u8; RECV_BUF_SIZE];

        loop {
            let n = recv_retrying(&self.sock, &mut buf)?;
            let mut offset = 0usize;
            while offset < n {
                let bytes = &buf[offset..n];
                let msg =
                    NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes).map_err(|err| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("netlink decode: {err}"))
                    })?;
                let len = nlmsg_align(msg.header.length as usize);
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "netlink message with zero length",
                    ));
                }
                offset = offset.saturating_add(len);

                if msg.header.sequence_number != expected_seq {
                    continue;
                }

                match msg.payload {
                    NetlinkPayload::Error(err_msg) => match err_msg.code {
                        None => return Ok(()),
                        Some(code) => return Err(io::Error::from_raw_os_error(-code.get())),
                    },
                    NetlinkPayload::Done(_) => return Ok(()),
                    _ => {}
                }
            }
        }
    }

    fn send_dump(
        &mut self,
        payload: RouteNetlinkMessage,
    ) -> io::Result<(Vec<RouteNetlinkMessage>, bool)> {
        let expected_seq = self.send_packet(payload, NLM_F_REQUEST | NLM_F_DUMP)?;
        let mut results = Vec::new();
        let mut interrupted = false;
        let mut buf = vec![0u8; RECV_BUF_SIZE];

        loop {
            let n = recv_retrying(&self.sock, &mut buf)?;
            let mut offset = 0usize;
            while offset < n {
                let bytes = &buf[offset..n];
                let msg =
                    NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes).map_err(|err| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("netlink decode: {err}"))
                    })?;
                let len = nlmsg_align(msg.header.length as usize);
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "netlink message with zero length",
                    ));
                }
                offset = offset.saturating_add(len);

                if msg.header.sequence_number != expected_seq {
                    continue;
                }
                if (msg.header.flags & NLM_F_DUMP_INTR) != 0 {
                    interrupted = true;
                }

                match msg.payload {
                    NetlinkPayload::InnerMessage(inner) => results.push(inner),
                    NetlinkPayload::Done(_) => return Ok((results, interrupted)),
                    NetlinkPayload::Error(err_msg) => match err_msg.code {
                        None => return Ok((results, interrupted)),
                        Some(code) => return Err(io::Error::from_raw_os_error(-code.get())),
                    },
                    _ => {}
                }
            }
        }
    }
}

fn build_guard_route_message(
    prefix: Ipv6Addr,
    kind: GuardRouteType,
    proto: u8,
    metric: Option<u32>,
) -> RouteMessage {
    let mut msg = RouteMessage::default();
    msg.header.address_family = AddressFamily::Inet6;
    msg.header.destination_prefix_length = 64;
    msg.header.table = RouteHeader::RT_TABLE_MAIN;
    msg.header.protocol = RouteProtocol::from(proto);
    msg.header.scope = RouteScope::Universe;
    msg.header.kind = match kind {
        GuardRouteType::Blackhole => RouteType::BlackHole,
        GuardRouteType::Unreachable => RouteType::Unreachable,
    };
    msg.attributes
        .push(RouteAttribute::Destination(RouteAddress::Inet6(prefix)));
    if let Some(prio) = metric {
        msg.attributes.push(RouteAttribute::Priority(prio));
    }
    msg
}

fn recv_retrying(sock: &Socket, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut slice = &mut buf[..];
        match sock.recv_from(&mut slice, 0) {
            Ok((n, _addr)) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn parse_monitor_datagram(data: &[u8], out: &mut Vec<MonitorEvent>) {
    let mut offset = 0usize;
    while offset < data.len() {
        let slice = &data[offset..];
        if slice.len() < 16 {
            break;
        }
        let Ok(msg) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(slice) else {
            // Step forward using the raw nlmsg_len header if deserialization
            // failed on an unsupported/unknown message type.
            let raw_len = u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
            let aligned = nlmsg_align(raw_len);
            if aligned == 0 {
                break;
            }
            offset = offset.saturating_add(aligned);
            continue;
        };

        let len = nlmsg_align(msg.header.length as usize);
        if len == 0 {
            break;
        }
        offset = offset.saturating_add(len);

        if let NetlinkPayload::InnerMessage(inner) = msg.payload {
            match inner {
                RouteNetlinkMessage::NewLink(link) => {
                    if let Some(info) = LinkInfo::from_link_message(&link) {
                        out.push(MonitorEvent::NewLink(info));
                    }
                }
                RouteNetlinkMessage::DelLink(link) => {
                    if let Some(info) = LinkInfo::from_link_message(&link) {
                        out.push(MonitorEvent::DelLink(info));
                    }
                }
                RouteNetlinkMessage::NewRoute(route) => {
                    out.push(MonitorEvent::NewRoute(route));
                }
                RouteNetlinkMessage::DelRoute(route) => {
                    out.push(MonitorEvent::DelRoute(route));
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_roundtrips_guard_route_message() {
        let prefix: Ipv6Addr = "2001:db8:4:9c00::".parse().unwrap();
        let msg = build_guard_route_message(prefix, GuardRouteType::Unreachable, 201, Some(100));

        let mut header = NetlinkHeader::default();
        header.sequence_number = 42;
        header.flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;
        let mut pkt = NetlinkMessage::new(
            header,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(msg)),
        );
        pkt.finalize();

        let mut buf = vec![0u8; pkt.header.length as usize];
        pkt.serialize(&mut buf);

        let mut events = Vec::new();
        parse_monitor_datagram(&buf, &mut events);
        assert_eq!(events.len(), 1);
        match &events[0] {
            MonitorEvent::NewRoute(route) => {
                let guard = match_guard_route(route).unwrap();
                assert_eq!(guard.prefix, prefix);
                assert_eq!(guard.kind, GuardRouteType::Unreachable);
                assert_eq!(guard.proto, 201);
                assert_eq!(guard.metric, Some(100));
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn parses_concatenated_netlink_messages_in_single_datagram() {
        let p1: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        let p2: Ipv6Addr = "2001:db8:2::".parse().unwrap();

        let mut pkt1 =
            NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(
                    build_guard_route_message(p1, GuardRouteType::Blackhole, 201, Some(100)),
                )),
            );
        pkt1.finalize();
        let mut pkt2 =
            NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelRoute(
                    build_guard_route_message(p2, GuardRouteType::Blackhole, 201, Some(100)),
                )),
            );
        pkt2.finalize();

        let len1 = nlmsg_align(pkt1.header.length as usize);
        let len2 = nlmsg_align(pkt2.header.length as usize);
        let mut combined = vec![0u8; len1 + len2];
        pkt1.serialize(&mut combined[..len1]);
        pkt2.serialize(&mut combined[len1..len1 + len2]);

        let mut events = Vec::new();
        parse_monitor_datagram(&combined, &mut events);
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], MonitorEvent::NewRoute(_)));
        assert!(matches!(events[1], MonitorEvent::DelRoute(_)));
    }
}
