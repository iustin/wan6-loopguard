// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

use std::io;
use std::net::Ipv6Addr;
use std::os::unix::io::{AsRawFd, RawFd};

use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
};
use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::link::LinkMessage;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

use crate::cli::GuardRouteType;
use crate::filter::{match_guard_route, LinkInfo};

/// Netlink header length in bytes (`sizeof(struct nlmsghdr)`).
const NLMSG_HDRLEN: usize = 16;

/// RTNETLINK message types for link notifications (`uapi/linux/rtnetlink.h`).
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;

/// Size of the initial receive buffer for Netlink datagrams.
const RECV_BUF_SIZE: usize = 64 * 1024;

/// Preferred kernel socket receive buffer for the multicast monitor socket.
const MONITOR_RCVBUF_BYTES: libc::c_int = 1024 * 1024;

/// Receive timeout on the synchronous command socket so a wedged kernel read
/// cannot indefinitely ignore SIGTERM (since signals are masked via signalfd).
const CMD_RECV_TIMEOUT_SECS: libc::time_t = 5;

/// Maximum retries when the kernel sets `NLM_F_DUMP_INTR` during a route/link dump.
const MAX_DUMP_RETRIES: usize = 3;

/// Multicast notifications parsed from the monitor socket.
#[derive(Debug)]
pub enum MonitorEvent {
    NewLink(LinkInfo),
    DelLink(LinkInfo),
    NewAddress(AddressMessage),
    DelAddress(AddressMessage),
    NewRoute(RouteMessage),
    DelRoute {
        route: RouteMessage,
        /// Originating Netlink port ID (`nlmsg_pid`), allowing the daemon to
        /// distinguish its own deletions from external ones.
        pid: u32,
    },
}

/// Errors returned while draining the Netlink monitor socket.
#[derive(Debug)]
pub enum MonitorError {
    /// Kernel dropped one or more multicast notifications (`ENOBUFS`).
    /// Callers should trigger a full state reconciliation.
    Overflow,
    /// A monitor datagram exceeded the receive buffer (`MSG_TRUNC`).
    Truncated(usize),
    /// One or more monitor frames could not be framed or decoded cleanly.
    Decode {
        msg_type: Option<u16>,
        detail: String,
    },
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
        // Try SO_RCVBUFFORCE first (works with CAP_NET_ADMIN to bypass
        // net.core.rmem_max), falling back to SO_RCVBUF when unprivileged.
        if set_rx_buf_force(sock.as_raw_fd(), MONITOR_RCVBUF_BYTES).is_err() {
            let _ = sock.set_rx_buf_sz(MONITOR_RCVBUF_BYTES);
        }
        let groups =
            (libc::RTMGRP_LINK | libc::RTMGRP_IPV6_ROUTE | libc::RTMGRP_IPV6_IFADDR) as u32;
        sock.bind(&SocketAddr::new(0, groups))?;
        sock.set_non_blocking(true)?;
        Ok(Self { sock })
    }

    /// Drain all currently queued Netlink datagrams without blocking.
    ///
    /// On `ENOBUFS`, datagram truncation (`MSG_TRUNC`), or a frame decode
    /// error, continues draining any remaining queued datagrams before
    /// returning the error so the caller's subsequent resync sees a clean
    /// socket.
    pub fn drain_events(&self) -> Result<Vec<MonitorEvent>, MonitorError> {
        let mut events = Vec::new();
        let mut buf = vec![0u8; RECV_BUF_SIZE];
        let mut overflowed = false;
        let mut truncated: Option<usize> = None;
        let mut decode_err: Option<(Option<u16>, String)> = None;

        loop {
            let mut slice = buf.as_mut_slice();
            match self.sock.recv_from(&mut slice, libc::MSG_TRUNC) {
                Ok((n, _addr)) => {
                    if n == 0 {
                        break;
                    }
                    if n > buf.len() {
                        truncated.get_or_insert(n);
                        continue;
                    }
                    if !overflowed && truncated.is_none() {
                        if let Err(err) = parse_monitor_datagram(&buf[..n], &mut events) {
                            decode_err.get_or_insert(err);
                        }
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
        if let Some(size) = truncated {
            return Err(MonitorError::Truncated(size));
        }
        if let Some((msg_type, detail)) = decode_err {
            return Err(MonitorError::Decode { msg_type, detail });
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
    port_id: u32,
    seq: u32,
}

impl NetlinkClient {
    /// Open a command-only Netlink client (used by `--diagnose` and `--flush`).
    pub fn open_command_only() -> io::Result<Self> {
        let mut sock = Socket::new(NETLINK_ROUTE)?;
        let addr = sock.bind_auto()?;
        let _ = sock.set_ext_ack(true);
        let _ = set_recv_timeout(sock.as_raw_fd(), CMD_RECV_TIMEOUT_SECS);
        Ok(Self {
            sock,
            port_id: addr.port_number(),
            seq: 0,
        })
    }

    /// Return the Netlink port ID assigned to the command socket.
    pub fn port_id(&self) -> u32 {
        self.port_id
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
    ///
    /// Uses minimal `LinkInfo::from_raw_link_payload` parsing so newer Linux
    /// kernel `IFLA_*` / `IFLA_AF_SPEC` attributes cannot cause interfaces to
    /// be dropped during deserialization.
    pub fn dump_links(&mut self) -> io::Result<Vec<LinkInfo>> {
        for _ in 0..MAX_DUMP_RETRIES {
            let mut msg = LinkMessage::default();
            msg.header.interface_family = AddressFamily::Unspec;
            let (links, interrupted) = self.send_link_dump(msg)?;
            if interrupted {
                continue;
            }
            return Ok(links);
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "RTM_GETLINK dump interrupted (NLM_F_DUMP_INTR) after retries",
        ))
    }

    /// Dump all IPv6 interface addresses via `RTM_GETADDR`.
    pub fn dump_ipv6_addresses(&mut self) -> io::Result<Vec<AddressMessage>> {
        for _ in 0..MAX_DUMP_RETRIES {
            let mut msg = AddressMessage::default();
            msg.header.family = AddressFamily::Inet6;
            let outcome = self.send_dump(RouteNetlinkMessage::GetAddress(msg), false)?;
            if outcome.interrupted {
                continue;
            }
            let addrs = outcome
                .messages
                .into_iter()
                .filter_map(|p| match p {
                    RouteNetlinkMessage::NewAddress(addr) => Some(addr),
                    _ => None,
                })
                .collect();
            return Ok(addrs);
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "RTM_GETADDR dump interrupted (NLM_F_DUMP_INTR) after retries",
        ))
    }

    /// Dump all IPv6 routes via `RTM_GETROUTE`.
    pub fn dump_ipv6_routes(&mut self) -> io::Result<Vec<RouteMessage>> {
        for _ in 0..MAX_DUMP_RETRIES {
            let mut msg = RouteMessage::default();
            msg.header.address_family = AddressFamily::Inet6;
            let outcome = self.send_dump(RouteNetlinkMessage::GetRoute(msg), true)?;
            if outcome.interrupted {
                continue;
            }
            let routes = outcome
                .messages
                .into_iter()
                .filter_map(|p| match p {
                    RouteNetlinkMessage::NewRoute(route) => Some(route),
                    _ => None,
                })
                .collect();
            return Ok(routes);
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "RTM_GETROUTE dump interrupted (NLM_F_DUMP_INTR) after retries",
        ))
    }

    /// Install a `/64` guard route (`blackhole` or `unreachable`) in
    /// `RT_TABLE_MAIN`.
    ///
    /// Uses `NLM_F_CREATE | NLM_F_EXCL` for fresh slots so the kernel itself
    /// refuses (`EEXIST`) to overwrite any foreign route occupying
    /// `(prefix/64, metric)`, and `NLM_F_CREATE | NLM_F_REPLACE` only when
    /// replacing an existing guard route already owned by our protocol.
    pub fn install_guard_route(
        &mut self,
        prefix: Ipv6Addr,
        kind: GuardRouteType,
        proto: u8,
        metric: u32,
        replace_existing: bool,
    ) -> io::Result<()> {
        let msg = build_guard_route_message(prefix, kind, proto, Some(metric));
        let flags = if replace_existing {
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK
        } else {
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK
        };
        self.send_ack(RouteNetlinkMessage::NewRoute(msg), flags)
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

    /// Delete all IPv6 `/64` guard routes tagged with `proto` (best-effort:
    /// attempts every matching route even if an individual deletion fails).
    pub fn flush_proto_routes<F>(
        &mut self,
        proto: u8,
        proto_label: &str,
        dry_run: bool,
        mut log_fn: F,
    ) -> io::Result<usize>
    where
        F: FnMut(&str),
    {
        let routes = self.dump_ipv6_routes()?;
        let mut count = 0usize;
        let mut first_err: Option<io::Error> = None;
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
                    "[dry-run] delete {} {}/64 proto {proto_label}{metric_str}",
                    guard.kind, guard.prefix
                ));
                count += 1;
            } else {
                match self.delete_guard_route(guard.prefix, guard.kind, guard.proto, guard.metric) {
                    Ok(()) => {
                        log_fn(&format!(
                            "deleted {} {}/64 proto {proto_label}{metric_str}",
                            guard.kind, guard.prefix
                        ));
                        count += 1;
                    }
                    Err(err) => {
                        log_fn(&format!(
                            "warning: failed to delete {} {}/64 proto {proto_label}{metric_str}: {err}",
                            guard.kind, guard.prefix
                        ));
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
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
            let n = recv_full_datagram(&self.sock, &mut buf)?;
            let mut offset = 0usize;
            while let Some((frame, next_offset)) = next_nlmsg_frame(&buf[..n], offset) {
                offset = next_offset;
                if nlmsg_seq(frame) != expected_seq {
                    continue;
                }
                let msg =
                    NetlinkMessage::<RouteNetlinkMessage>::deserialize(frame).map_err(|err| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("netlink decode: {err}"))
                    })?;

                match msg.payload {
                    NetlinkPayload::Error(err_msg) => match err_msg.code {
                        None => return Ok(()),
                        Some(code) => return Err(io::Error::from_raw_os_error(-code.get())),
                    },
                    NetlinkPayload::Done(done_msg) => {
                        if done_msg.code < 0 {
                            return Err(io::Error::from_raw_os_error(-done_msg.code));
                        }
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }

    fn send_link_dump(&mut self, msg: LinkMessage) -> io::Result<(Vec<LinkInfo>, bool)> {
        let expected_seq = self.send_packet(
            RouteNetlinkMessage::GetLink(msg),
            NLM_F_REQUEST | NLM_F_DUMP,
        )?;
        let mut links = Vec::new();
        let mut interrupted = false;
        let mut buf = vec![0u8; RECV_BUF_SIZE];

        loop {
            let n = recv_full_datagram(&self.sock, &mut buf)?;
            let mut offset = 0usize;
            while let Some((frame, next_offset)) = next_nlmsg_frame(&buf[..n], offset) {
                offset = next_offset;
                if nlmsg_seq(frame) != expected_seq {
                    continue;
                }
                let msg_type = nlmsg_type(frame);
                let flags = nlmsg_flags(frame);
                if (flags & NLM_F_DUMP_INTR) != 0 {
                    interrupted = true;
                }
                if msg_type == RTM_NEWLINK {
                    if let Some(info) = LinkInfo::from_raw_link_payload(&frame[NLMSG_HDRLEN..]) {
                        links.push(info);
                    }
                    continue;
                }
                if let Ok(parsed) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(frame) {
                    match parsed.payload {
                        NetlinkPayload::Done(done_msg) => {
                            if done_msg.code < 0 {
                                return Err(io::Error::from_raw_os_error(-done_msg.code));
                            }
                            return Ok((links, interrupted));
                        }
                        NetlinkPayload::Error(err_msg) => match err_msg.code {
                            None => return Ok((links, interrupted)),
                            Some(code) => return Err(io::Error::from_raw_os_error(-code.get())),
                        },
                        _ => {}
                    }
                }
            }
        }
    }

    fn send_dump(
        &mut self,
        payload: RouteNetlinkMessage,
        strict_decode: bool,
    ) -> io::Result<DumpOutcome> {
        let expected_seq = self.send_packet(payload, NLM_F_REQUEST | NLM_F_DUMP)?;
        let mut state = DumpState::default();
        let mut buf = vec![0u8; RECV_BUF_SIZE];

        loop {
            let n = recv_full_datagram(&self.sock, &mut buf)?;
            if let Some(done_result) = parse_dump_datagram(&buf[..n], expected_seq, &mut state) {
                done_result?;
                if strict_decode {
                    if let Some(err) = state.first_decode_err {
                        return Err(err);
                    }
                }
                return Ok(DumpOutcome {
                    messages: state.messages,
                    interrupted: state.interrupted,
                });
            }
        }
    }
}

#[derive(Default)]
struct DumpState {
    messages: Vec<RouteNetlinkMessage>,
    interrupted: bool,
    first_decode_err: Option<io::Error>,
}

struct DumpOutcome {
    messages: Vec<RouteNetlinkMessage>,
    interrupted: bool,
}

/// Process a single received datagram for an in-flight Netlink dump.
///
/// Always continues scanning until `NLMSG_DONE` or `NLMSG_ERROR` so the kernel
/// dump (`cb_running`) is never abandoned mid-stream on an individual
/// undecodable message.
fn parse_dump_datagram(
    data: &[u8],
    expected_seq: u32,
    state: &mut DumpState,
) -> Option<io::Result<()>> {
    let mut offset = 0usize;
    while let Some((frame, next_offset)) = next_nlmsg_frame(data, offset) {
        offset = next_offset;
        if nlmsg_seq(frame) != expected_seq {
            continue;
        }
        match NetlinkMessage::<RouteNetlinkMessage>::deserialize(frame) {
            Ok(msg) => {
                if (msg.header.flags & NLM_F_DUMP_INTR) != 0 {
                    state.interrupted = true;
                }
                match msg.payload {
                    NetlinkPayload::InnerMessage(inner) => state.messages.push(inner),
                    NetlinkPayload::Done(done_msg) => {
                        if done_msg.code < 0 {
                            return Some(Err(io::Error::from_raw_os_error(-done_msg.code)));
                        }
                        return Some(Ok(()));
                    }
                    NetlinkPayload::Error(err_msg) => match err_msg.code {
                        None => return Some(Ok(())),
                        Some(code) => return Some(Err(io::Error::from_raw_os_error(-code.get()))),
                    },
                    _ => {}
                }
            }
            Err(err) => {
                if state.first_decode_err.is_none() {
                    state.first_decode_err = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("netlink decode: {err}"),
                    ));
                }
            }
        }
    }
    None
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

/// Receive one complete Netlink datagram on a blocking command socket,
/// peeking with `MSG_PEEK | MSG_TRUNC` first so `buf` is grown automatically
/// if the kernel sends a datagram larger than `RECV_BUF_SIZE`.
fn recv_full_datagram(sock: &Socket, buf: &mut Vec<u8>) -> io::Result<usize> {
    let needed = loop {
        let mut probe = [0u8; 0];
        let mut slice = &mut probe[..];
        match sock.recv_from(&mut slice, libc::MSG_PEEK | libc::MSG_TRUNC) {
            Ok((n, _)) => break n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    };

    if needed > buf.len() {
        buf.resize(needed, 0);
    }

    loop {
        let mut slice = &mut buf[..];
        match sock.recv_from(&mut slice, libc::MSG_TRUNC) {
            Ok((n, _)) => {
                if n > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("truncated netlink datagram ({n} > {})", buf.len()),
                    ));
                }
                return Ok(n);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn set_rx_buf_force(fd: RawFd, bytes: libc::c_int) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &bytes as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_recv_timeout(fd: RawFd, secs: libc::time_t) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: secs,
        tv_usec: 0,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn nlmsg_align_checked(len: usize) -> Option<usize> {
    len.checked_add(3).map(|v| v & !3)
}

fn nlmsg_type(frame: &[u8]) -> u16 {
    u16::from_ne_bytes([frame[4], frame[5]])
}

fn nlmsg_flags(frame: &[u8]) -> u16 {
    u16::from_ne_bytes([frame[6], frame[7]])
}

fn nlmsg_seq(frame: &[u8]) -> u32 {
    u32::from_ne_bytes([frame[8], frame[9], frame[10], frame[11]])
}

/// Extract the next bounded Netlink message frame (`NLMSG_OK`) starting at
/// `offset`, returning `(frame_slice, next_aligned_offset)`.
fn next_nlmsg_frame(data: &[u8], offset: usize) -> Option<(&[u8], usize)> {
    let slice = data.get(offset..)?;
    if slice.len() < NLMSG_HDRLEN {
        return None;
    }
    let raw_len = u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    if raw_len < NLMSG_HDRLEN || raw_len > slice.len() {
        return None;
    }
    let aligned = nlmsg_align_checked(raw_len)?;
    let next_offset = offset.saturating_add(aligned);
    Some((&slice[..raw_len], next_offset))
}

/// Parse all Netlink messages in a monitor datagram. Returns `Err` with the
/// first failing `(nlmsg_type, detail)` if any frame could not be framed or
/// decoded cleanly (signaling the caller to resync from kernel ground truth).
fn parse_monitor_datagram(
    data: &[u8],
    out: &mut Vec<MonitorEvent>,
) -> Result<(), (Option<u16>, String)> {
    let mut offset = 0usize;
    let mut first_err: Option<(Option<u16>, String)> = None;

    while offset < data.len() {
        let Some((frame, next_offset)) = next_nlmsg_frame(data, offset) else {
            return Err(first_err.unwrap_or_else(|| {
                (
                    None,
                    format!("malformed nlmsg frame at offset {offset}/{}", data.len()),
                )
            }));
        };
        offset = next_offset;

        let msg_type = nlmsg_type(frame);
        if msg_type == RTM_NEWLINK || msg_type == RTM_DELLINK {
            match LinkInfo::from_raw_link_payload(&frame[NLMSG_HDRLEN..]) {
                Some(info) if msg_type == RTM_NEWLINK => out.push(MonitorEvent::NewLink(info)),
                Some(info) => out.push(MonitorEvent::DelLink(info)),
                None => {
                    first_err.get_or_insert_with(|| {
                        (
                            Some(msg_type),
                            "failed to extract minimal link header/IFLA_IFNAME".to_string(),
                        )
                    });
                }
            }
            continue;
        }

        let msg = match NetlinkMessage::<RouteNetlinkMessage>::deserialize(frame) {
            Ok(msg) => msg,
            Err(err) => {
                first_err.get_or_insert_with(|| (Some(msg_type), format!("{err:?}")));
                continue;
            }
        };

        if let NetlinkPayload::InnerMessage(inner) = msg.payload {
            match inner {
                RouteNetlinkMessage::NewAddress(addr) => {
                    out.push(MonitorEvent::NewAddress(addr));
                }
                RouteNetlinkMessage::DelAddress(addr) => {
                    out.push(MonitorEvent::DelAddress(addr));
                }
                RouteNetlinkMessage::NewRoute(route) => {
                    out.push(MonitorEvent::NewRoute(route));
                }
                RouteNetlinkMessage::DelRoute(route) => {
                    out.push(MonitorEvent::DelRoute {
                        route,
                        pid: msg.header.port_number,
                    });
                }
                _ => {}
            }
        }
    }

    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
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
        assert!(parse_monitor_datagram(&buf, &mut events).is_ok());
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

        let len1 = nlmsg_align_checked(pkt1.header.length as usize).unwrap();
        let len2 = nlmsg_align_checked(pkt2.header.length as usize).unwrap();
        let mut combined = vec![0u8; len1 + len2];
        pkt1.serialize(&mut combined[..len1]);
        pkt2.serialize(&mut combined[len1..len1 + len2]);

        let mut events = Vec::new();
        assert!(parse_monitor_datagram(&combined, &mut events).is_ok());
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], MonitorEvent::NewRoute(_)));
        assert!(matches!(events[1], MonitorEvent::DelRoute { .. }));
    }

    #[test]
    fn dump_parser_propagates_negative_done_code_and_drains_past_decode_error() {
        use netlink_packet_core::DoneMessage;

        // 1. Negative DoneMessage.code must return an OS error.
        let mut done_err = DoneMessage::default();
        done_err.code = -libc::ENOMEM;
        let mut hdr = NetlinkHeader::default();
        hdr.sequence_number = 7;
        let mut pkt =
            NetlinkMessage::<RouteNetlinkMessage>::new(hdr, NetlinkPayload::Done(done_err));
        pkt.finalize();
        let mut buf = vec![0u8; pkt.header.length as usize];
        pkt.serialize(&mut buf);

        let mut state = DumpState::default();
        let res = parse_dump_datagram(&buf, 7, &mut state).expect("should finish on DONE");
        assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::ENOMEM));

        // 2. An undecodable message followed by NLMSG_DONE must still reach
        //    NLMSG_DONE (draining kernel cb_running) while recording decode err.
        let mut bad_frame = vec![0u8; 20];
        bad_frame[0..4].copy_from_slice(&20u32.to_ne_bytes()); // nlmsg_len
        bad_frame[4..6].copy_from_slice(&999u16.to_ne_bytes()); // unknown nlmsg_type
        bad_frame[8..12].copy_from_slice(&9u32.to_ne_bytes()); // seq = 9

        let mut done_ok_hdr = NetlinkHeader::default();
        done_ok_hdr.sequence_number = 9;
        done_ok_hdr.flags = NLM_F_DUMP_INTR;
        let mut done_pkt = NetlinkMessage::<RouteNetlinkMessage>::new(
            done_ok_hdr,
            NetlinkPayload::Done(DoneMessage::default()),
        );
        done_pkt.finalize();
        let mut done_buf = vec![0u8; done_pkt.header.length as usize];
        done_pkt.serialize(&mut done_buf);

        let mut combined = bad_frame;
        combined.extend_from_slice(&done_buf);

        let mut state = DumpState::default();
        let res = parse_dump_datagram(&combined, 9, &mut state).expect("should reach DONE");
        assert!(res.is_ok());
        assert!(state.interrupted);
        assert!(state.first_decode_err.is_some());
    }

    #[test]
    fn monitor_parser_rejects_malformed_nlmsg_lengths_and_reports_type() {
        let mut events = Vec::new();
        // Zero length
        assert!(parse_monitor_datagram(&[0u8; 16], &mut events).is_err());
        // Length smaller than header (12 < 16)
        let mut short = [0u8; 16];
        short[0..4].copy_from_slice(&12u32.to_ne_bytes());
        assert!(parse_monitor_datagram(&short, &mut events).is_err());
        // Length exceeding datagram size
        let mut huge = [0u8; 16];
        huge[0..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse_monitor_datagram(&huge, &mut events).is_err());

        // Valid frame length with unknown message type reports nlmsg_type
        let mut unknown = [0u8; 20];
        unknown[0..4].copy_from_slice(&20u32.to_ne_bytes());
        unknown[4..6].copy_from_slice(&999u16.to_ne_bytes());
        let (msg_type, _detail) = parse_monitor_datagram(&unknown, &mut events).unwrap_err();
        assert_eq!(msg_type, Some(999));
    }

    #[test]
    fn monitor_parser_decodes_rtm_dellink_with_unknown_ifla_attrs() {
        // Build an RTM_DELLINK (17) netlink message with a bogus IFLA_AF_SPEC(26)
        // attribute followed by IFLA_IFNAME("ppp0\0").
        let mut payload = vec![0u8; 16];
        payload[4..8].copy_from_slice(&10u32.to_ne_bytes()); // ifi_index
        payload.extend_from_slice(&6u16.to_ne_bytes()); // nla_len
        payload.extend_from_slice(&26u16.to_ne_bytes()); // IFLA_AF_SPEC
        payload.extend_from_slice(&[0xff, 0xff, 0x00, 0x00]);
        payload.extend_from_slice(&9u16.to_ne_bytes()); // nla_len
        payload.extend_from_slice(&3u16.to_ne_bytes()); // IFLA_IFNAME
        payload.extend_from_slice(b"ppp0\0\0\0\0");

        let total_len = (NLMSG_HDRLEN + payload.len()) as u32;
        let mut frame = vec![0u8; NLMSG_HDRLEN];
        frame[0..4].copy_from_slice(&total_len.to_ne_bytes());
        frame[4..6].copy_from_slice(&RTM_DELLINK.to_ne_bytes());
        frame.extend_from_slice(&payload);

        let mut events = Vec::new();
        assert!(parse_monitor_datagram(&frame, &mut events).is_ok());
        assert_eq!(events.len(), 1);
        match &events[0] {
            MonitorEvent::DelLink(info) => {
                assert_eq!(info.index, 10);
                assert_eq!(info.name, "ppp0");
            }
            other => panic!("expected DelLink, got {other:?}"),
        }
    }
}
