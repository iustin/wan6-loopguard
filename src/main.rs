// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

mod cli;
mod diagnose;
mod filter;
mod netlink;
mod rt_protos;

use std::env;
use std::io::{self, Write};
use std::mem::{self, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;

use crate::cli::{parse_args, usage, Action, Config, DiagnoseConfig, FlushConfig};
use crate::diagnose::{render_report, should_use_color};
use crate::filter::{
    compute_reconcile_plan, is_relevant_route_event, match_guard_route, LinkInfo, ReconcilePlan,
};
use crate::netlink::{MonitorError, MonitorEvent, NetlinkClient};
use crate::rt_protos::ProtoTable;

struct Logger {
    timestamps: bool,
}

impl Logger {
    fn new() -> Self {
        // systemd/journald already prefixes every log line with a timestamp.
        let timestamps = env::var_os("JOURNAL_STREAM").is_none();
        Self { timestamps }
    }

    fn log(&self, msg: &str) {
        let mut stderr = io::stderr().lock();
        if self.timestamps {
            let ts = format_local_timestamp();
            let _ = writeln!(stderr, "{ts} {msg}");
        } else {
            let _ = writeln!(stderr, "{msg}");
        }
    }
}

fn format_local_timestamp() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return "0000-00-00 00:00:00".to_string();
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
        )
    }
}

/// RAII wrapper around a Linux `signalfd` for clean, race-free `SIGINT`,
/// `SIGTERM`, and `SIGHUP` handling inside `poll()`.
struct SignalFd {
    fd: OwnedFd,
}

impl SignalFd {
    fn new() -> io::Result<Self> {
        unsafe {
            let mut mask = MaybeUninit::<libc::sigset_t>::uninit();
            libc::sigemptyset(mask.as_mut_ptr());
            libc::sigaddset(mask.as_mut_ptr(), libc::SIGINT);
            libc::sigaddset(mask.as_mut_ptr(), libc::SIGTERM);
            libc::sigaddset(mask.as_mut_ptr(), libc::SIGHUP);
            let mask = mask.assume_init();

            if libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }

            let raw = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd: OwnedFd::from_raw_fd(raw),
            })
        }
    }

    /// Drain pending signal info and return the first received signal number.
    fn read_signal(&self) -> io::Result<Option<i32>> {
        let mut sig_num = None;
        let mut info: libc::signalfd_siginfo = unsafe { mem::zeroed() };
        let size = mem::size_of::<libc::signalfd_siginfo>();

        loop {
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    &mut info as *mut libc::signalfd_siginfo as *mut libc::c_void,
                    size,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n as usize == size && sig_num.is_none() {
                sig_num = Some(info.ssi_signo as i32);
            }
            if (n as usize) < size {
                break;
            }
        }
        Ok(sig_num)
    }
}

impl AsRawFd for SignalFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn main() -> ExitCode {
    let protos = ProtoTable::load_system();
    let action = match parse_args(env::args().skip(1), &protos) {
        Ok(action) => action,
        Err(err) => {
            eprintln!("error: {err}\n\n{}", usage());
            return ExitCode::from(2);
        }
    };

    match action {
        Action::Help => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Action::Version => {
            println!("wan6-loopguard {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Action::Diagnose(cfg) => run_diagnose(&cfg, &protos),
        Action::Flush(cfg) => run_flush(&cfg, &protos),
        Action::Run(cfg) => run_daemon(&cfg, &protos),
    }
}

fn run_diagnose(cfg: &DiagnoseConfig, protos: &ProtoTable) -> ExitCode {
    let mut client = match NetlinkClient::open_command_only() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: failed to open RTNETLINK socket: {err}");
            return ExitCode::FAILURE;
        }
    };

    let links = match client.dump_links() {
        Ok(l) => l,
        Err(err) => {
            eprintln!("error: failed to dump links: {err}");
            return ExitCode::FAILURE;
        }
    };

    let routes = match client.dump_ipv6_routes() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to dump IPv6 routes: {err}");
            return ExitCode::FAILURE;
        }
    };

    let report = render_report(&links, &routes, protos, cfg, should_use_color(cfg.color));
    print!("{report}");
    ExitCode::SUCCESS
}

fn run_flush(cfg: &FlushConfig, protos: &ProtoTable) -> ExitCode {
    let logger = Logger::new();
    let mut client = match NetlinkClient::open_command_only() {
        Ok(c) => c,
        Err(err) => {
            logger.log(&format!("error: failed to open RTNETLINK socket: {err}"));
            return ExitCode::FAILURE;
        }
    };

    let proto_label = protos.format_proto(cfg.proto);
    match client.flush_proto_routes(cfg.proto, &proto_label, cfg.dry_run, |line| {
        logger.log(line);
    }) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            logger.log(&format!("error: flush failed: {err}"));
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MonitorPollAction {
    Idle,
    /// Socket is readable or has a pending socket error (e.g. `ENOBUFS` sets
    /// `POLLERR` on Netlink sockets); drain to read events or clear `ENOBUFS`.
    Drain,
    /// Socket hung up or descriptor invalid.
    Closed,
}

fn classify_monitor_revents(revents: libc::c_short) -> MonitorPollAction {
    if (revents & (libc::POLLHUP | libc::POLLNVAL)) != 0 {
        MonitorPollAction::Closed
    } else if (revents & (libc::POLLIN | libc::POLLERR)) != 0 {
        MonitorPollAction::Drain
    } else {
        MonitorPollAction::Idle
    }
}

struct DaemonState<'a> {
    cfg: &'a Config,
    protos: &'a ProtoTable,
    logger: &'a Logger,
    tracked_link: Option<LinkInfo>,
    warned_not_susceptible: bool,
    last_dry_run_plan: Option<ReconcilePlan>,
}

impl<'a> DaemonState<'a> {
    fn reconcile(&mut self, client: &mut NetlinkClient) -> io::Result<()> {
        let links = client.dump_links()?;
        self.tracked_link = links
            .into_iter()
            .find(|link| link.name == self.cfg.interface);

        let effective_ifindex = match &self.tracked_link {
            Some(link) if link.is_susceptible() || self.cfg.force => {
                self.warned_not_susceptible = false;
                Some(link.index)
            }
            Some(link) => {
                if !self.warned_not_susceptible {
                    self.logger.log(&format!(
                        "WARNING: interface '{}' [{}] lacks IFF_NOARP and IFF_POINTOPOINT; refusing to guard a broadcast/NDP interface without --force",
                        link.name,
                        link.format_flags()
                    ));
                    self.warned_not_susceptible = true;
                }
                None
            }
            None => {
                self.warned_not_susceptible = false;
                None
            }
        };

        let routes = client.dump_ipv6_routes()?;
        let plan = compute_reconcile_plan(
            &routes,
            effective_ifindex,
            self.cfg.route_type,
            self.cfg.metric,
            self.cfg.proto,
        );

        // Avoid repeating identical [dry-run] output on periodic RA refreshes.
        if self.cfg.dry_run && self.last_dry_run_plan.as_ref() == Some(&plan) {
            return Ok(());
        }

        for (prefix, conflicts) in &plan.skipped_gateway_conflicts {
            let gw_list = conflicts
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            self.logger.log(&format!(
                "ERROR: refusing to guard {prefix}/64 on {}: active gateway {gw_list} lies inside this /64",
                self.cfg.interface
            ));
        }

        for (prefix, ra_metric) in &plan.metric_warnings {
            self.logger.log(&format!(
                "WARNING: skipping {prefix}/64 on {}: kernel/RA metric {ra_metric} <= guard metric {}",
                self.cfg.interface, self.cfg.metric
            ));
        }

        for (prefix, foreign_proto) in &plan.skipped_slot_conflicts {
            let foreign_desc = self.protos.format_proto(*foreign_proto);
            self.logger.log(&format!(
                "WARNING: skipping {prefix}/64 on {}: non-owned route (proto {foreign_desc}) already occupies metric {}",
                self.cfg.interface, self.cfg.metric
            ));
        }

        let proto_desc = self.protos.format_proto(self.cfg.proto);

        // Install/replace desired routes first, then prune stale ones so
        // metric or type changes remain hitless.
        for op in &plan.to_install {
            let verb = if op.replace_existing {
                "replace"
            } else {
                "add"
            };
            if self.cfg.dry_run {
                self.logger.log(&format!(
                    "[dry-run] {verb} {} {}/64 proto {proto_desc} metric {}",
                    self.cfg.route_type, op.prefix, self.cfg.metric
                ));
            } else {
                client.install_guard_route(
                    op.prefix,
                    self.cfg.route_type,
                    self.cfg.proto,
                    self.cfg.metric,
                    op.replace_existing,
                )?;
                self.logger.log(&format!(
                    "installed {} {}/64 proto {proto_desc} metric {}",
                    self.cfg.route_type, op.prefix, self.cfg.metric
                ));
            }
        }

        for guard in &plan.to_delete {
            let metric_desc = guard
                .metric
                .map(|m| format!(" metric {m}"))
                .unwrap_or_default();
            if self.cfg.dry_run {
                self.logger.log(&format!(
                    "[dry-run] delete {} {}/64 proto {proto_desc}{metric_desc}",
                    guard.kind, guard.prefix
                ));
            } else {
                client.delete_guard_route(guard.prefix, guard.kind, guard.proto, guard.metric)?;
                self.logger.log(&format!(
                    "removed {} {}/64 proto {proto_desc}{metric_desc}",
                    guard.kind, guard.prefix
                ));
            }
        }

        if self.cfg.dry_run {
            self.last_dry_run_plan = Some(plan);
        }

        Ok(())
    }
}

/// Determine whether a multicast monitor event should trigger a reconciliation.
fn event_requires_reconcile(
    event: &MonitorEvent,
    target_iface: &str,
    current_ifindex: Option<u32>,
    our_proto: u8,
    cmd_port_id: u32,
) -> bool {
    match event {
        MonitorEvent::NewLink(link) | MonitorEvent::DelLink(link) => {
            link.name == target_iface || current_ifindex == Some(link.index)
        }
        MonitorEvent::NewRoute(route) => {
            current_ifindex.is_some_and(|idx| is_relevant_route_event(route, idx))
        }
        MonitorEvent::DelRoute { route, pid } => {
            if current_ifindex.is_some_and(|idx| is_relevant_route_event(route, idx)) {
                return true;
            }
            // Self-heal if an external actor deletes one of our guard routes.
            *pid != cmd_port_id && match_guard_route(route).is_some_and(|g| g.proto == our_proto)
        }
    }
}

fn run_daemon(cfg: &Config, protos: &ProtoTable) -> ExitCode {
    let logger = Logger::new();

    let sigfd = match SignalFd::new() {
        Ok(s) => s,
        Err(err) => {
            logger.log(&format!("error: failed to initialize signalfd: {err}"));
            return ExitCode::FAILURE;
        }
    };

    let (mut client, monitor) = match NetlinkClient::open_with_monitor() {
        Ok(pair) => pair,
        Err(err) => {
            logger.log(&format!("error: failed to open RTNETLINK sockets: {err}"));
            return ExitCode::FAILURE;
        }
    };

    let mode_tag = if cfg.dry_run { " [dry-run]" } else { "" };
    logger.log(&format!(
        "starting wan6-loopguard{mode_tag} on interface '{}' (type={}, metric={}, proto={})",
        cfg.interface,
        cfg.route_type,
        cfg.metric,
        protos.format_proto(cfg.proto),
    ));

    let mut state = DaemonState {
        cfg,
        protos,
        logger: &logger,
        tracked_link: None,
        warned_not_susceptible: false,
        last_dry_run_plan: None,
    };

    if let Err(err) = state.reconcile(&mut client) {
        logger.log(&format!("error: initial reconciliation failed: {err}"));
        return ExitCode::FAILURE;
    }

    if state.tracked_link.is_none() {
        logger.log(&format!(
            "interface '{}' is not present yet; waiting for RTNETLINK events",
            cfg.interface
        ));
    }

    let mut pollfds = [
        libc::pollfd {
            fd: monitor.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: sigfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    let cmd_port_id = client.port_id();

    loop {
        pollfds[0].revents = 0;
        pollfds[1].revents = 0;

        let ready = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            logger.log(&format!("error: poll failed: {err}"));
            break;
        }

        if (pollfds[1].revents & libc::POLLIN) != 0 {
            let sig = sigfd.read_signal().ok().flatten();
            let sig_name = match sig {
                Some(libc::SIGINT) => "SIGINT",
                Some(libc::SIGTERM) => "SIGTERM",
                Some(libc::SIGHUP) => "SIGHUP",
                _ => "signal",
            };
            logger.log(&format!("received {sig_name}; cleaning up routes"));
            let proto_label = protos.format_proto(cfg.proto);
            return match client.flush_proto_routes(cfg.proto, &proto_label, cfg.dry_run, |line| {
                logger.log(line);
            }) {
                Ok(_) => ExitCode::SUCCESS,
                Err(err) => {
                    logger.log(&format!("warning: route cleanup failed: {err}"));
                    ExitCode::FAILURE
                }
            };
        }

        match classify_monitor_revents(pollfds[0].revents) {
            MonitorPollAction::Closed => {
                logger.log("error: RTNETLINK monitor socket closed unexpectedly");
                break;
            }
            MonitorPollAction::Drain => match monitor.drain_events() {
                Ok(events) => {
                    let mut needs_reconcile = false;
                    let current_ifindex = state.tracked_link.as_ref().map(|l| l.index);

                    for event in &events {
                        if event_requires_reconcile(
                            event,
                            &cfg.interface,
                            current_ifindex,
                            cfg.proto,
                            cmd_port_id,
                        ) {
                            needs_reconcile = true;
                        }
                    }

                    if needs_reconcile {
                        if let Err(err) = state.reconcile(&mut client) {
                            logger.log(&format!("warning: reconciliation failed: {err}"));
                        }
                    }
                }
                Err(MonitorError::Overflow) => {
                    logger.log("warning: RTNETLINK receive buffer overflow (ENOBUFS); resyncing");
                    if let Err(err) = state.reconcile(&mut client) {
                        logger.log(&format!("warning: resync failed: {err}"));
                    }
                }
                Err(MonitorError::Io(err)) => {
                    logger.log(&format!("error: RTNETLINK monitor read failed: {err}"));
                    break;
                }
            },
            MonitorPollAction::Idle => {}
        }
    }

    let proto_label = protos.format_proto(cfg.proto);
    let _ = client.flush_proto_routes(cfg.proto, &proto_label, cfg.dry_run, |line| {
        logger.log(line)
    });
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_revents_drains_on_pollerr_so_enobufs_resyncs() {
        assert_eq!(classify_monitor_revents(0), MonitorPollAction::Idle);
        assert_eq!(
            classify_monitor_revents(libc::POLLIN),
            MonitorPollAction::Drain
        );
        assert_eq!(
            classify_monitor_revents(libc::POLLERR),
            MonitorPollAction::Drain
        );
        assert_eq!(
            classify_monitor_revents(libc::POLLIN | libc::POLLERR),
            MonitorPollAction::Drain
        );
        assert_eq!(
            classify_monitor_revents(libc::POLLHUP),
            MonitorPollAction::Closed
        );
        assert_eq!(
            classify_monitor_revents(libc::POLLNVAL),
            MonitorPollAction::Closed
        );
    }

    #[test]
    fn external_guard_deletion_triggers_self_healing_reconcile() {
        use netlink_packet_route::route::{
            RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteType,
        };
        use netlink_packet_route::AddressFamily;

        let mut guard = RouteMessage::default();
        guard.header.address_family = AddressFamily::Inet6;
        guard.header.table = RouteHeader::RT_TABLE_MAIN;
        guard.header.kind = RouteType::BlackHole;
        guard.header.protocol = RouteProtocol::Other(201);
        guard.header.destination_prefix_length = 64;
        guard.attributes.push(RouteAttribute::Destination(
            RouteAddress::Inet6("2001:db8:4:9c00::".parse().unwrap()),
        ));

        let external = MonitorEvent::DelRoute {
            route: guard.clone(),
            pid: 9999,
        };
        assert!(event_requires_reconcile(
            &external,
            "ppp0",
            Some(10),
            201,
            1234
        ));

        // Self-originated deletions should not trigger a redundant reconcile.
        let own = MonitorEvent::DelRoute {
            route: guard,
            pid: 1234,
        };
        assert!(!event_requires_reconcile(&own, "ppp0", Some(10), 201, 1234));
    }
}
