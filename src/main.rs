// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

mod cli;
mod diagnose;
mod filter;
mod netlink;
mod rt_protos;

use std::collections::BTreeSet;
use std::env;
use std::io::{self, Write};
use std::mem::{self, MaybeUninit};
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::route::RouteMessage;
use netlink_packet_route::AddressFamily;

use crate::cli::{parse_args, usage, Action, Config, DiagnoseConfig, FlushConfig, GuardRouteType};
use crate::diagnose::{render_report, should_use_color};
use crate::filter::{
    compute_reconcile_plan, is_relevant_route_event, match_guard_route, LinkInfo, ReconcilePlan,
};
use crate::netlink::{MonitorError, MonitorEvent, NetlinkClient};
use crate::rt_protos::ProtoTable;

/// Initial and maximum retry backoff after a failed reconciliation pass.
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);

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
/// `SIGTERM`, `SIGHUP`, and `SIGUSR1` handling inside `poll()`.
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
            libc::sigaddset(mask.as_mut_ptr(), libc::SIGUSR1);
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

    /// Drain all currently pending signals from the `signalfd`.
    fn read_signals(&self) -> io::Result<Vec<i32>> {
        let mut signals = Vec::new();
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
            if n as usize == size {
                signals.push(info.ssi_signo as i32);
            }
            if (n as usize) < size {
                break;
            }
        }
        Ok(signals)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SignalAction {
    dump_state: bool,
    terminate: Option<i32>,
}

/// Classify a batch of drained signals so a coalesced `SIGUSR1` never
/// swallows a pending termination signal.
fn classify_signals(signals: &[i32]) -> SignalAction {
    let mut action = SignalAction {
        dump_state: false,
        terminate: None,
    };
    for &sig in signals {
        match sig {
            libc::SIGUSR1 => action.dump_state = true,
            _ => {
                action.terminate.get_or_insert(sig);
            }
        }
    }
    action
}

fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h{}m{}s", secs / 3600, (secs % 3600) / 60, secs % 60)
    } else {
        format!(
            "{}d{}h{}m{}s",
            secs / 86_400,
            (secs % 86_400) / 3600,
            (secs % 3600) / 60,
            secs % 60,
        )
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

    let addrs = match client.dump_ipv6_addresses() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("error: failed to dump IPv6 addresses: {err}");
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

    let report = render_report(
        &links,
        &addrs,
        &routes,
        protos,
        cfg,
        should_use_color(cfg.color),
    );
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

/// Minimal RTNETLINK operations needed by `DaemonState::reconcile`, abstracted
/// so reconciliation and retry behavior can be unit-tested without a kernel.
trait RouteBackend {
    fn dump_links(&mut self) -> io::Result<Vec<LinkInfo>>;
    fn dump_ipv6_addresses(&mut self) -> io::Result<Vec<AddressMessage>>;
    fn dump_ipv6_routes(&mut self) -> io::Result<Vec<RouteMessage>>;
    fn install_guard_route(
        &mut self,
        prefix: Ipv6Addr,
        kind: GuardRouteType,
        proto: u8,
        metric: u32,
        replace_existing: bool,
    ) -> io::Result<()>;
    fn delete_guard_route(
        &mut self,
        prefix: Ipv6Addr,
        kind: GuardRouteType,
        proto: u8,
        metric: Option<u32>,
    ) -> io::Result<()>;
}

impl RouteBackend for NetlinkClient {
    fn dump_links(&mut self) -> io::Result<Vec<LinkInfo>> {
        NetlinkClient::dump_links(self)
    }

    fn dump_ipv6_addresses(&mut self) -> io::Result<Vec<AddressMessage>> {
        NetlinkClient::dump_ipv6_addresses(self)
    }

    fn dump_ipv6_routes(&mut self) -> io::Result<Vec<RouteMessage>> {
        NetlinkClient::dump_ipv6_routes(self)
    }

    fn install_guard_route(
        &mut self,
        prefix: Ipv6Addr,
        kind: GuardRouteType,
        proto: u8,
        metric: u32,
        replace_existing: bool,
    ) -> io::Result<()> {
        NetlinkClient::install_guard_route(self, prefix, kind, proto, metric, replace_existing)
    }

    fn delete_guard_route(
        &mut self,
        prefix: Ipv6Addr,
        kind: GuardRouteType,
        proto: u8,
        metric: Option<u32>,
    ) -> io::Result<()> {
        NetlinkClient::delete_guard_route(self, prefix, kind, proto, metric)
    }
}

struct DaemonState<'a> {
    cfg: &'a Config,
    protos: &'a ProtoTable,
    logger: &'a Logger,
    started_at: Instant,
    tracked_link: Option<LinkInfo>,
    warned_not_susceptible: bool,
    active_warnings: BTreeSet<String>,
    last_dry_run_plan: Option<ReconcilePlan>,
    guarded_prefixes: BTreeSet<Ipv6Addr>,
    reconciles_total: u64,
    reconciles_failed: u64,
    last_reconcile_at: Option<Instant>,
    last_reconcile_error: Option<String>,
    monitor_events: u64,
    monitor_resyncs: u64,
}

fn describe_link_transition(prev: Option<&LinkInfo>, next: Option<&LinkInfo>) -> Option<String> {
    match (prev, next) {
        (None, Some(curr)) => Some(format!(
            "interface '{}' appeared (ifindex {}, [{}])",
            curr.name,
            curr.index,
            curr.format_flags()
        )),
        (Some(old), None) => Some(format!(
            "interface '{}' disappeared (was ifindex {})",
            old.name, old.index
        )),
        (Some(old), Some(curr)) if old.index != curr.index => Some(format!(
            "interface '{}' recreated (ifindex {} -> {}, [{}])",
            curr.name,
            old.index,
            curr.index,
            curr.format_flags()
        )),
        (Some(old), Some(curr)) if old.flags != curr.flags => Some(format!(
            "interface '{}' flags changed ([{}] -> [{}])",
            curr.name,
            old.format_flags(),
            curr.format_flags()
        )),
        _ => None,
    }
}

impl<'a> DaemonState<'a> {
    fn new(cfg: &'a Config, protos: &'a ProtoTable, logger: &'a Logger) -> Self {
        Self {
            cfg,
            protos,
            logger,
            started_at: Instant::now(),
            tracked_link: None,
            warned_not_susceptible: false,
            active_warnings: BTreeSet::new(),
            last_dry_run_plan: None,
            guarded_prefixes: BTreeSet::new(),
            reconciles_total: 0,
            reconciles_failed: 0,
            last_reconcile_at: None,
            last_reconcile_error: None,
            monitor_events: 0,
            monitor_resyncs: 0,
        }
    }

    fn format_state_lines(
        &self,
        now: Instant,
        retry_at: Option<Instant>,
        retry_backoff: Duration,
    ) -> Vec<String> {
        let mut lines = Vec::new();

        let mut options = Vec::new();
        if self.cfg.dry_run {
            options.push("dry-run");
        }
        if self.cfg.force {
            options.push("force");
        }
        if self.cfg.verbose {
            options.push("verbose");
        }
        if self.cfg.flush_on_exit {
            options.push("flush-on-exit");
        }
        let options_desc = if options.is_empty() {
            "none".to_string()
        } else {
            options.join(",")
        };
        lines.push(format!(
            "state: interface='{}' type={} metric={} proto={} options={options_desc}",
            self.cfg.interface,
            self.cfg.route_type,
            self.cfg.metric,
            self.protos.format_proto(self.cfg.proto),
        ));

        match &self.tracked_link {
            Some(link) => {
                let suscept = if link.is_susceptible() {
                    "yes"
                } else if self.cfg.force {
                    "no (forced)"
                } else {
                    "no (refused)"
                };
                lines.push(format!(
                    "state: link=present ifindex={} flags=[{}] susceptible={suscept}",
                    link.index,
                    link.format_flags(),
                ));
            }
            None => lines.push("state: link=absent".to_string()),
        }

        let prefix_key = if self.cfg.dry_run {
            "planned_prefixes"
        } else {
            "guarded_prefixes"
        };
        let prefix_val = if self.guarded_prefixes.is_empty() {
            "none".to_string()
        } else {
            self.guarded_prefixes
                .iter()
                .map(|p| format!("{p}/64"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        lines.push(format!("state: {prefix_key}={prefix_val}"));

        let uptime = format_duration(now.saturating_duration_since(self.started_at));
        lines.push(format!(
            "state: uptime={uptime} reconciles={} (failed={}) monitor_events={} monitor_resyncs={}",
            self.reconciles_total,
            self.reconciles_failed,
            self.monitor_events,
            self.monitor_resyncs,
        ));

        let last_reconcile = match self.last_reconcile_at {
            None => "none".to_string(),
            Some(ts) => {
                let ago = format_duration(now.saturating_duration_since(ts));
                match &self.last_reconcile_error {
                    None => format!("{ago} ago (ok)"),
                    Some(err) => format!("{ago} ago (error: {err})"),
                }
            }
        };
        let retry = match retry_at {
            None => "none".to_string(),
            Some(deadline) => {
                let rem = format_duration(deadline.saturating_duration_since(now));
                let next = format_duration(retry_backoff);
                format!("in {rem} (next_backoff={next})")
            }
        };
        lines.push(format!(
            "state: last_reconcile={last_reconcile} retry={retry}"
        ));

        if self.active_warnings.is_empty() {
            lines.push("state: active_warnings=none".to_string());
        } else {
            lines.push(format!(
                "state: active_warnings ({}):",
                self.active_warnings.len()
            ));
            for warn in &self.active_warnings {
                lines.push(format!("state:   {warn}"));
            }
        }

        lines
    }

    fn log_state(&self, now: Instant, retry_at: Option<Instant>, retry_backoff: Duration) {
        for line in self.format_state_lines(now, retry_at, retry_backoff) {
            self.logger.log(&line);
        }
    }

    fn reconcile<B: RouteBackend>(&mut self, client: &mut B) -> io::Result<()> {
        let res = self.reconcile_inner(client);
        self.reconciles_total = self.reconciles_total.saturating_add(1);
        self.last_reconcile_at = Some(Instant::now());
        match &res {
            Ok(()) => {
                self.last_reconcile_error = None;
            }
            Err(err) => {
                self.reconciles_failed = self.reconciles_failed.saturating_add(1);
                self.last_reconcile_error = Some(err.to_string());
            }
        }
        res
    }

    fn reconcile_inner<B: RouteBackend>(&mut self, client: &mut B) -> io::Result<()> {
        let links = client.dump_links()?;
        let next_link = links
            .into_iter()
            .find(|link| link.name == self.cfg.interface);

        if self.cfg.verbose {
            if let Some(msg) =
                describe_link_transition(self.tracked_link.as_ref(), next_link.as_ref())
            {
                self.logger.log(&msg);
            }
        }
        self.tracked_link = next_link;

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

        let addrs = client.dump_ipv6_addresses()?;
        let routes = client.dump_ipv6_routes()?;
        let plan = compute_reconcile_plan(
            &routes,
            &addrs,
            effective_ifindex,
            self.cfg.route_type,
            self.cfg.metric,
            self.cfg.proto,
        );

        // Avoid repeating identical [dry-run] output on periodic RA refreshes.
        if self.cfg.dry_run && self.last_dry_run_plan.as_ref() == Some(&plan) {
            if self.cfg.verbose {
                self.logger.log("reconcile: no changes");
            }
            return Ok(());
        }

        // Deduplicate ongoing conflict/metric warnings across periodic RA refreshes.
        let mut current_warnings = BTreeSet::new();
        for (prefix, conflicts) in &plan.skipped_gateway_conflicts {
            let gw_list = conflicts
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            current_warnings.insert(format!(
                "ERROR: refusing to guard {prefix}/64 on {}: active gateway {gw_list} lies inside this /64",
                self.cfg.interface
            ));
        }
        for (prefix, ra_metric) in &plan.metric_warnings {
            current_warnings.insert(format!(
                "WARNING: skipping {prefix}/64 on {}: kernel/RA metric {ra_metric} <= guard metric {}",
                self.cfg.interface, self.cfg.metric
            ));
        }
        for (prefix, foreign_proto) in &plan.skipped_slot_conflicts {
            let foreign_desc = self.protos.format_proto(*foreign_proto);
            current_warnings.insert(format!(
                "WARNING: skipping {prefix}/64 on {}: non-owned route (proto {foreign_desc}) already occupies metric {}",
                self.cfg.interface, self.cfg.metric
            ));
        }
        for msg in &current_warnings {
            if !self.active_warnings.contains(msg) {
                self.logger.log(msg);
            }
        }
        self.active_warnings = current_warnings;

        let proto_desc = self.protos.format_proto(self.cfg.proto);
        let mut first_err: Option<io::Error> = None;
        let mut guarded = plan.desired_prefixes.clone();

        // Install/replace desired routes first, then prune stale ones so
        // metric or type changes remain hitless. Continue across individual
        // failures so one bad route does not block the rest of the plan.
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
                match client.install_guard_route(
                    op.prefix,
                    self.cfg.route_type,
                    self.cfg.proto,
                    self.cfg.metric,
                    op.replace_existing,
                ) {
                    Ok(()) => self.logger.log(&format!(
                        "installed {} {}/64 proto {proto_desc} metric {}",
                        self.cfg.route_type, op.prefix, self.cfg.metric
                    )),
                    Err(err) => {
                        self.logger.log(&format!(
                            "warning: failed to install {} {}/64 proto {proto_desc} metric {}: {err}",
                            self.cfg.route_type, op.prefix, self.cfg.metric
                        ));
                        if !op.replace_existing {
                            guarded.remove(&op.prefix);
                        }
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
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
                match client.delete_guard_route(guard.prefix, guard.kind, guard.proto, guard.metric)
                {
                    Ok(()) => self.logger.log(&format!(
                        "removed {} {}/64 proto {proto_desc}{metric_desc}",
                        guard.kind, guard.prefix
                    )),
                    Err(err) => {
                        self.logger.log(&format!(
                            "warning: failed to remove {} {}/64 proto {proto_desc}{metric_desc}: {err}",
                            guard.kind, guard.prefix
                        ));
                        guarded.insert(guard.prefix);
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }

        self.guarded_prefixes = guarded;

        if self.cfg.verbose && plan.to_install.is_empty() && plan.to_delete.is_empty() {
            self.logger.log("reconcile: no route changes");
        }

        if self.cfg.dry_run {
            self.last_dry_run_plan = Some(plan);
        }

        if let Some(err) = first_err {
            return Err(err);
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
        MonitorEvent::NewAddress(addr) | MonitorEvent::DelAddress(addr) => {
            addr.header.family == AddressFamily::Inet6 && current_ifindex == Some(addr.header.index)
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

    let mut state = DaemonState::new(cfg, protos, &logger);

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
    let mut retry_at: Option<Instant> = None;
    let mut retry_backoff = INITIAL_RETRY_BACKOFF;

    loop {
        pollfds[0].revents = 0;
        pollfds[1].revents = 0;

        let timeout_ms: libc::c_int = match retry_at {
            None => -1,
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                remaining.as_millis().min(libc::c_int::MAX as u128) as libc::c_int
            }
        };

        let ready = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            logger.log(&format!("error: poll failed: {err}"));
            break;
        }

        if (pollfds[1].revents & (libc::POLLHUP | libc::POLLNVAL)) != 0 {
            logger.log("error: signalfd closed unexpectedly");
            break;
        }

        if (pollfds[1].revents & libc::POLLIN) != 0 {
            match sigfd.read_signals() {
                Ok(signals) => {
                    let action = classify_signals(&signals);
                    if action.dump_state {
                        logger.log("received SIGUSR1; dumping daemon state");
                        state.log_state(Instant::now(), retry_at, retry_backoff);
                    }
                    if let Some(sig) = action.terminate {
                        let sig_name = match sig {
                            libc::SIGINT => "SIGINT",
                            libc::SIGTERM => "SIGTERM",
                            libc::SIGHUP => "SIGHUP",
                            _ => "signal",
                        };
                        if cfg.flush_on_exit {
                            logger.log(&format!("received {sig_name}; cleaning up routes"));
                            let proto_label = protos.format_proto(cfg.proto);
                            return match client.flush_proto_routes(
                                cfg.proto,
                                &proto_label,
                                cfg.dry_run,
                                |line| {
                                    logger.log(line);
                                },
                            ) {
                                Ok(_) => ExitCode::SUCCESS,
                                Err(err) => {
                                    logger.log(&format!("warning: route cleanup failed: {err}"));
                                    ExitCode::FAILURE
                                }
                            };
                        }
                        logger.log(&format!(
                            "received {sig_name}; exiting (preserving guard routes)"
                        ));
                        return ExitCode::SUCCESS;
                    }
                }
                Err(err) => {
                    logger.log(&format!("error: signalfd read failed: {err}"));
                    break;
                }
            }
        }

        let mut needs_reconcile =
            ready == 0 && retry_at.is_some_and(|deadline| Instant::now() >= deadline);

        match classify_monitor_revents(pollfds[0].revents) {
            MonitorPollAction::Closed => {
                logger.log("error: RTNETLINK monitor socket closed unexpectedly");
                break;
            }
            MonitorPollAction::Drain => match monitor.drain_events() {
                Ok(events) => {
                    state.monitor_events = state.monitor_events.saturating_add(events.len() as u64);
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
                }
                Err(MonitorError::Overflow) => {
                    state.monitor_resyncs = state.monitor_resyncs.saturating_add(1);
                    logger.log("warning: RTNETLINK receive buffer overflow (ENOBUFS); resyncing");
                    needs_reconcile = true;
                }
                Err(MonitorError::Truncated(size)) => {
                    state.monitor_resyncs = state.monitor_resyncs.saturating_add(1);
                    logger.log(&format!(
                        "warning: RTNETLINK monitor datagram truncated ({size} bytes); resyncing"
                    ));
                    needs_reconcile = true;
                }
                Err(MonitorError::Decode { msg_type, detail }) => {
                    state.monitor_resyncs = state.monitor_resyncs.saturating_add(1);
                    let type_desc = msg_type
                        .map(|t| format!("nlmsg_type={t}"))
                        .unwrap_or_else(|| "framing".to_string());
                    logger.log(&format!(
                        "warning: RTNETLINK monitor decode error ({type_desc}: {detail}); resyncing"
                    ));
                    needs_reconcile = true;
                }
                Err(MonitorError::Io(err)) => {
                    logger.log(&format!("error: RTNETLINK monitor read failed: {err}"));
                    break;
                }
            },
            MonitorPollAction::Idle => {}
        }

        if needs_reconcile {
            match state.reconcile(&mut client) {
                Ok(()) => {
                    retry_at = None;
                    retry_backoff = INITIAL_RETRY_BACKOFF;
                }
                Err(err) => {
                    logger.log(&format!(
                        "warning: reconciliation failed ({err}); retrying in {}s",
                        retry_backoff.as_secs()
                    ));
                    retry_at = Some(Instant::now() + retry_backoff);
                    retry_backoff = (retry_backoff * 2).min(MAX_RETRY_BACKOFF);
                }
            }
        }
    }

    if cfg.flush_on_exit {
        let proto_label = protos.format_proto(cfg.proto);
        let _ = client.flush_proto_routes(cfg.proto, &proto_label, cfg.dry_run, |line| {
            logger.log(line)
        });
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::link::LinkFlags;
    use netlink_packet_route::route::{
        RouteAddress, RouteAttribute, RouteHeader, RouteProtocol, RouteType,
    };

    struct MockBackend {
        links: Vec<LinkInfo>,
        addrs: Vec<AddressMessage>,
        routes: Vec<RouteMessage>,
        fail_install_for: Option<Ipv6Addr>,
        installed: Vec<(Ipv6Addr, GuardRouteType, u8, u32, bool)>,
        deleted: Vec<(Ipv6Addr, GuardRouteType, u8, Option<u32>)>,
    }

    impl RouteBackend for MockBackend {
        fn dump_links(&mut self) -> io::Result<Vec<LinkInfo>> {
            Ok(self.links.clone())
        }

        fn dump_ipv6_addresses(&mut self) -> io::Result<Vec<AddressMessage>> {
            Ok(self.addrs.clone())
        }

        fn dump_ipv6_routes(&mut self) -> io::Result<Vec<RouteMessage>> {
            Ok(self.routes.clone())
        }

        fn install_guard_route(
            &mut self,
            prefix: Ipv6Addr,
            kind: GuardRouteType,
            proto: u8,
            metric: u32,
            replace_existing: bool,
        ) -> io::Result<()> {
            if self.fail_install_for == Some(prefix) {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            self.installed
                .push((prefix, kind, proto, metric, replace_existing));
            Ok(())
        }

        fn delete_guard_route(
            &mut self,
            prefix: Ipv6Addr,
            kind: GuardRouteType,
            proto: u8,
            metric: Option<u32>,
        ) -> io::Result<()> {
            self.deleted.push((prefix, kind, proto, metric));
            Ok(())
        }
    }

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
        let mut guard = RouteMessage::default();
        guard.header.address_family = AddressFamily::Inet6;
        guard.header.table = RouteHeader::RT_TABLE_MAIN;
        guard.header.kind = RouteType::BlackHole;
        guard.header.protocol = RouteProtocol::Other(201);
        guard.header.destination_prefix_length = 64;
        guard
            .attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet6(
                "2001:db8:4:9c00::".parse().unwrap(),
            )));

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

    #[test]
    fn reconcile_continues_remaining_actions_after_single_route_error() {
        let p1: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        let p2: Ipv6Addr = "2001:db8:2::".parse().unwrap();
        let p_stale: Ipv6Addr = "2001:db8:99::".parse().unwrap();

        let mk = |addr: Ipv6Addr, kind: RouteType, proto: RouteProtocol, oif: u32, metric: u32| {
            let mut m = RouteMessage::default();
            m.header.address_family = AddressFamily::Inet6;
            m.header.table = RouteHeader::RT_TABLE_MAIN;
            m.header.kind = kind;
            m.header.protocol = proto;
            m.header.destination_prefix_length = 64;
            m.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet6(addr)));
            m.attributes.push(RouteAttribute::Oif(oif));
            m.attributes.push(RouteAttribute::Priority(metric));
            m
        };

        let mut backend = MockBackend {
            links: vec![LinkInfo {
                index: 10,
                name: "ppp0".to_string(),
                flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp,
            }],
            addrs: Vec::new(),
            routes: vec![
                mk(p1, RouteType::Unicast, RouteProtocol::Kernel, 10, 256),
                mk(p2, RouteType::Unicast, RouteProtocol::Kernel, 10, 256),
                mk(
                    p_stale,
                    RouteType::BlackHole,
                    RouteProtocol::Other(201),
                    1,
                    95,
                ),
            ],
            fail_install_for: Some(p1),
            installed: Vec::new(),
            deleted: Vec::new(),
        };

        let cfg = Config {
            interface: "ppp0".to_string(),
            route_type: GuardRouteType::Blackhole,
            metric: 95,
            proto: 201,
            dry_run: false,
            force: false,
            verbose: false,
            flush_on_exit: false,
        };
        let protos = ProtoTable::default();
        let logger = Logger { timestamps: false };
        let mut state = DaemonState::new(&cfg, &protos, &logger);

        let res = state.reconcile(&mut backend);
        assert!(
            res.is_err(),
            "reconcile should surface the failed route error"
        );
        assert_eq!(
            backend.installed,
            vec![(p2, GuardRouteType::Blackhole, 201, 95, false)],
            "second prefix must still be installed despite first prefix failing"
        );
        assert_eq!(backend.deleted.len(), 1);
        assert_eq!(backend.deleted[0].0, p_stale);
        assert_eq!(state.guarded_prefixes, BTreeSet::from([p2]));
        assert_eq!(state.reconciles_total, 1);
        assert_eq!(state.reconciles_failed, 1);
        assert!(state.last_reconcile_error.is_some());
    }

    #[test]
    fn classify_signals_handles_usr1_and_coalesced_termination() {
        assert_eq!(
            classify_signals(&[]),
            SignalAction {
                dump_state: false,
                terminate: None,
            }
        );
        assert_eq!(
            classify_signals(&[libc::SIGUSR1, libc::SIGUSR1]),
            SignalAction {
                dump_state: true,
                terminate: None,
            }
        );
        assert_eq!(
            classify_signals(&[libc::SIGUSR1, libc::SIGTERM]),
            SignalAction {
                dump_state: true,
                terminate: Some(libc::SIGTERM),
            }
        );
        assert_eq!(
            classify_signals(&[libc::SIGINT, libc::SIGUSR1]),
            SignalAction {
                dump_state: true,
                terminate: Some(libc::SIGINT),
            }
        );
    }

    #[test]
    fn format_duration_renders_human_units() {
        assert_eq!(format_duration(Duration::from_secs(0)), "0s");
        assert_eq!(format_duration(Duration::from_secs(59)), "59s");
        assert_eq!(format_duration(Duration::from_secs(60)), "1m0s");
        assert_eq!(format_duration(Duration::from_secs(3661)), "1h1m1s");
        assert_eq!(format_duration(Duration::from_secs(93_784)), "1d2h3m4s");
    }

    #[test]
    fn format_state_lines_reports_daemon_state_and_warnings() {
        let cfg = Config {
            interface: "ppp0".to_string(),
            route_type: GuardRouteType::Blackhole,
            metric: 95,
            proto: 201,
            dry_run: false,
            force: false,
            verbose: true,
            flush_on_exit: true,
        };
        let protos = ProtoTable::default();
        let logger = Logger { timestamps: false };
        let start = Instant::now();
        let mut state = DaemonState::new(&cfg, &protos, &logger);
        state.started_at = start;
        state.tracked_link = Some(LinkInfo {
            index: 7,
            name: "ppp0".to_string(),
            flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp,
        });
        state
            .guarded_prefixes
            .insert("2001:db8:4:9c00::".parse().unwrap());
        state.reconciles_total = 3;
        state.reconciles_failed = 1;
        state.monitor_events = 12;
        state.monitor_resyncs = 1;
        state.last_reconcile_at = Some(start + Duration::from_secs(10));
        state.last_reconcile_error = Some("simulated error".to_string());
        state
            .active_warnings
            .insert("WARNING: example warning".to_string());

        let now = start + Duration::from_secs(15);
        let lines = state.format_state_lines(
            now,
            Some(now + Duration::from_secs(2)),
            Duration::from_secs(4),
        );
        let joined = lines.join("\n");
        assert!(joined.contains(
            "state: interface='ppp0' type=blackhole metric=95 proto=201 options=verbose,flush-on-exit"
        ));
        assert!(joined.contains(
            "state: link=present ifindex=7 flags=[UP, POINTOPOINT, NOARP] susceptible=yes"
        ));
        assert!(joined.contains("state: guarded_prefixes=2001:db8:4:9c00::/64"));
        assert!(joined.contains(
            "state: uptime=15s reconciles=3 (failed=1) monitor_events=12 monitor_resyncs=1"
        ));
        assert!(joined.contains(
            "state: last_reconcile=5s ago (error: simulated error) retry=in 2s (next_backoff=4s)"
        ));
        assert!(joined.contains("state: active_warnings (1):"));
        assert!(joined.contains("state:   WARNING: example warning"));
    }

    #[test]
    fn describes_watched_interface_transitions_for_verbose_mode() {
        let ppp_up = LinkInfo {
            index: 10,
            name: "ppp0".to_string(),
            flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp,
        };
        let ppp_down = LinkInfo {
            index: 10,
            name: "ppp0".to_string(),
            flags: LinkFlags::Pointopoint | LinkFlags::Noarp,
        };
        let ppp_new_idx = LinkInfo {
            index: 11,
            name: "ppp0".to_string(),
            flags: LinkFlags::Up | LinkFlags::Pointopoint | LinkFlags::Noarp,
        };

        assert!(describe_link_transition(None, None).is_none());
        assert!(describe_link_transition(Some(&ppp_up), Some(&ppp_up)).is_none());
        assert!(describe_link_transition(None, Some(&ppp_up))
            .unwrap()
            .contains("appeared (ifindex 10"));
        assert!(describe_link_transition(Some(&ppp_up), None)
            .unwrap()
            .contains("disappeared (was ifindex 10)"));
        assert!(describe_link_transition(Some(&ppp_up), Some(&ppp_new_idx))
            .unwrap()
            .contains("recreated (ifindex 10 -> 11"));
        assert!(describe_link_transition(Some(&ppp_up), Some(&ppp_down))
            .unwrap()
            .contains("flags changed"));
    }
}
