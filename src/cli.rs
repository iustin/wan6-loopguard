// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

use std::fmt;
use std::str::FromStr;

use gumdrop::Options;

use crate::rt_protos::{ProtoTable, DEFAULT_PROTO};

pub const DEFAULT_INTERFACE: &str = "ppp0";
/// Default guard route metric.
///
/// Must be lower than the WAN `/64` prefix route metric (256 for Linux kernel
/// SLAAC, 100 for NetworkManager defaults), so 95 wins over both without
/// colliding with either.
pub const DEFAULT_METRIC: u32 = 95;

/// Linux IFNAMSIZ (16 bytes including trailing NUL).
const MAX_IFACE_LEN: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardRouteType {
    Blackhole,
    Unreachable,
}

impl fmt::Display for GuardRouteType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blackhole => f.write_str("blackhole"),
            Self::Unreachable => f.write_str("unreachable"),
        }
    }
}

impl FromStr for GuardRouteType {
    type Err = String;

    fn from_str(val: &str) -> Result<Self, Self::Err> {
        match val {
            "blackhole" => Ok(Self::Blackhole),
            "unreachable" => Ok(Self::Unreachable),
            _ => Err(format!(
                "invalid route type '{val}' (expected 'blackhole' or 'unreachable')"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

impl FromStr for ColorMode {
    type Err = String;

    fn from_str(val: &str) -> Result<Self, Self::Err> {
        match val {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            _ => Err(format!(
                "invalid color mode '{val}' (expected 'auto', 'always', or 'never')"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub interface: String,
    pub route_type: GuardRouteType,
    pub metric: u32,
    pub proto: u8,
    pub dry_run: bool,
    pub force: bool,
    pub verbose: bool,
    pub flush_on_exit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnoseConfig {
    pub interface: Option<String>,
    pub metric: u32,
    pub proto: u8,
    pub color: ColorMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlushConfig {
    pub proto: u8,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Run(Config),
    Diagnose(DiagnoseConfig),
    Flush(FlushConfig),
    Help,
    Version,
}

#[derive(Debug, Options)]
struct RawOptions {
    #[options(
        short = "i",
        long = "interface",
        meta = "IFACE",
        help = "WAN interface to watch (default: ppp0)"
    )]
    interface: Option<String>,

    #[options(
        short = "t",
        long = "type",
        meta = "TYPE",
        help = "route type: blackhole or unreachable (default: blackhole)"
    )]
    route_type: Option<GuardRouteType>,

    #[options(
        short = "m",
        long = "metric",
        meta = "NUM",
        help = "route metric, positive integer (default: 95)"
    )]
    metric: Option<String>,

    #[options(
        short = "p",
        long = "proto",
        meta = "ID|NAME",
        help = "route protocol ID or rt_protos name (default: 201)"
    )]
    proto: Option<String>,

    #[options(
        short = "n",
        long = "dry-run",
        help = "log intended route actions without modifying routes"
    )]
    dry_run: bool,

    #[options(
        short = "f",
        long = "force",
        help = "allow interfaces lacking IFF_NOARP and IFF_POINTOPOINT"
    )]
    force: bool,

    #[options(
        short = "v",
        long = "verbose",
        help = "log watched-interface transitions and no-op reconciliations"
    )]
    verbose: bool,

    #[options(
        no_short,
        long = "flush-on-exit",
        help = "remove guard routes for --proto when the daemon exits"
    )]
    flush_on_exit: bool,

    #[options(
        no_short,
        long = "diagnose",
        help = "inspect interfaces, prefixes, gateways, and guard status"
    )]
    diagnose: bool,

    #[options(
        no_short,
        long = "flush",
        help = "remove /64 blackhole/unreachable guard routes for --proto and exit"
    )]
    flush: bool,

    #[options(
        no_short,
        long = "color",
        meta = "MODE",
        help = "color for --diagnose: auto, always, never (default: auto)"
    )]
    color: Option<ColorMode>,

    #[options(short = "h", long = "help", help = "print this help message and exit")]
    help: bool,

    #[options(short = "V", long = "version", help = "print version and exit")]
    version: bool,
}

pub fn usage() -> String {
    format!(
        "\
Usage: wan6-loopguard [OPTIONS]

Prevent IPv6 WAN /64 ping-pong routing loops on NOARP / point-to-point
interfaces (RFC 6164 Section 5.1) by maintaining lower-metric blackhole or
unreachable routes via RTNETLINK.

{}",
        RawOptions::usage()
    )
}

pub fn parse_args<I, S>(args: I, protos: &ProtoTable) -> Result<Action, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw_args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let opts = RawOptions::parse_args_default(&raw_args).map_err(|e| e.to_string())?;

    if opts.help {
        return Ok(Action::Help);
    }
    if opts.version {
        return Ok(Action::Version);
    }

    if let Some(ref iface) = opts.interface {
        validate_interface(iface)?;
    }

    let metric = match opts.metric {
        Some(ref val) => Some(parse_metric(val)?),
        None => None,
    };

    let proto = match opts.proto {
        Some(ref val) => protos.resolve_safe_proto(val)?,
        None => DEFAULT_PROTO,
    };

    if opts.diagnose && opts.flush {
        return Err("--diagnose and --flush cannot be used together".to_string());
    }

    if opts.diagnose {
        if opts.route_type.is_some()
            || opts.dry_run
            || opts.force
            || opts.verbose
            || opts.flush_on_exit
        {
            return Err(
                "--type, --dry-run, --force, --verbose, and --flush-on-exit cannot be used with --diagnose"
                    .to_string(),
            );
        }
        return Ok(Action::Diagnose(DiagnoseConfig {
            interface: opts.interface,
            metric: metric.unwrap_or(DEFAULT_METRIC),
            proto,
            color: opts.color.unwrap_or(ColorMode::Auto),
        }));
    }

    if opts.flush {
        if opts.interface.is_some()
            || opts.route_type.is_some()
            || metric.is_some()
            || opts.force
            || opts.verbose
            || opts.flush_on_exit
            || opts.color.is_some()
        {
            return Err(
                "--flush only accepts --proto and --dry-run (not --interface, --type, --metric, --force, --verbose, --flush-on-exit, or --color)"
                    .to_string(),
            );
        }
        return Ok(Action::Flush(FlushConfig {
            proto,
            dry_run: opts.dry_run,
        }));
    }

    if opts.color.is_some() {
        return Err("--color is only valid with --diagnose".to_string());
    }

    Ok(Action::Run(Config {
        interface: opts
            .interface
            .unwrap_or_else(|| DEFAULT_INTERFACE.to_string()),
        route_type: opts.route_type.unwrap_or(GuardRouteType::Blackhole),
        metric: metric.unwrap_or(DEFAULT_METRIC),
        proto,
        dry_run: opts.dry_run,
        force: opts.force,
        verbose: opts.verbose,
        flush_on_exit: opts.flush_on_exit,
    }))
}

fn validate_interface(iface: &str) -> Result<(), String> {
    if iface.is_empty() || iface == "." || iface == ".." {
        return Err(format!("invalid interface name '{iface}'"));
    }
    if iface.len() > MAX_IFACE_LEN {
        return Err(format!(
            "interface name '{iface}' exceeds Linux IFNAMSIZ limit ({MAX_IFACE_LEN} bytes)"
        ));
    }
    // Mirror Linux kernel dev_valid_name(): forbid NUL, '/', ':', and whitespace.
    if iface
        .chars()
        .any(|c| c == '\0' || c == '/' || c == ':' || c.is_ascii_whitespace())
    {
        return Err(format!("invalid interface name '{iface}'"));
    }
    Ok(())
}

fn parse_metric(val: &str) -> Result<u32, String> {
    match val.parse::<u32>() {
        Ok(m) if m >= 1 => Ok(m),
        _ => Err(format!(
            "invalid metric '{val}' (expected a positive integer >= 1)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_protos() -> ProtoTable {
        ProtoTable::from_entries(&[(2, "kernel"), (201, "wan6-loopguard")])
    }

    #[test]
    fn defaults_are_sane() {
        let protos = test_protos();
        let action = parse_args::<[&str; 0], _>([], &protos).unwrap();
        assert_eq!(
            action,
            Action::Run(Config {
                interface: "ppp0".to_string(),
                route_type: GuardRouteType::Blackhole,
                metric: 95,
                proto: 201,
                dry_run: false,
                force: false,
                verbose: false,
                flush_on_exit: false,
            })
        );
    }

    #[test]
    fn parses_short_long_and_attached_options() {
        let protos = test_protos();
        let action = parse_args(
            [
                "-ippp1",
                "--type=unreachable",
                "-m",
                "50",
                "-pwan6-loopguard",
                "-nfv",
                "--flush-on-exit",
            ],
            &protos,
        )
        .unwrap();
        assert_eq!(
            action,
            Action::Run(Config {
                interface: "ppp1".to_string(),
                route_type: GuardRouteType::Unreachable,
                metric: 50,
                proto: 201,
                dry_run: true,
                force: true,
                verbose: true,
                flush_on_exit: true,
            })
        );
    }

    #[test]
    fn parses_diagnose_mode() {
        let protos = test_protos();
        let action = parse_args(["--diagnose", "--color=never", "-p", "200"], &protos).unwrap();
        assert_eq!(
            action,
            Action::Diagnose(DiagnoseConfig {
                interface: None,
                metric: 95,
                proto: 200,
                color: ColorMode::Never,
            })
        );

        let filtered = parse_args(["--diagnose", "-i", "ppp0"], &protos).unwrap();
        assert_eq!(
            filtered,
            Action::Diagnose(DiagnoseConfig {
                interface: Some("ppp0".to_string()),
                metric: 95,
                proto: 201,
                color: ColorMode::Auto,
            })
        );
    }

    #[test]
    fn parses_flush_mode_and_rejects_diagnose_plus_flush() {
        let protos = test_protos();
        let action = parse_args(["--flush", "-p", "wan6-loopguard", "-n"], &protos).unwrap();
        assert_eq!(
            action,
            Action::Flush(FlushConfig {
                proto: 201,
                dry_run: true,
            })
        );
        assert!(parse_args(["--diagnose", "--flush"], &protos).is_err());
    }

    #[test]
    fn rejects_invalid_options_and_values() {
        let protos = test_protos();
        for bad in [
            vec!["-t", "prohibit"],
            vec!["-m", "0"],
            vec!["-m", "-5"],
            vec!["-m", "abc"],
            vec!["-p", "2"],
            vec!["-p", "kernel"],
            vec!["-p", "256"],
            vec!["-i", ""],
            vec!["-i", "."],
            vec!["-i", ".."],
            vec!["-i", "ppp0:0"],
            vec!["-i", "thisnameiswaytoolongforlinux"],
            vec!["-i", "ppp/0"],
            vec!["--color", "rainbow"],
            vec!["--color=never"],
            vec!["--diagnose", "--dry-run"],
            vec!["--diagnose", "--verbose"],
            vec!["--diagnose", "--flush-on-exit"],
            vec!["--flush", "-i", "ppp0"],
            vec!["--flush", "-v"],
            vec!["--flush", "--flush-on-exit"],
            vec!["--dry-run=true"],
            vec!["--", "extra"],
            vec!["--unknown"],
            vec!["ppp0"],
            vec!["-i"],
        ] {
            assert!(
                parse_args(&bad, &protos).is_err(),
                "expected {bad:?} to fail"
            );
        }
    }

    #[test]
    fn handles_help_and_version() {
        let protos = test_protos();
        assert_eq!(parse_args(["-h"], &protos).unwrap(), Action::Help);
        assert_eq!(parse_args(["--help"], &protos).unwrap(), Action::Help);
        assert_eq!(parse_args(["-V"], &protos).unwrap(), Action::Version);
        assert_eq!(parse_args(["--version"], &protos).unwrap(), Action::Version);
    }
}
