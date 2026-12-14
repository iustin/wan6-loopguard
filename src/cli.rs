// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

use std::fmt;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub interface: String,
    pub route_type: GuardRouteType,
    pub metric: u32,
    pub proto: u8,
    pub dry_run: bool,
    pub force: bool,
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

pub fn usage() -> String {
    format!(
        "\
Usage: wan6-loopguard [OPTIONS]

Prevent IPv6 WAN /64 ping-pong routing loops on NOARP / point-to-point
interfaces (RFC 6164 Section 5.1) by maintaining lower-metric blackhole or
unreachable routes via RTNETLINK.

Options:
  -i, --interface <iface>   WAN interface to watch (default: {DEFAULT_INTERFACE})
  -t, --type <type>         Route type: blackhole or unreachable (default: blackhole)
  -m, --metric <num>        Route metric, positive integer (default: {DEFAULT_METRIC})
  -p, --proto <id|name>     Route protocol ID or rt_protos name (default: {DEFAULT_PROTO})
  -n, --dry-run             Log intended route actions without modifying routes
  -f, --force               Allow interfaces lacking IFF_NOARP and IFF_POINTOPOINT
      --diagnose            Inspect interfaces, prefixes, gateways, and guard status
      --flush               Remove /64 blackhole/unreachable guard routes for --proto and exit
      --color <mode>        Color for --diagnose: auto, always, never (default: auto)
  -h, --help                Print this help message and exit
  -V, --version             Print version and exit"
    )
}

pub fn parse_args<I, S>(args: I, protos: &ProtoTable) -> Result<Action, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut interface: Option<String> = None;
    let mut route_type: Option<GuardRouteType> = None;
    let mut metric: Option<u32> = None;
    let mut proto = DEFAULT_PROTO;
    let mut dry_run = false;
    let mut force = false;
    let mut diagnose = false;
    let mut flush = false;
    let mut color: Option<ColorMode> = None;

    let mut iter = args.into_iter();
    while let Some(raw) = iter.next() {
        let arg = raw.as_ref();
        match arg {
            "--" => {
                if let Some(pos) = iter.next() {
                    return Err(format!("unexpected positional argument '{}'", pos.as_ref()));
                }
                break;
            }
            "-h" | "--help" => return Ok(Action::Help),
            "-V" | "--version" => return Ok(Action::Version),
            "-n" | "--dry-run" => dry_run = true,
            "-f" | "--force" => force = true,
            "--diagnose" => diagnose = true,
            "--flush" => flush = true,
            "-i" | "--interface" => {
                let val = next_value(&mut iter, arg)?;
                validate_interface(&val)?;
                interface = Some(val);
            }
            "-t" | "--type" => {
                let val = next_value(&mut iter, arg)?;
                route_type = Some(parse_route_type(&val)?);
            }
            "-m" | "--metric" => {
                let val = next_value(&mut iter, arg)?;
                metric = Some(parse_metric(&val)?);
            }
            "-p" | "--proto" => {
                let val = next_value(&mut iter, arg)?;
                proto = protos.resolve_safe_proto(&val)?;
            }
            "--color" => {
                let val = next_value(&mut iter, arg)?;
                color = Some(parse_color(&val)?);
            }
            _ if arg.starts_with("--") => {
                if let Some((flag, val)) = arg.split_once('=') {
                    match flag {
                        "--interface" => {
                            validate_interface(val)?;
                            interface = Some(val.to_string());
                        }
                        "--type" => route_type = Some(parse_route_type(val)?),
                        "--metric" => metric = Some(parse_metric(val)?),
                        "--proto" => proto = protos.resolve_safe_proto(val)?,
                        "--color" => color = Some(parse_color(val)?),
                        "--dry-run" | "--force" | "--diagnose" | "--flush" | "--help"
                        | "--version" => {
                            return Err(format!("option '{flag}' does not take a value"));
                        }
                        _ => return Err(format!("unknown option '{flag}'")),
                    }
                } else {
                    return Err(format!("unknown option '{arg}'"));
                }
            }
            _ if arg.starts_with('-') && arg.len() > 2 => {
                let mut chars = arg[1..].chars();
                while let Some(ch) = chars.next() {
                    let rest = chars.as_str();
                    match ch {
                        'n' => dry_run = true,
                        'f' => force = true,
                        'h' => return Ok(Action::Help),
                        'V' => return Ok(Action::Version),
                        'i' => {
                            let val = take_attached_or_next(rest, &mut iter, "-i")?;
                            validate_interface(&val)?;
                            interface = Some(val);
                            break;
                        }
                        't' => {
                            let val = take_attached_or_next(rest, &mut iter, "-t")?;
                            route_type = Some(parse_route_type(&val)?);
                            break;
                        }
                        'm' => {
                            let val = take_attached_or_next(rest, &mut iter, "-m")?;
                            metric = Some(parse_metric(&val)?);
                            break;
                        }
                        'p' => {
                            let val = take_attached_or_next(rest, &mut iter, "-p")?;
                            proto = protos.resolve_safe_proto(&val)?;
                            break;
                        }
                        _ => return Err(format!("unknown option '-{ch}'")),
                    }
                }
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option '{arg}'")),
            _ => return Err(format!("unexpected positional argument '{arg}'")),
        }
    }

    if diagnose && flush {
        return Err("--diagnose and --flush cannot be used together".to_string());
    }

    if diagnose {
        if route_type.is_some() || dry_run || force {
            return Err(
                "--type, --dry-run, and --force cannot be used with --diagnose".to_string(),
            );
        }
        return Ok(Action::Diagnose(DiagnoseConfig {
            interface,
            metric: metric.unwrap_or(DEFAULT_METRIC),
            proto,
            color: color.unwrap_or(ColorMode::Auto),
        }));
    }

    if flush {
        if interface.is_some()
            || route_type.is_some()
            || metric.is_some()
            || force
            || color.is_some()
        {
            return Err(
                "--flush only accepts --proto and --dry-run (not --interface, --type, --metric, --force, or --color)"
                    .to_string(),
            );
        }
        return Ok(Action::Flush(FlushConfig { proto, dry_run }));
    }

    if color.is_some() {
        return Err("--color is only valid with --diagnose".to_string());
    }

    Ok(Action::Run(Config {
        interface: interface.unwrap_or_else(|| DEFAULT_INTERFACE.to_string()),
        route_type: route_type.unwrap_or(GuardRouteType::Blackhole),
        metric: metric.unwrap_or(DEFAULT_METRIC),
        proto,
        dry_run,
        force,
    }))
}

fn next_value<I, S>(iter: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    iter.next()
        .map(|s| s.as_ref().to_string())
        .ok_or_else(|| format!("option '{flag}' requires an argument"))
}

fn take_attached_or_next<I, S>(rest: &str, iter: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    if !rest.is_empty() {
        Ok(rest.to_string())
    } else {
        next_value(iter, flag)
    }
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

fn parse_route_type(val: &str) -> Result<GuardRouteType, String> {
    match val {
        "blackhole" => Ok(GuardRouteType::Blackhole),
        "unreachable" => Ok(GuardRouteType::Unreachable),
        _ => Err(format!(
            "invalid route type '{val}' (expected 'blackhole' or 'unreachable')"
        )),
    }
}

fn parse_metric(val: &str) -> Result<u32, String> {
    match val.parse::<u32>() {
        Ok(m) if m >= 1 => Ok(m),
        _ => Err(format!(
            "invalid metric '{val}' (expected a positive integer >= 1)"
        )),
    }
}

fn parse_color(val: &str) -> Result<ColorMode, String> {
    match val {
        "auto" => Ok(ColorMode::Auto),
        "always" => Ok(ColorMode::Always),
        "never" => Ok(ColorMode::Never),
        _ => Err(format!(
            "invalid color mode '{val}' (expected 'auto', 'always', or 'never')"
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
                "-nf",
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
            vec!["--flush", "-i", "ppp0"],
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
