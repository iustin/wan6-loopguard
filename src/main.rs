// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

mod cli;
mod rt_protos;

use std::env;
use std::process::ExitCode;

use crate::cli::{parse_args, usage, Action};
use crate::rt_protos::ProtoTable;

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
        Action::Diagnose(cfg) => {
            eprintln!(
                "diagnose not yet implemented (proto={}, metric={}, color={:?}, iface={:?})",
                protos.format_proto(cfg.proto),
                cfg.metric,
                cfg.color,
                cfg.interface,
            );
            ExitCode::FAILURE
        }
        Action::Run(cfg) => {
            eprintln!(
                "daemon loop not yet implemented (iface={}, type={}, metric={}, proto={}, dry_run={}, force={})",
                cfg.interface,
                cfg.route_type,
                cfg.metric,
                protos.format_proto(cfg.proto),
                cfg.dry_run,
                cfg.force,
            );
            ExitCode::FAILURE
        }
    }
}
