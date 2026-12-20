// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

use std::io::{BufRead, BufReader};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_wan6-loopguard");

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_remove("JOURNAL_STREAM")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .output()
        .expect("failed to execute wan6-loopguard binary")
}

#[test]
fn help_and_version_exit_zero_on_stdout() {
    let help = run(&["--help"]);
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("Usage: wan6-loopguard"));
    assert!(stdout.contains("--diagnose"));
    assert!(stdout.contains("--flush"));
    assert!(stdout.contains("--flush-on-exit"));
    assert!(stdout.contains("--verbose"));
    assert!(help.stderr.is_empty());

    let ver = run(&["--version"]);
    assert!(ver.status.success());
    let stdout = String::from_utf8_lossy(&ver.stdout);
    assert_eq!(
        stdout.trim(),
        format!("wan6-loopguard {}", env!("CARGO_PKG_VERSION"))
    );
    assert!(ver.stderr.is_empty());
}

#[test]
fn invalid_args_and_reserved_protos_exit_with_code_two() {
    for args in [
        &["--unknown"][..],
        &["-p", "static"][..],
        &["-p", "kernel"][..],
        &["--flush", "-p", "ra"][..],
        &["--diagnose", "--flush"][..],
        &["--color", "always"][..],
    ] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 for {args:?}, got {:?}",
            out.status.code()
        );
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("error:"), "stderr for {args:?}: {stderr}");
    }
}

#[test]
fn diagnose_reads_live_netlink_plain_and_colored() {
    let plain = run(&["--diagnose", "--color=never"]);
    assert!(
        plain.status.success(),
        "diagnose failed: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let stdout = String::from_utf8_lossy(&plain.stdout);
    assert!(stdout.contains("rt_protos: proto 201"));
    assert!(stdout.contains("\nInterfaces:\n"));
    assert!(!stdout.contains('\x1b'));

    let colored = run(&["--diagnose", "--color=always"]);
    assert!(colored.status.success());
    let stdout = String::from_utf8_lossy(&colored.stdout);
    assert!(stdout.contains("\x1b["));
}

#[test]
fn diagnose_filters_interface_and_reports_missing() {
    let lo = run(&["--diagnose", "-i", "lo", "--color=never"]);
    assert!(lo.status.success());
    let stdout = String::from_utf8_lossy(&lo.stdout);
    assert!(stdout.contains("  lo "));
    assert!(stdout.contains("not susceptible"));

    let missing = run(&["--diagnose", "-i", "nonexistent99", "--color=never"]);
    assert!(missing.status.success());
    let stdout = String::from_utf8_lossy(&missing.stdout);
    assert!(stdout.contains("nonexistent99"));
    assert!(stdout.contains("NOT FOUND"));
}

#[test]
fn flush_dry_run_succeeds_unprivileged() {
    let out = run(&["--flush", "--dry-run", "-p", "201"]);
    assert!(
        out.status.success(),
        "flush --dry-run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn spawn_and_signal(
    sig: libc::c_int,
    expected_sig_name: &str,
    journal_stream: bool,
    flush_on_exit: bool,
) {
    let mut cmd = Command::new(BIN);
    cmd.args(["-i", "nonexistent99", "--dry-run", "-v"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if flush_on_exit {
        cmd.arg("--flush-on-exit");
    }
    if journal_stream {
        cmd.env("JOURNAL_STREAM", "1:2");
    } else {
        cmd.env_remove("JOURNAL_STREAM");
    }

    let mut child = cmd.spawn().expect("failed to spawn wan6-loopguard");
    let stderr = child.stderr.take().expect("stderr should be piped");
    let mut reader = BufReader::new(stderr);
    let mut log = String::new();

    // Wait deterministically until the daemon finishes initial reconcile and
    // enters the poll() loop.
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read stderr");
        assert!(n > 0, "daemon exited prematurely; stderr:\n{log}");
        log.push_str(&line);
        if line.contains("waiting for RTNETLINK events") {
            break;
        }
    }

    let rc = unsafe { libc::kill(child.id() as libc::pid_t, sig) };
    assert_eq!(rc, 0, "libc::kill failed");

    // Drain remaining stderr until EOF and wait for clean exit.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read stderr");
        if n == 0 {
            break;
        }
        log.push_str(&line);
        assert!(
            Instant::now() < deadline,
            "timed out waiting for shutdown; stderr:\n{log}"
        );
    }

    let status = child.wait().expect("wait for child");
    assert!(
        status.success(),
        "expected exit 0, got {status}; stderr:\n{log}"
    );
    let expected_msg = if flush_on_exit {
        format!("received {expected_sig_name}; cleaning up routes")
    } else {
        format!("received {expected_sig_name}; exiting (preserving guard routes)")
    };
    assert!(
        log.contains(&expected_msg),
        "missing shutdown log line '{expected_msg}'; stderr:\n{log}"
    );

    let first_line = log.lines().next().unwrap_or("");
    if journal_stream {
        assert!(
            first_line.starts_with("starting wan6-loopguard"),
            "expected no timestamp prefix with JOURNAL_STREAM, got: {first_line}"
        );
    } else {
        assert!(
            first_line.len() > 20 && first_line.as_bytes()[4] == b'-',
            "expected YYYY-MM-DD timestamp prefix without JOURNAL_STREAM, got: {first_line}"
        );
    }
}

#[test]
fn daemon_dry_run_handles_sigterm_and_sighup_cleanly() {
    spawn_and_signal(libc::SIGTERM, "SIGTERM", false, false);
    spawn_and_signal(libc::SIGHUP, "SIGHUP", true, true);
}

#[test]
fn daemon_dry_run_dumps_state_on_sigusr1_and_continues() {
    let mut child = Command::new(BIN)
        .args(["-i", "nonexistent99", "--dry-run"])
        .env("JOURNAL_STREAM", "1:2")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn wan6-loopguard");

    let stderr = child.stderr.take().expect("stderr should be piped");
    let mut reader = BufReader::new(stderr);
    let mut log = String::new();

    let read_until = |reader: &mut BufReader<_>, log: &mut String, needle: &str| {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read stderr");
            assert!(
                n > 0,
                "daemon exited before '{needle}' appeared; stderr:\n{log}"
            );
            log.push_str(&line);
            if line.contains(needle) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for '{needle}'; stderr:\n{log}"
            );
        }
    };

    read_until(&mut reader, &mut log, "waiting for RTNETLINK events");

    let pid = child.id() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGUSR1) }, 0);
    read_until(&mut reader, &mut log, "state: active_warnings=none");

    assert!(log.contains("received SIGUSR1; dumping daemon state"));
    assert!(log.contains("state: interface='nonexistent99' type=blackhole metric=95 proto="));
    assert!(log.contains("options=dry-run"));
    assert!(log.contains("state: link=absent"));
    assert!(log.contains("state: planned_prefixes=none"));
    assert!(log.contains("reconciles=1 (failed=0)"));
    assert!(log.contains("retry=none"));

    // Send a second SIGUSR1 to verify the daemon stays alive after dumping.
    let before_second = log.len();
    assert_eq!(unsafe { libc::kill(pid, libc::SIGUSR1) }, 0);
    read_until(&mut reader, &mut log, "state: active_warnings=none");
    assert!(log[before_second..].contains("received SIGUSR1; dumping daemon state"));

    // Now terminate cleanly with SIGTERM.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read stderr");
        if n == 0 {
            break;
        }
        log.push_str(&line);
    }

    let status = child.wait().expect("wait for child");
    assert!(
        status.success(),
        "expected exit 0, got {status}; stderr:\n{log}"
    );
    assert!(log.contains("received SIGTERM; exiting (preserving guard routes)"));
}

#[test]
fn bash_completion_script_passes_functional_and_help_sync_tests() {
    let script = format!("{}/tests/completion_test.sh", env!("CARGO_MANIFEST_DIR"));
    let out = Command::new("bash")
        .args([&script, BIN])
        .output()
        .expect("failed to execute tests/completion_test.sh");
    assert!(
        out.status.success(),
        "completion test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}
