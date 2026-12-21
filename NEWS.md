# News

## Version 0.2.2

*released Mon, 21 Dec 2026*

New features and packaging improvements:

- Add bash completion script (`completions/wan6-loopguard.bash`,
  installed to `share/bash-completion/completions/wan6-loopguard`),
  providing mode-aware option completion, live interface names from
  `/sys/class/net`, route types, color modes, and custom `rt_protos.d`
  protocol names, together with functional tests and `shellcheck`
  linting in `Makefile` and CI.
- Widen `netlink-packet-core` (`>=0.7, <0.9`), `netlink-packet-route`
  (`>=0.21, <0.33`), and `netlink-sys` (`>=0.8, <0.10`) dependency
  ranges so the source builds unmodified against Debian trixie, Debian
  testing/sid, and newer crates.io releases; update `Cargo.lock` and
  raise the minimum supported Rust version (`rust-version`) from `1.71`
  to `1.77`.

## Version 0.2.1

*released Sun, 20 Dec 2026*

Metadata-only fixup release: update the package version in `Cargo.toml`,
`Cargo.lock`, and the `wan6-loopguard(8)` man page (which were still at
`0.1.0` in the `v0.2.0` tag). No functional changes compared to `0.2.0`.

## Version 0.2.0

*released Sat, 19 Dec 2026*

Behavior changes:

- Guard routes are now preserved in the kernel on daemon exit or crash
  by default (and `ExecStopPost` route flushing has been removed from
  `wan6-loopguard@.service`), so `systemctl restart`, binary upgrades,
  `TYPE`/`METRIC` edits, and crash recoveries remain hitless without an
  unprotected window. Run `wan6-loopguard --flush` when permanently
  stopping or uninstalling the service, or pass the new
  `--flush-on-exit` option to restore automatic route removal on exit.

New features:

- Sending `SIGUSR1` to a running daemon now logs a non-blocking snapshot
  of its in-memory state (configuration, tracked link status, guarded or
  planned `/64` prefixes, uptime and reconcile/monitor counters, last
  reconciliation outcome and retry backoff, and active deduplicated
  warnings) to `stderr` without performing Netlink I/O or interrupting
  operation.

## Version 0.1.0

*released Tue, 15 Dec 2026*

Initial release of `wan6-loopguard`:

- Event-driven Linux RTNETLINK daemon maintaining lower-metric IPv6 `/64`
  `blackhole` or `unreachable` guard routes on `IFF_NOARP` /
  `IFF_POINTOPOINT` WAN interfaces (covering both on-link kernel/RA
  prefix routes and `L=0` off-link dynamic SLAAC addresses).
- Safety guardrails against broadcast interfaces (unless `--force`),
  global gateways inside a candidate `/64`, metric/slot collisions, and
  reserved `rt_protos` identifiers.
- Read-only `--diagnose` mode, standalone `--flush` mode, hardened
  `systemd` template unit (`wan6-loopguard@.service`), `iproute2`
  `rt_protos.d` drop-in, and `wan6-loopguard(8)` man page.
