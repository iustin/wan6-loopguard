# `wan6-loopguard`

A tiny, fail-safe Linux daemon that prevents IPv6 WAN `/64` **ping-pong
routing loops** on `NOARP` / point-to-point interfaces (such as PPPoE
`ppp0`) using direct `RTNETLINK`—while leaving kernel Router
Advertisements (SLAAC) fully in charge of your WAN interface.

[![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/iustin/wan6-loopguard/rust.yml?branch=main)](https://github.com/iustin/wan6-loopguard/actions/workflows/rust.yml)
[![Code coverage](https://img.shields.io/codecov/c/github/iustin/wan6-loopguard)](https://codecov.io/gh/iustin/wan6-loopguard)

## Why This Exists

In a few words, because I was annoyed by getting a storm of `router IN=ppp0
OUT=ppp0` messages from the kernel, every time a scanner would hit the range
that the provider assigns to my PPPoE link. In more words, and more precisely,
read on.

Many ISPs delivering IPv6 over PPPoE assign a dynamic global `/64` to the
router's `ppp0` interface via Router Advertisements (`proto kernel` / `proto
ra`), in addition to a routed LAN prefix (`/48` or `/56`). While a dedicated,
routed LAN prefix is usually known in advance, this dynamic `/64` cannot be
assumed, so statically adding a blackhole/unreachable route is not commonly
done.

And without a blackhole/unreachable route, on Linux, this triggers the
point-to-point **ping-pong routing loop** described in [RFC 6164 Section
5.1](https://datatracker.ietf.org/doc/html/rfc6164#section-5.1) (tracked in
OpenWrt as CVE-2021-22161):

1. The ISP routes the entire WAN `/64` down your PPPoE tunnel.
2. Linux binds only your router's own `/128` in the `local` routing table,
   while installing an on-link `<prefix>/64 dev ppp0 proto kernel metric 256`
   route in `main`.
3. Because PPPoE interfaces are `POINTOPOINT` and `NOARP` (no Ethernet
   Neighbor Discovery), any inbound internet scanner packet to an
   unassigned address in that `/64` misses `local`, matches the `/64` route
   back out `ppp0`, and hits Netfilter `FORWARD` with `IN=ppp0 OUT=ppp0`.
4. With a permissive or unlogged `FORWARD` policy, packets silently loop
   between your router and the ISP BRAS until `HOPLIMIT` hits 0. With a
   strict, logged firewall (e.g., monitored by `logcheck`), it produces
   constant noise like:

```text
Nov 26 13:23:14 router kernel: firewall IN=ppp0 OUT=ppp0 MAC= SRC=2001:db8:ffff:1dd5:46b5:d8f5:22da:2159 DST=2001:db8:4:9c00:28fd:445f:8a01:05ba LEN=64 TC=0 HOPLIMIT=46 FLOWLBL=0 PROTO=ICMPv6 TYPE=128 CODE=0 ID=33294 SEQ=1
```

Thus, the rationale for this program: `wan6-loopguard` watches `RTNETLINK` for
kernel/RA global unicast `/64` routes on your WAN interface and maintains a
lower-metric `blackhole` (or `unreachable`) route for each prefix, tagged with a
dedicated route protocol ID (default `201`, `wan6-loopguard`). Your router's own
`/128` stays reachable because Linux always evaluates the `local` routing table
(priority `0`) before `main` (priority `32766`).

### Why Not `accept_ra=0`, `odhcp6c`, or a Blanket Firewall Rule?

- **Fail-safe:** Kernel RA keeps managing your WAN address, lifetimes,
  MTU, and default route. If `wan6-loopguard` stops or crashes, IPv6
  connectivity is completely unaffected.
- **No userspace RA/DHCPv6 rewrite:** You do not need to disable kernel RA
  and replace it with a full userspace client like `odhcp6c`.
- **Does not mask real misconfigurations:** A blanket `IN=ppp0 OUT=ppp0 DROP`
  firewall rule would silently hide genuine forwarding mistakes elsewhere.

For a deeper look at how `wan6-loopguard` works internally (including the
two-socket Netlink design and why it is written in Rust rather than POSIX
shell or Python), see [DESIGN.md](DESIGN.md).

## Heads-up: AI involved

For full disclosure: Gemini 4 Neon proposed the initial design, which I reviewed
and approved, and wrote the code and tests. Afterwards, Gemini 4 Carbon and
Claude Opus 5.5 independently reviewed the implementation and found several
edge-case bugs that were subsequently fixed. I personally reviewed the code to
the best of my ability (though less thoroughly for the test suite) and tested it
on a live router across several scenarios, which uncovered one more bug and led
to a few feature additions.

All said and done, in my experience this works as intended.

## Diagnostics & Built-In Safety Checks

Before deploying, run the read-only diagnostics view (no root privileges
required):

```bash
wan6-loopguard --diagnose
```

It cross-references interfaces, link flags (`POINTOPOINT`/`NOARP`), active
kernel/RA `/64` prefixes, gateway next-hops, guard route status, and
`iproute2` `rt_protos` mapping in one view:

```text
rt_protos: proto 201 -> wan6-loopguard (mapped)

Interfaces:
  ppp0  [UP, LOWER_UP, POINTOPOINT, NOARP, MULTICAST]  susceptible (NOARP / POINTOPOINT)
    prefix   2001:db8:4:9c00::/64  (proto kernel, metric 256)
    gateway  fe80::1  OK (link-local)
    guard    blackhole  PROTECTED (proto wan6-loopguard (201), metric 95 < 256)

  eth0  [UP, LOWER_UP, BROADCAST, MULTICAST]  ethernet/broadcast (NDP active, not susceptible)
```

Two safety guardrails are enforced automatically at runtime:

- **Link-flag guardrail:** Refuses to install guard routes on interfaces
  that lack both `IFF_NOARP` and `IFF_POINTOPOINT` (such as normal Ethernet
  segments where NDP handles neighbors), unless `--force` is passed.
- **Global-gateway guardrail:** Verifies that no active gateway (`via`) on
  the watched interface lies inside the candidate `/64`. If an ISP ever
  uses a global gateway inside the WAN `/64` instead of link-local
  `fe80::...`, `wan6-loopguard` skips that prefix and logs an error rather
  than breaking outbound IPv6.

## Build & Installation

### Build

Requires a Rust toolchain (`rustc >= 1.77`). All crate dependencies
(`gumdrop`, `libc`, `netlink-sys`, `netlink-packet-core`,
`netlink-packet-route`) are also packaged in Debian 13 (`trixie`).

```bash
make release   # or: cargo build --release --locked
```

Other handy `Makefile` targets: `make test` (unit tests), `make check`
(`fmt`, `clippy`, and unit tests), `make test-netns` (real-kernel
integration tests inside an unprivileged `unshare -rn` network namespace),
and `sudo make install` (supports `PREFIX` and `DESTDIR`).

### Protocol selection

It is important that the protocol under which routes are installed is unique on
the machine, otherwise it is not possible to differentiate the routes that
`wan6-loopguard` installs from other routes. Further, if you have multiple
upstream links, see below under [Operational Notes](#operational-notes).

### Dry-Run Test

```bash
./target/release/wan6-loopguard -i ppp0 --dry-run
```

If you want to see more details in dry-run mode, add `--verbose`, and this will
log interface transitions, reconcile differences, etc.

### Install Binary, `iproute2` Protocol Name, and `systemd` Unit

```bash
sudo install -m 0755 target/release/wan6-loopguard /usr/local/sbin/wan6-loopguard
sudo install -D -m 0644 completions/wan6-loopguard.bash /usr/local/share/bash-completion/completions/wan6-loopguard
sudo install -D -m 0644 iproute2/wan6-loopguard.conf /etc/iproute2/rt_protos.d/wan6-loopguard.conf
sudo install -m 0644 systemd/wan6-loopguard@.service /etc/systemd/system/wan6-loopguard@.service
sudo systemctl daemon-reload
sudo systemctl enable --now wan6-loopguard@ppp0.service
```

> **Note:** On Debian 13+ / `iproute2` 6.x, `/etc/iproute2/rt_protos.d/`
> does not exist by default (`install -D` creates it). `iproute2` requires
> the `.conf` suffix for drop-in files. Installing the snippet is optional:
> `wan6-loopguard` defaults to numeric ID `201` and works without it, but
> installing the snippet makes `ip -6 route show` print
> `proto wan6-loopguard` and allows `-p wan6-loopguard`.

### Verification

```bash
wan6-loopguard --diagnose
ip -6 route show proto wan6-loopguard
ip -6 route get 2001:db8:4:9c00::dead:beef   # expected: "Invalid argument" (blackhole) or "Network is unreachable" (unreachable)
ip -6 route get <your-router-wan-ipv6>       # should still resolve to local
ping -6 -c 3 2606:4700:4700::1111
```

## CLI Options

| Flag                      | Default     | Description                                                                                                                                                  |
| ------------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `-i, --interface <iface>` | `ppp0`      | Point-to-point / `NOARP` WAN interface to watch.                                                                                                             |
| `-t, --type <type>`       | `blackhole` | `blackhole` (silent drop) or `unreachable` (ICMPv6 error per RFC 6164).                                                                                      |
| `-m, --metric <num>`      | `95`        | Route metric (`>= 1`); must be lower than the kernel RA `/64` metric (typically `256`, or `100` under NetworkManager).                                       |
| `-p, --proto <id\|name>`  | `201`       | Dedicated `iproute2` protocol ID or name. Reserved kernel and routing-daemon protocols (`kernel`, `static`, `ra`, `dhcp`, `bird`, `bgp`, etc.) are rejected. |
| `-n, --dry-run`           | off         | Log intended route operations without modifying the routing table.                                                                                           |
| `-f, --force`             | off         | Allow running on interfaces lacking `IFF_NOARP` and `IFF_POINTOPOINT`.                                                                                       |
| `-v, --verbose`           | off         | Log watched-interface transitions (`appeared`/`disappeared`/`recreated`/flag changes) and no-op reconciliations.                                             |
| `--flush-on-exit`         | off         | Remove `/64` guard routes tagged with `--proto` when the daemon exits (by default, routes are preserved across restarts and crashes).                        |
| `--diagnose`              | off         | Print read-only diagnostic status for links and `/64` prefixes and exit.                                                                                     |
| `--flush`                 | off         | Remove `/64` `blackhole`/`unreachable` guard routes in `main` tagged with `--proto` and exit.                                                                |
| `--color <mode>`          | `auto`      | Color mode for `--diagnose`: `auto` (TTY; honors `NO_COLOR` and `CLICOLOR_FORCE`), `always`, or `never`.                                                     |
| `-h, --help`              | —           | Print usage and exit.                                                                                                                                        |
| `-V, --version`           | —           | Print version and exit.                                                                                                                                      |

## Operational Notes

- **`blackhole` vs. `unreachable`:** `blackhole` drops scanner traffic
  silently without generating outbound ICMPv6 backscatter. `unreachable`
  complies strictly with RFC 6164 Section 5.1 by returning ICMPv6
  Destination Unreachable (rate-limited by the kernel). Override via
  `systemctl edit wan6-loopguard@ppp0`:

  ```ini
  [Service]
  Environment=TYPE=unreachable
  ```

- **Multi-WAN routers:** If you run multiple template instances (e.g.,
  `wan6-loopguard@ppp0` and `wan6-loopguard@ppp1`), you **must** assign a
  distinct `PROTO` per instance via `systemctl edit` (for example `201`
  and `202`, optionally adding both to
  `/etc/iproute2/rt_protos.d/wan6-loopguard.conf`). Because each instance
  prunes any guard routes tagged with its own `PROTO` that do not belong
  to its watched interface, two instances sharing a `PROTO` will actively
  delete each other's guard routes while running—not just on stop.
- **Hitless restarts & route persistence:** By default, `wan6-loopguard`
  leaves its guard routes in the kernel on exit or crash so `systemctl
  restart`, binary upgrades, `TYPE`/`METRIC` changes, and crash recoveries
  stay protected without a gap (the new instance reconciles existing routes
  hitlessly). When stopping or uninstalling the service permanently, run
  `wan6-loopguard --flush -p <proto>` to remove guard routes—or pass
  `--flush-on-exit` if you prefer teardown on every stop.
- **Inspecting live daemon state (`SIGUSR1`):** Send `SIGUSR1` (e.g.,
  `systemctl kill -s USR1 wan6-loopguard@ppp0`) to log a snapshot of the
  daemon's in-memory state (tracked link, guarded prefixes, reconcile and
  monitor counters, retry status, and active deduplicated warnings) to
  `stderr` / `journald` without performing Netlink I/O or interrupting
  operation. Compare with `wan6-loopguard --diagnose -i ppp0` to inspect
  live kernel state.
- **Static LAN `/48` or `/56` companion route:** `wan6-loopguard` only
  manages dynamic WAN `/64` prefixes. If your ISP also routes a static LAN
  allocation (such as a `/48` or `/56`) to your router, add a high-metric
  static blackhole route so unassigned LAN subnets do not loop back out
  your default route either:

  ```bash
  ip -6 route add blackhole 2001:db8:abcd::/48 metric 1024
  ```

## License

Copyright (C) 2026 Iustin Pop. Licensed under the
[GNU General Public License v2.0 or later](LICENSE) (`GPL-2.0-or-later`).
