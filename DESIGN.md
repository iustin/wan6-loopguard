# Design & Architecture: `wan6-loopguard`

This document explains how `wan6-loopguard` works under the hood and why
specific architectural choices were made—intended for sysadmins evaluating,
auditing, or maintaining the daemon.

---

## 1. How the Routing Fix Works (Table Precedence)

Linux evaluates IPv6 policy routing rules (`ip -6 rule show`) in ascending
priority order:

```text
0:      from all lookup local
32766:  from all lookup main
```

When a PPPoE interface receives `2001:db8:4:9c00:1111:2222:3333:4444/64`
via kernel SLAAC/RA:

- The router's own `/128` address is placed in table **`local`**
  (priority `0`).
- The on-link prefix route `2001:db8:4:9c00::/64 dev ppp0 proto kernel metric 256`
  is placed in table **`main`** (priority `32766`).

`wan6-loopguard` installs a companion route in **`main`**:

```text
blackhole 2001:db8:4:9c00::/64 dev lo proto wan6-loopguard metric 95
```

Because `local` is always consulted first:

- Traffic destined for the router's own `/128` hits `local` and is
  delivered locally as usual.
- Traffic destined for any _other_ address inside `2001:db8:4:9c00::/64`
  misses `local`, enters `main`, and matches the `metric 95`
  `blackhole`/`unreachable` route before the `metric 256` `dev ppp0` route
  —breaking the RFC 6164 Section 5.1 ping-pong loop before the packet can
  enter `FORWARD` with `IN=ppp0 OUT=ppp0`.

---

## 2. Why Synchronous Rust + `RTNETLINK` Instead of Shell or Python?

Who actually needs this tool? Managed router distributions (such as
OpenWrt, which fixed CVE-2021-22161 in `odhcp6c`/`netifd`, or VyOS/OPNsense)
already handle this internally. The real target audience is **handcrafted
plain-Linux routers** (Debian, Ubuntu, Fedora, Arch, etc.) running `pppd` +
kernel RA + `systemd`.

| Criterion                    | POSIX `sh` + `ip -6`                                                                                            | Python 3 + `ip -6`                                                                              | Synchronous Rust + `RTNETLINK`                                                                                               |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| **Event parsing**            | Fragile text scraping (`Deleted`, `table`, `via`, `dev` position, `20::/64` vs `2000::/3`).                     | JSON (`ip -j`) works for seeding; live `ip monitor` still scrapes text across older `iproute2`. | Typed Linux `RTNETLINK` binary ABI (`RouteMessage`, `RouteAttribute`, `Ipv6Addr`)—immune to CLI output changes.              |
| **Signal & child lifecycle** | `ip monitor \| while read` hangs on `SIGTERM` or orphans `ip` without awkward FIFO/PID plumbing; no `pipefail`. | Clean `signal` + `subprocess.Popen` reaping.                                                    | Single-threaded `poll()` + `signalfd`; zero child processes, clean `SIGTERM` exit (hitless by default, optional `--flush-on-exit`). |
| **Startup race & `ENOBUFS`** | Hard to monitor before seeding; cannot easily detect Netlink overflow.                                          | Can spawn `ip monitor` before seeding; still relies on child process for overflow handling.     | Monitor socket bound _before_ initial dump; explicit `ENOBUFS` detection triggers immediate resync.                          |
| **Runtime footprint**        | ~1–2 MB RAM, zero extra deps.                                                                                   | ~15–20 MB resident interpreter; sensitive to Python upgrades if using third-party packages.     | ~3 MB RAM, single self-contained native binary, zero async runtime (`tokio` not used).                                       |
| **Packaging**                | No-op, any Linux machine, even busybox-only.                                                                    | Needs only Python, trivial on most machines, and a stdlib-only implementation is possible.      | Small crate tree (`libc` + `netlink-sys` + `netlink-packet-{core,route}` + `gumdrop`), all packaged in Debian 13 (`trixie`). |
| **Auditability**             | Easy to read, harder to get edge cases right.                                                                   | Very readable.                                                                                  | Not easily auditable, compensated by the option of running locked-down via systemd.                                          |

Choosing **synchronous** Rust (`netlink-sys` + `netlink-packet-route` without
`tokio`) keeps the dependency graph tiny (20 crates total, ~1.2 MB stripped
binary on amd64, ~970 KB on arm64) while giving compile-time safety on code
paths—like PPPoE reconnects and ISP prefix renumbering—that may only execute
weeks after deployment.

---

## 3. How `RTNETLINK` Works & Why Two Sockets?

A Linux `NETLINK_ROUTE` socket (`AF_NETLINK`, `SOCK_DGRAM`) is a single
datagram receive queue between userspace and the kernel, used in two
distinct patterns:

1. **Synchronous Request / Response (RPC):** Userspace sends a request with a
   sequence number (`seq`), such as `RTM_GETROUTE` (multi-part dump ending in
   `NLMSG_DONE`) or `RTM_NEWROUTE`/`RTM_DELROUTE` with `NLM_F_ACK` (kernel
   replies with `NLMSG_ERROR` carrying `0` for success or a negative `errno`).
2. **Asynchronous Multicast Notifications (pub/sub):** When bound to multicast
   groups (`RTMGRP_LINK | RTMGRP_IPV6_ROUTE | RTMGRP_IPV6_IFADDR`), the kernel
   pushes unsolicited notifications (`seq = 0`) into the socket whenever _any_
   link, IPv6 address, or IPv6 route changes—including changes made by
   `wan6-loopguard` itself.

Sharing one socket for both jobs causes two classic Netlink bugs:

- **Interleaved messages:** Unsolicited multicast notifications can arrive in
  the middle of a multi-part `RTM_GETROUTE` dump or before an `NLMSG_ERROR` ACK,
  forcing every request helper to queue and replay unrelated events.
- **Overflow spillover:** A burst of multicast events can fill the receive
  buffer (`ENOBUFS`) and interfere with control operations like route
  replacement or shutdown cleanup.

`wan6-loopguard` avoids both by separating the two roles:

1. **`monitor_sock`** (`src/netlink.rs`): Non-blocking `NETLINK_ROUTE`
   socket bound to `RTMGRP_LINK | RTMGRP_IPV6_ROUTE | RTMGRP_IPV6_IFADDR`
   with a 1 MiB receive buffer requested via `SO_RCVBUFFORCE` (falling
   back to `SO_RCVBUF` when unprivileged). It is **only** read inside the
   main `poll()` loop.
2. **`cmd_sock`** (`src/netlink.rs`): Blocking `NETLINK_ROUTE` socket with
   **no** multicast subscriptions (`bind_auto()`, `NETLINK_EXT_ACK`, and a
   5-second `SO_RCVTIMEO`). It is **only** used for synchronous dumps
   (`RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`) and route mutations
   (`RTM_NEWROUTE`, `RTM_DELROUTE`), peeking each datagram with
   `MSG_PEEK | MSG_TRUNC` so responses are never truncated.

### Startup Ordering & Race Elimination

1. Block `SIGINT`, `SIGTERM`, `SIGHUP`, and `SIGUSR1` via `sigprocmask`
   and open a `signalfd`.
2. Open and bind **`monitor_sock` first**, so the kernel immediately begins
   buffering any route, address, or link changes.
3. Open **`cmd_sock`** and run an initial full **reconciliation**.
4. Enter `poll([monitor_sock, signalfd], timeout_ms)`:
   - **`signalfd` readable:** Drain all queued signals so a coalesced
     `SIGUSR1` never swallows a termination signal. On `SIGUSR1`, log a
     non-blocking snapshot of in-memory daemon state (config, tracked link,
     guarded prefixes, uptime/counters, last reconcile outcome/retry state,
     and active deduplicated warnings) without Netlink I/O and continue
     running. On `SIGINT`/`SIGTERM`/`SIGHUP`, log shutdown and exit `0`
     while leaving guard routes in place so restarts, upgrades, and crash
     recoveries stay hitless (or, when `--flush-on-exit` is passed, flush
     all `/64` `blackhole`/`unreachable` guard routes in `RT_TABLE_MAIN`
     tagged with `PROTO` via `cmd_sock` first, exiting non-zero if cleanup
     failed).
   - **`monitor_sock` readable or `POLLERR`:** Drain all queued datagrams
     (handling multiple 4-byte-aligned Netlink messages per datagram, and
     clearing `sk_err` on `ENOBUFS`). If any event affects the watched
     interface's link state (`NewLink`/`DelLink` by name or tracked
     `ifindex`), its IPv6 addresses (`NewAddress`/`DelAddress`), its IPv6
     `main`-table unicast routes (including `RTA_MULTIPATH`), or an
     external deletion of one of our own `PROTO` guard routes (filtering
     out our own `cmd_sock` `nlmsg_pid`), run `reconcile()`.
   - **`ENOBUFS` or truncated/corrupt frame on `monitor_sock`:** Drain
     remaining buffered packets, log a warning, and immediately run
     `reconcile()` to resynchronize from kernel ground truth.
   - **Retry backoff:** If a reconciliation pass fails transiently, the
     `poll()` timeout schedules exponential backoff retries (1s up to 30s)
     until a pass succeeds.

---

## 4. Stateless Hitless Reconciliation & Safety Guardrails

Rather than keeping fragile in-memory shadow state of installed prefixes,
`reconcile()` (`src/filter.rs`) queries current links and IPv6 routes via
`cmd_sock` and computes a minimal diff (`ReconcilePlan`):

- **Exact route filtering:** Only matches routes where:
  - `address_family == AF_INET6`
  - Effective table (`RTA_TABLE` or `rtm_table`) is `RT_TABLE_MAIN` (254)
    —ignoring `local` and policy-routing tables (e.g., `table 100`).
  - `rtm_type == RTN_UNICAST`—automatically ignoring `BlackHole`,
    `Unreachable`, `Local`, `Anycast`, `Broadcast`, and `Multicast`.
  - `rtm_protocol` is `RTPROT_KERNEL` or `RTPROT_RA`—never overriding
    static or dynamic-routing-daemon prefixes.
  - `destination_prefix_length == 64`, `source_prefix_length == 0`
    (excluding SADR source-specific routes), and destination in `2000::/3`
    (`(octets[0] & 0xe0) == 0x20`)—excluding `20::/64`, `fe80::/64`,
    `fc00::/7`, `ff00::/8`, and `::/0`.
  - `RTA_OIF` matches the watched interface's current `ifindex` (tracked
    dynamically across PPPoE drops/reconnects), and neither `RTA_GATEWAY`
    nor `RTA_VIA` is present.
  - **Off-link (`L=0`) RAs:** In addition to on-link `/64` routes,
    `reconcile()` inspects dynamic (non-permanent, non-tentative) global
    unicast `/64` IPv6 addresses (`RTM_GETADDR` / `RTMGRP_IPV6_IFADDR`) on
    the watched interface so ISPs advertising `L=0` RAs (which create a
    SLAAC address without a `/64` prefix route, looping via `default`) are
    guarded seamlessly as well.
- **Hitless, non-clobbering updates:** Fresh guard slots are installed
  with `NLM_F_CREATE | NLM_F_EXCL` so the kernel itself rejects (`EEXIST`)
  any accidental collision with a foreign route at `(prefix/64, metric)`;
  `NLM_F_CREATE | NLM_F_REPLACE` is only used when replacing an existing
  guard route already tagged with our own protocol at the same metric.
  Stale or old-metric routes are removed afterward so metric or type
  changes remain hitless.
- **Safety guardrails:**
  1. **Link flags (`IFF_NOARP` / `IFF_POINTOPOINT`):** On broadcast
     Ethernet segments, Neighbor Discovery (NDP) handles unassigned
     addresses and other hosts share the `/64`. Refusing interfaces without
     `IFF_NOARP` or `IFF_POINTOPOINT` (unless `--force` is passed) prevents
     accidentally blackholing an Ethernet LAN/WAN.
  2. **Global-gateway conflict check:** Because every relevant unicast
     route event on the interface (including `default via ...`) triggers
     reconciliation, `wan6-loopguard` checks whether any `RTA_GATEWAY` on
     that interface falls inside the candidate `/64`. If so, it refuses to
     guard that `/64` and logs an error rather than breaking IPv6
     connectivity.
  3. **Metric & slot-collision guard:** If a matched kernel/RA `/64` route
     has `metric <= METRIC` or any non-owned route already occupies
     `(prefix/64, METRIC)` in `main`, `wan6-loopguard` logs a warning and
     skips installing rather than clobbering the existing route. Defaulting
     to metric `95` stays below both kernel SLAAC (`256`) and
     NetworkManager (`100`).

---

## 5. Route Protocol ID (`201`) & `iproute2` Integration

Because Linux attaches IPv6 `blackhole`/`unreachable` routes to `lo`
instead of `ppp0`, cleanup on interface disappearance or daemon shutdown
needs a safe way to distinguish `wan6-loopguard`'s routes from unrelated
static routes.

- **Choosing an unused protocol ID:** Linux `uapi/linux/rtnetlink.h` and
  `/usr/share/iproute2/rt_protos` reserve protocol numbers up through
  `192` (`eigrp`), leaving `193`–`254` unassigned. `wan6-loopguard`
  defaults to `201` so it stays cleanly out of the way of kernel and
  routing-daemon protocols.
- **Reserved protocol rejection:** `src/rt_protos.rs` explicitly rejects
  kernel and well-known routing-daemon protocols from Linux `rtnetlink.h`
  and `iproute2` (`unspec`, `redirect`, `kernel`, `boot`, `static`, `ra`,
  `gated`, `mrt`, `zebra`, `bird`, `dnrouted`, `xorp`, `ntk`, `dhcp`,
  `mrouted`, `keepalived`, `babel`, `ovn`, `openr`, `bgp`, `isis`, `ospf`,
  `rip`, `eigrp`) by both number and name so cleanup can never touch
  system or routing-daemon routes.
- **`rt_protos.d/*.conf` loading:** `wan6-loopguard` mirrors `iproute2`
  6.x precedence: if `/etc/iproute2/rt_protos` exists it is loaded instead
  of `/usr/share/iproute2/rt_protos`, followed by
  `/usr/share/iproute2/rt_protos.d/*.conf` and
  `/etc/iproute2/rt_protos.d/*.conf` (ignoring non-`.conf` files).

---

## 6. Security Model (`systemd`)

Modifying Linux routing tables requires only `CAP_NET_ADMIN`—not full
`root`. The shipped `systemd/wan6-loopguard@.service` unit runs with:

- `DynamicUser=yes` (ephemeral unprivileged UID/GID)
- `CapabilityBoundingSet=CAP_NET_ADMIN` + `AmbientCapabilities=CAP_NET_ADMIN`
- `NoNewPrivileges=yes`
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `PrivateDevices=yes`, `ProtectClock=yes`, `ProtectHostname=yes`,
  `ProtectProc=invisible`
- `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`,
  `ProtectControlGroups=yes`, `RestrictNamespaces=yes`,
  `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`
- `RestrictAddressFamilies=AF_NETLINK`, `SystemCallArchitectures=native`,
  `SystemCallFilter=@system-service` (cannot open IP/TCP/UDP/Unix network
  sockets or bypass seccomp via compat syscalls)

By default, `wan6-loopguard` and `systemd/wan6-loopguard@.service` leave
installed guard routes in place on daemon exit or crash so restarts,
binary upgrades, `TYPE`/`METRIC` changes, and crash recoveries remain
hitless without an unprotected window; the restarted instance reconciles
existing routes in place. Operators or package removal scripts that want
to tear down guard routes run `wan6-loopguard --flush -p ${PROTO}` (which
still enforces reserved-protocol validation and removes only `/64`
`blackhole`/`unreachable` routes in `RT_TABLE_MAIN`), or pass
`--flush-on-exit` to flush automatically on exit.
