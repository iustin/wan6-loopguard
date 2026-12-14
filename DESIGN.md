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
- The on-link prefix route `2001:db8:4:9c00::/64 dev ppp0 proto kernel
  metric 256` is placed in table **`main`** (priority `32766`).

`wan6-loopguard` installs a companion route in **`main`**:

```text
blackhole 2001:db8:4:9c00::/64 dev lo proto wan6-loopguard metric 95
```

Because `local` is always consulted first:
- Traffic destined for the router's own `/128` hits `local` and is
  delivered locally as usual.
- Traffic destined for any *other* address inside `2001:db8:4:9c00::/64`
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

| Criterion | POSIX `sh` + `ip -6` | Python 3 + `ip -6` | Synchronous Rust + `RTNETLINK` |
|---|---|---|---|
| **Event parsing** | Fragile text scraping (`Deleted`, `table`, `via`, `dev` position, `20::/64` vs `2000::/3`). | JSON (`ip -j`) works for seeding; live `ip monitor` still scrapes text across older `iproute2`. | Typed Linux `RTNETLINK` binary ABI (`RouteMessage`, `RouteAttribute`, `Ipv6Addr`)—immune to CLI output changes. |
| **Signal & child lifecycle** | `ip monitor \| while read` hangs on `SIGTERM` or orphans `ip` without awkward FIFO/PID plumbing; no `pipefail`. | Clean `signal` + `subprocess.Popen` reaping. | Single-threaded `poll()` + `signalfd`; zero child processes, instant `SIGTERM` cleanup. |
| **Startup race & `ENOBUFS`** | Hard to monitor before seeding; cannot easily detect Netlink overflow. | Can spawn `ip monitor` before seeding; still relies on child process for overflow handling. | Monitor socket bound *before* initial dump; explicit `ENOBUFS` detection triggers immediate resync. |
| **Runtime footprint** | ~1–2 MB RAM, zero extra deps. | ~15–20 MB resident interpreter; sensitive to Python upgrades if using third-party packages. | ~1–2 MB RAM, single self-contained native binary, zero async runtime (`tokio` not used). |
| **Packaging / Auditability** | Easy to read, harder to get edge cases right. | Very readable; stdlib-only option available. | Small crate tree (`libc` + `netlink-sys` + `netlink-packet-{core,route}`), all packaged in Debian 13 (`trixie`). |

Choosing **synchronous** Rust (`netlink-sys` + `netlink-packet-route`
without `tokio`) keeps the dependency graph tiny (17 crates total, ~500 KB
stripped binary) while giving compile-time safety on code paths—like PPPoE
reconnects and ISP prefix renumbering—that may only execute weeks after
deployment.

---

## 3. How `RTNETLINK` Works & Why Two Sockets?

A Linux `NETLINK_ROUTE` socket (`AF_NETLINK`, `SOCK_DGRAM`) is a single
datagram receive queue between userspace and the kernel, used in two
distinct patterns:

1. **Synchronous Request / Response (RPC):** Userspace sends a request with
   a sequence number (`seq`), such as `RTM_GETROUTE` (multi-part dump
   ending in `NLMSG_DONE`) or `RTM_NEWROUTE`/`RTM_DELROUTE` with
   `NLM_F_ACK` (kernel replies with `NLMSG_ERROR` carrying `0` for success
   or a negative `errno`).
2. **Asynchronous Multicast Notifications (pub/sub):** When bound to
   multicast groups (`RTMGRP_LINK | RTMGRP_IPV6_ROUTE`), the kernel pushes
   unsolicited notifications (`seq = 0`) into the socket whenever *any*
   link or IPv6 route changes—including changes made by `wan6-loopguard`
   itself.

Sharing one socket for both jobs causes two classic Netlink bugs:
- **Interleaved messages:** Unsolicited multicast notifications can arrive
  in the middle of a multi-part `RTM_GETROUTE` dump or before an
  `NLMSG_ERROR` ACK, forcing every request helper to queue and replay
  unrelated events.
- **Overflow spillover:** A burst of multicast events can fill the receive
  buffer (`ENOBUFS`) and interfere with control operations like route
  replacement or shutdown cleanup.

`wan6-loopguard` avoids both cleanly by separating the two roles:

1. **`monitor_sock`** (`src/netlink.rs`): Non-blocking `NETLINK_ROUTE`
   socket bound to `RTMGRP_LINK | RTMGRP_IPV6_ROUTE` with a 1 MiB receive
   buffer hint. It is **only** read inside the main `poll()` loop.
2. **`cmd_sock`** (`src/netlink.rs`): Blocking `NETLINK_ROUTE` socket with
   **no** multicast subscriptions (`bind_auto()` + `NETLINK_EXT_ACK`). It
   is **only** used for synchronous dumps (`RTM_GETLINK`, `RTM_GETROUTE`)
   and route mutations (`RTM_NEWROUTE`, `RTM_DELROUTE`).

### Startup Ordering & Race Elimination

1. Block `SIGINT` and `SIGTERM` via `sigprocmask` and open a `signalfd`.
2. Open and bind **`monitor_sock` first**, so the kernel immediately begins
   buffering any route or link changes.
3. Open **`cmd_sock`** and run an initial full **reconciliation**.
4. Enter `poll([monitor_sock, signalfd], -1)`:
   - **`signalfd` readable:** Log shutdown, flush all IPv6 routes tagged
     with `PROTO` via `cmd_sock`, and exit `0`.
   - **`monitor_sock` readable:** Drain all queued datagrams (handling
     multiple 4-byte-aligned Netlink messages per datagram). If any event
     affects the watched interface's link state (`NewLink`/`DelLink` by
     name or tracked `ifindex`) or its IPv6 `main`-table unicast routes,
     run `reconcile()`.
   - **`ENOBUFS` on `monitor_sock`:** Log a warning and immediately run
     `reconcile()` to resynchronize from kernel ground truth.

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
  - `destination_prefix_length == 64` and destination is in `2000::/3`
    (`(octets[0] & 0xe0) == 0x20`)—excluding `20::/64`, `fe80::/64`,
    `fc00::/7`, `ff00::/8`, and `::/0`.
  - `RTA_OIF` matches the watched interface's current `ifindex` (tracked
    dynamically across PPPoE drops/reconnects), and neither `RTA_GATEWAY`
    nor `RTA_VIA` is present.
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
  6.x lookup order (`/usr/share/iproute2/rt_protos`,
  `/usr/share/iproute2/rt_protos.d/*.conf`, `/etc/iproute2/rt_protos`,
  `/etc/iproute2/rt_protos.d/*.conf`), ignoring non-`.conf` files and
  letting `/etc` override `/usr/share`.

---

## 6. Security Model (`systemd`)

Modifying Linux routing tables requires only `CAP_NET_ADMIN`—not full
`root`. The shipped `systemd/wan6-loopguard@.service` unit runs with:

- `DynamicUser=yes` (ephemeral unprivileged UID/GID)
- `CapabilityBoundingSet=CAP_NET_ADMIN` + `AmbientCapabilities=CAP_NET_ADMIN`
- `NoNewPrivileges=yes`
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`
- `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`,
  `ProtectControlGroups=yes`
- `RestrictAddressFamilies=AF_NETLINK` (cannot open IP/TCP/UDP/Unix
  network sockets)

In addition to `wan6-loopguard`'s own `signalfd` cleanup on `SIGTERM`,
`ExecStopPost=-/usr/local/sbin/wan6-loopguard --flush -p ${PROTO}` acts
as a fallback if the daemon is ever terminated with `SIGKILL` (for
example by the OOM killer). Running `--flush` through `wan6-loopguard`
itself (paired with `RestartPreventExitStatus=2`) guarantees that
reserved-protocol validation is still enforced and only `/64`
`blackhole`/`unreachable` routes in `RT_TABLE_MAIN` are ever removed.
