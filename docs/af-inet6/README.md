# AF_INET6 — record / port / diff

Rung: wire the AF_INET6 socket family (loopback-only in this rung;
no IPv6 wire routing yet — see "Scope" below).

## Record

`record.c` probes host Linux (loopback only, plus one unroutable
peer) and prints one JSON object per case to `cases.jsonl`
(41 cases, recorded 2026-12-09 on the dev VM). Run it with:

```sh
gcc -O2 -o /tmp/af-inet6-record record.c && /tmp/af-inet6-record
```

### Host-sandbox artifact (not a Linux semantic)

This VM's sandbox blocks UDP `sendto()` **with an explicit
destination** with EPERM — verified with standalone probes:
IPv4 `sendto()` to 127.0.0.1 is EPERM here too, IPv6 `sendto()`
to ::1 is EPERM, while connected `send()` works on both families.
The recorder therefore records the UDPv6 loopback data path via
connected `send()`, and the case `udp6_sendto_loopback` in
`cases.jsonl` carries the artifact value (-1/EPERM). The Rustux
suite test (`kernel/user/inet6test.S`) asserts the real-Linux
value instead: `sendto()` to ::1 returns the byte count.

### Corrections the record forced

- Linux UDP `connect()` does **not** validate the route: connecting
  to an unroutable peer (2001:db8::1) succeeds; errors surface on
  send. The implementation follows this (no reachability check in
  UDP6 connect).

## Port

`kernel/src/user.rs` (AF_INET6 section before `fd_connect`) plus
`kernel/src/net.rs` (`build_udp6` + selftest):

- Parallel v6 tables mirroring v4: `UDPSOCKS6`/`TCPSOCKS6`,
  `MAX_SOCKS6=8`, `MAX_TCPS6=8`, `TCP6_RX_CAP=4096`.
- `FdKind::Udp6`/`Tcp6`; `WaitOn::Udp6Recv`/`Tcp6Accept`/
  `Tcp6Recv`/`Tcp6Send`; dispatch in socket/bind/listen/accept/
  connect/sendto/recvfrom/sendmsg/recvmsg/shutdown/setsockopt/
  getsockopt/poll/read/write/ioctl (FIONREAD)/ofd_release/stat/
  fd-link-name/`/proc/net` (`tcp6`, `udp6`).
- TCP6 connect completes inline against a loopback listener
  (child minted, linked both ways via `peer_slot`); UDP6
  loopback delivery mirrors the v4 demux (blocked-waiter-first,
  one-deep queue, epoll/sigio/pollers).
- `IPV6_V6ONLY` (level 41, opt 26) get/set via the per-endpoint
  `v6only` flag. Generic `SOL_SOCKET` options reach the v6
  `SockO` through the shared tab 5/6 paths.
- `build_udp6`: Eth+IPv6+UDP builder (fixed 40-byte header,
  hop 64, mandatory UDP checksum via `csum6`, zero transmitted
  as 0xffff per RFC 2460). Covered by `wire_bounds_selftest()`.

## Diff (record vs Rustux suite test)

Suite test: `kernel/user/inet6test.S` (40 checks, exit code =
failing check number, 0 = pass), wired into `Makefile`
`USER_ELFS` + mkinitrd as `inet6test`.

Expected diff vs `cases.jsonl`:

| case | host Linux | Rustux | note |
|---|---|---|---|
| `v6only_default` | 0 | **1** | documented divergence: dual-stack off by default until v4-mapped acceptance exists |
| `udp6_sendto_loopback` | -1 (EPERM) | **5** | host value is the sandbox artifact; Rustux asserts the real-Linux value |
| `dualstack_v4_connect` / `dualstack_accept_peer` | 0 / `::ffff:127.0.0.1` | not implemented | out of scope for this rung (needs v4-mapped acceptance) |
| all other 37 cases | as recorded | as recorded | |

## Scope (this rung) and what is NOT done

- Loopback-only: non-loopback destinations answer ENETUNREACH;
  no NDP-gated TX, no routing, no wire UDP6/TCP6.
- No dual-stack v4-mapped acceptance (`IPV6_V6ONLY` defaults 1).
- No `SOCK_RAW` (ESOCKTNOSUPPORT/EPROTONOSUPPORT per proto).
- No extension-header parsing (`parse_ipv6` stays fixed-40-byte).
- TCP6 accept backlog full answers ECONNREFUSED (no separate
  SYN queue); TCP6 recvmsg WAITALL returns the partial total
  (no `TCPW_*` park machinery); TCP6 child inherits a default
  `SockO`, not the listener's; peer-death wake of a parked
  `Tcp6Send` resolves EPIPE with no SIGPIPE.
- `sendto()` with an explicit address on a `connect()`ed UDP
  socket answers EISCONN (-106), matching this tree's UDPv4 arm.
