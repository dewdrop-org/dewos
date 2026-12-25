# Spec 16: Network Stack, Protocols (IPv4/IPv6/UDP/TCP/ICMP), `AF_UNIX`, `AF_NETLINK`, & Socket UABI

---

## 1. Subsystem ID, Layer, & Dependencies

| Field | Value |
| --- | --- |
| **Subsystem ID** | `SPEC-16` — `net_stack_and_sockets` |
| **Layer** | `70_net` (Complete kernel networking stack & socket layer) |
| **Public Symbol Prefix** | `net_`, `skb_`, `eth_`, `arp_`, `ndp_`, `ip4_`, `ip6_`, `icmp_`, `udp_`, `tcp_`, `unix_`, `nl_`, `sock_` (file-private: `local fn` / `local const`) |
| **Allowed Callee Layers** | `00_uabi`, `05_core_math`, `10_arch`, `15_sync`, `20_mm`, `30_time` (TCP retransmit/TIME_WAIT/delayed-ACK hrtimers), `40_sched`, `50_fs` (socket VFS `FileOps` & `AF_UNIX` path lookup/bind), `60_drivers` (`virtio_core` for `virtio-net`, `csprng` for TCP ISN / ephemeral ports / SipHash) |
| **Forbidden Dependencies** | `80_security` (netns & capability hooks injected via `NetSecHooks` or checked at Layer-85 syscall boundary), `85_syscall`, `90_init` |
| **Target Milestone** | **M8** (Full networking stack, loopback, VirtIO-net, RFC 9293 TCP, UDP, IPv4/IPv6, `AF_UNIX` + `SCM_RIGHTS`, `AF_NETLINK`, `curl`/Redis/`packetdrill`) |

### File Map
- `kernel/00_uabi/net_abi.dew` — `SockAddrStorage` (`128`B), `SockAddrIn` (`16`B), `SockAddrIn6` (`28`B), `SockAddrUn` (`110`B), `SockAddrNl` (`12`B), `MsgHdr`, `CMsgHdr`, `MMsgHdr`, `UCred`, `Linger`, `NlMsgHdr`, `IfInfoMsg`, `IfAddrMsg`, `RtMsg`, `RtAttr`, `AF_*`, `SOCK_*`, `MSG_*`, `SOL_*`, `SO_*`, `IP_*`, `IPV6_*`, `TCP_*`, `SCM_*`, `NETLINK_*`, `RTM_*`
- `kernel/05_core_math/skb_model.dew` — Pure verified `Skb` headroom/data/tail/end cursor algebra (`cm_skb_push`, `cm_skb_pull`, `cm_skb_put`, `cm_skb_trim`) with zero buffer overrun/underrun
- `kernel/05_core_math/net_parse_model.dew` — Pure verified Ethernet/ARP/IPv4/IPv6/ICMP/ICMPv6/UDP/TCP header decoders, RFC 1071 ones-complement Internet checksum (`cm_inet_cksum`), IPv4/IPv6 longest-prefix-match (LPM) route lookup, and `CMsgHdr` (`CMSG_ALIGN`/`CMSG_NXTHDR`) cursor parser
- `kernel/05_core_math/tcp_fsm_model.dew` — Pure verified RFC 9293 TCP 11-state FSM, modular 32-bit sequence-number arithmetic (`SEQ_LT`/`SEQ_LEQ`/`SEQ_GT`/`SEQ_BETWEEN`), RFC 6298 Jacobson/Karels SRTT/RTTVAR/RTO calculator, RFC 7323 window scaling (`shift <= 14`), RFC 2018 SACK scoreboard (`[SackBlock; 4]`), NewReno congestion control (`cwnd`/`ssthresh`/fast-retransmit/recovery)
- `kernel/05_core_math/proofs/net_proofs.dew` — P4 theorems (`Skb` invariant `0 <= head <= data <= tail <= end <= cap`, TCP sequence comparison antisymmetry in half-space, IPv4/IPv6/TCP header parser bounds & option-walk termination, `CMSG` parser termination, TCP RTO bounded `[RTO_MIN, RTO_MAX]`)
- `kernel/70_net/skb_netdev.dew` — `Skb` slab pool, `NetDev` abstraction, loopback `lo` (`127.0.0.1/8`, `::1/128`), `virtio_net.dew` (uses `60_drivers/virtio_core.dew`), NAPI-style RX SoftIRQ poll loop
- `kernel/70_net/l2_l3.dew` — Ethernet framing, ARP cache + IPv6 NDP (`NS`/`NA`), IPv4 & IPv6 forwarding/routing FIB, IPv4 reassembly (bounded), ICMPv4 & ICMPv6 (`Echo`, `Dest Unreach`, `Time Exceeded`)
- `kernel/70_net/udp.dew` — UDP4/UDP6 demux hash table, `SO_REUSEADDR`/`SO_REUSEPORT`, ephemeral port allocator (`32768..60999`), multicast group membership, connected UDP ICMP errors
- `kernel/70_net/tcp.dew` — RFC 9293 TCP runtime (listener SYN queue + accept queue, SipHash-based ISN RFC 6528, send/recv ring buffers, retransmit/delayed-ACK/keepalive/`TIME_WAIT` timers, `TCP_NODELAY`, `TCP_INFO`, `SO_LINGER`)
- `kernel/70_net/af_unix.dew` — `AF_UNIX` `SOCK_STREAM`/`SOCK_DGRAM`/`SOCK_SEQPACKET`, pathname & abstract (`\0...`) namespaces, `SCM_RIGHTS` FD passing + mark-and-sweep cycle GC, `SCM_CREDENTIALS` / `SO_PEERCRED`
- `kernel/70_net/af_netlink.dew` — `AF_NETLINK` (`NETLINK_ROUTE`): `RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_NEWADDR`/`DELADDR`, `RTM_NEWROUTE`/`DELROUTE`, `NLM_F_MULTI`/`NLMSG_DONE`
- `kernel/70_net/socket_api.dew` — Unified socket `FileOps` & syscall entry points (`socket`..`recvmmsg`, `setsockopt`/`getsockopt`, `SIOCGIF*` ioctls)
- `tests/unit/test_skb_model.dew`, `tests/unit/test_net_parse_model.dew`, `tests/unit/test_tcp_fsm_model.dew`
- `tests/sim/test_net_sim.dew` (in-memory virtual Ethernet wire with packet loss, reordering, duplication, and RTT jitter)

---

## 2. Linux UABI Contract

### 2.1 Socket Syscalls (x86-64 / `asm-generic` RV64 & AArch64)

| Syscall | x86-64 `#` | Generic `#` | Notes |
| --- | ---: | ---: | --- |
| `socket` / `socketpair` | `41` / `53` | `198` / `199` | Supports `SOCK_NONBLOCK` & `SOCK_CLOEXEC` OR'd into `type`; domains: `AF_UNIX(1)`, `AF_INET(2)`, `AF_INET6(10)`, `AF_NETLINK(16)` |
| `bind` / `listen` | `49` / `50` | `200` / `201` | Binding privileged port `< 1024` requires `CAP_NET_BIND_SERVICE` (`-EACCES`); `listen` clamps backlog to `somaxconn = 4096` |
| `accept` / `accept4` | `43` / `288` | `202` / `242` | `accept4` validates `flags & ~(SOCK_NONBLOCK\|SOCK_CLOEXEC) == 0` (`-EINVAL`) |
| `connect` | `42` | `203` | Non-blocking TCP `connect` returns `-EINPROGRESS`; poll `EPOLLOUT` + `getsockopt(SO_ERROR)` retrieves final result |
| `getsockname` / `getpeername` | `51` / `52` | `204` / `205` | Truncates output to caller's `*addrlen` while writing full true length back to `*addrlen` |
| `sendto` / `recvfrom` | `44` / `45` | `206` / `207` | `MSG_PEEK`, `MSG_DONTWAIT`, `MSG_WAITALL`, `MSG_NOSIGNAL`, `MSG_TRUNC`, `MSG_CTRUNC`, `MSG_EOR`, `MSG_CMSG_CLOEXEC` |
| `sendmsg` / `recvmsg` | `46` / `47` | `211` / `212` | Scatter-gather `msg_iov` + ancillary `msg_control` (`SCM_RIGHTS`, `SCM_CREDENTIALS`, `IP_PKTINFO`, `IPV6_PKTINFO`) |
| `sendmmsg` / `recvmmsg` | `307` / `299` | `269` / `243` | Batched datagram send/recv with optional timeout |
| `shutdown` | `48` | `210` | `SHUT_RD(0)`, `SHUT_WR(1)` (sends TCP `FIN`), `SHUT_RDWR(2)` |
| `setsockopt` / `getsockopt` | `54` / `55` | `208` / `209` | `SOL_SOCKET`: `SO_REUSEADDR`, `SO_REUSEPORT`, `SO_KEEPALIVE`, `SO_BROADCAST`, `SO_LINGER`, `SO_SNDBUF`, `SO_RCVBUF`, `SO_SNDTIMEO`, `SO_RCVTIMEO`, `SO_ERROR`, `SO_TYPE`, `SO_DOMAIN`, `SO_PROTOCOL`, `SO_ACCEPTCONN`, `SO_PEERCRED`, `SO_PASSCRED`, `SO_BINDTODEVICE`; `IPPROTO_IP`/`IPV6`: `IPV6_V6ONLY`, `IP_TTL`, `IP_MULTICAST_*`; `IPPROTO_TCP`: `TCP_NODELAY`, `TCP_MAXSEG`, `TCP_CORK`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`, `TCP_INFO`, `TCP_USER_TIMEOUT` |

### 2.2 Exact `#repr(C)` UABI Structs (`kernel/00_uabi/net_abi.dew`)

```dew
#repr(C)
pub struct SockAddrIn {
    sin_family: U16;        // AF_INET = 2
    sin_port: U16;          // big-endian (network byte order)
    sin_addr: U32;          // big-endian
    sin_zero: [U8; 8];
} // sizeof == 16usize, alignof == 4usize

#repr(C)
pub struct SockAddrIn6 {
    sin6_family: U16;       // AF_INET6 = 10
    sin6_port: U16;
    sin6_flowinfo: U32;
    sin6_addr: [U8; 16];
    sin6_scope_id: U32;
} // sizeof == 28usize, alignof == 4usize

#repr(C)
pub struct SockAddrUn {
    sun_family: U16;        // AF_UNIX = 1
    sun_path: [U8; 108];
} // sizeof == 110usize, alignof == 2usize

#repr(C)
pub struct MsgHdr {
    msg_name: USize;        // UserPtr<U8>
    msg_namelen: U32;
    pad0: U32;
    msg_iov: USize;         // UserPtr<Iovec>
    msg_iovlen: USize;
    msg_control: USize;     // UserPtr<U8>
    msg_controllen: USize;
    msg_flags: I32;
    pad1: I32;
} // sizeof == 56usize, alignof == 8usize (LP64 x86-64/RV64/AArch64)

#repr(C)
pub struct CMsgHdr {
    cmsg_len: USize;
    cmsg_level: I32;
    cmsg_type: I32;
} // sizeof == 16usize, alignof == 8usize

#repr(C)
pub struct UCred {
    pid: I32;
    uid: U32;
    gid: U32;
} // sizeof == 12usize, alignof == 4usize
```

### 2.3 Key Protocol & Errno Precedence Rules
- **Dual-Stack IPv6 (`IPV6_V6ONLY`):** Defaults to `0` (Linux default) so an `AF_INET6` socket bound to `::` accepts IPv4-mapped `::ffff:a.b.c.d` connections unless `IPV6_V6ONLY=1` is set before `bind`.
- **Buffer Sizes (`SO_SNDBUF`/`SO_RCVBUF`):** Linux doubles the requested value on `setsockopt` (to account for metadata overhead), clamped to `[SOCK_MIN_BUF, rmem_max/wmem_max]`, and returns the doubled value on `getsockopt`.
- **Broken Stream (`SIGPIPE`):** `send*` on a peer-closed TCP or `AF_UNIX` stream socket delivers `SIGPIPE` and returns `-EPIPE`, UNLESS `MSG_NOSIGNAL` is passed (which suppresses `SIGPIPE` and still returns `-EPIPE`).
- **`SCM_RIGHTS`:** Up to `SCM_MAX_FD = 253` FDs per `sendmsg`; `recvmsg` installs them into receiver's `FdTable` (setting `O_CLOEXEC` if `MSG_CMSG_CLOEXEC`); if `msg_controllen` is too small for all FDs, closes excess FDs and sets `MSG_CTRUNC`.

---

## 3. Zone-1 Pure-Core Design

### 3.1 `skb_model.dew`
- **`SkbCursor`:** `(head: U32, data: U32, tail: U32, end: U32, cap: U32)` maintaining invariant `0 <= head <= data <= tail <= end <= cap`.
  - `cm_skb_push(c, n)` (prepend header): requires `n <= data - head`; sets `data -= n`.
  - `cm_skb_pull(c, n)` (strip header on RX): requires `n <= tail - data`; sets `data += n`.
  - `cm_skb_put(c, n)` (append payload): requires `n <= end - tail`; sets `tail += n`.
  - `cm_skb_trim(c, new_len)`: requires `new_len <= tail - data`; sets `tail = data + new_len`.

### 3.2 `net_parse_model.dew`
- **Zero-Trust Wire Packet Parsers:**
  - `cm_parse_eth(len)`: requires `len >= 14`; extracts `ethertype` (handles single 802.1Q VLAN tag `0x8100` if `len >= 18`).
  - `cm_parse_ipv4(buf, len)`: validates `len >= 20`, `version == 4`, `ihl >= 5`, `ihl * 4 <= tot_len <= len`, header RFC 1071 checksum `== 0`, returns `(hdr_len, payload_len, proto, src, dst, frag_off, mf)`.
  - `cm_parse_ipv6(buf, len)`: validates `len >= 40`, `version == 6`, `40 + payload_len <= len`, bounded extension-header walker (`MAX_EXT_HDRS = 8` — rejects infinite extension header chains!).
  - `cm_parse_tcp(buf, len)`: validates `len >= 20`, `doff >= 5`, `doff * 4 <= len`, parses TCP options (`MSS`, `WSCALE` clamped `<= 14`, `SACK_PERM`, `SACK` blocks, `TIMESTAMPS`) with strict forward progress (`opt_len >= 2` for multi-byte options, never loops on `opt_len == 0`!).
  - `cm_inet_cksum(buf, len)`: RFC 1071 ones-complement folding over 16-bit big-endian words + pseudo-header helper for TCP/UDP/ICMPv6.
  - `cm_cmsg_next(off, total_len, cmsg_len)`: Validates `cmsg_len >= 16`, `off + cmsg_len <= total_len`, 8-byte alignment advance strictly `> off`.

### 3.3 `tcp_fsm_model.dew`
- **Complete RFC 9293 11-State Transition Table:** `CLOSED`, `LISTEN`, `SYN_SENT`, `SYN_RECV`, `ESTABLISHED`, `FIN_WAIT_1`, `FIN_WAIT_2`, `CLOSE_WAIT`, `CLOSING`, `LAST_ACK`, `TIME_WAIT`.
- **Sequence & Window Math (`cm_tcp_seq_lt(a, b)`):** Signed 32-bit wrap-safe `(a - b) as I32 < 0i32`; `cm_tcp_seq_between(x, lo, hi)` checks `(x - lo) <= (hi - lo)`.
- **RFC 6298 RTT/RTO Estimator (`cm_tcp_update_rto`):** Fixed-point millisecond integer math (zero floating point! Kernel is `--no-simd`):
  - First sample: `srtt = R << 3`, `rttvar = R << 1`; subsequent: `rttvar = (3 * rttvar + abs(srtt/8 - R)) / 4`, `srtt = (7 * srtt + R) / 8`; `rto = clamp(srtt/8 + max(G, 4 * rttvar/4), 200ms, 120_000ms)`.
- **Congestion Control (`cm_tcp_on_ack`, `cm_tcp_on_dup_ack`, `cm_tcp_on_rto`):** Slow start (`cwnd += min(acked, mss)` while `cwnd < ssthresh`), congestion avoidance (`cwnd += mss * mss / cwnd`), 3-dup-ACK fast retransmit & NewReno fast recovery (`ssthresh = max(flight / 2, 2 * mss)`), SACK scoreboard update (`<= 4` disjoint blocks merged in sorted order).

---

## 4. Zone-2 / Zone-3 Unsafe Shell & Hardware Interface

- **`Skb` Slab Pool:** Fixed-size `2048`-byte (and jumbo `4096`-byte) slab-backed packet buffers with `128` bytes reserved headroom (`VirtIO-net` 12B hdr + Ethernet 14B + IPv6 40B + TCP 60B fits with zero reallocation!).
- **`virtio-net` Driver (`kernel/70_net/virtio_net.dew`):**
  - Calls `60_drivers/virtio_core.dew` for PCI/MMIO transport and split virtqueues (`vq0 = RX`, `vq1 = TX`).
  - Pre-populates RX virtqueue with `Skb` DMA buffers (`DmaAddr`), prepends 12-byte `VirtioNetHdr` (`VIRTIO_NET_HDR_F_NEEDS_CSUM` / checksum offload or software RFC 1071 fallback), drains RX completions in NAPI SoftIRQ budget (`64` packets per poll) to prevent IRQ livelock under line-rate flood.
- **Loopback `lo`:** Clones/hands off `Skb` directly to RX backlog queue + triggers net SoftIRQ (asynchronous delivery avoids recursive TX->RX lock inversion!).
- **`AF_UNIX` `SCM_RIGHTS` Cycle GC:** Tracks in-flight `AF_UNIX` sockets queued inside other `AF_UNIX` sockets' receive queues; on close of a socket with `inflight_count > 0`, runs Linux's Kahn-algorithm in-flight reference GC to reclaim cyclic FD graphs (e.g., `sendmsg(sv[0], sv[1])` followed by closing both ends!).
- **Unsafe LOC Budget for `70_net/*.dew`:** `<= 260` unsafe LOC total.
- **5-Point `// SAFETY:` Block Example (`Skb` TX DMA submission):**
  ```dew
  // SAFETY:
  // 1. Validity/Bounds: skb->cursor satisfies head <= data <= tail <= end <= 2048; DMA len = tail - data <= 2048.
  // 2. Alignment: Skb backing buffer is 64-byte cacheline aligned in contiguous DMA slab page.
  // 3. Aliasing: Ownership of Skb transferred exclusively to TX virtqueue under LOCK_RANK_NET_STACK (75) / LOCK_RANK_DRV_HWQ (78).
  // 4. Context: SoftIRQ or process context; IRQs disabled while holding vq_lock; arch_dma_sync_for_device called prior.
  // 5. Proof: cm_skb_push / cm_skb_put maintain data <= tail <= cap (K_CORE).
  ```
- **Zone-3 Assembly:** Zero `.S` changes.

---

## 5. Concurrency, Lock Ranks, & IRQ Matrix

| Lock | Type | Canonical Rank | Protects | Ordering Rule |
| --- | --- | --- | --- | --- |
| `rtnl_mutex` | `Mutex` | `LOCK_RANK_NS_CGROUP` (`05`) / `RANK_33` | Netdev list, IP addresses, interface up/down, Netlink route mutations | Sleepable configuration lock strictly before `LOCK_RANK_NET_SOCK_SLEEP` (`35`) |
| `sk->sk_lock` | `Mutex` | `LOCK_RANK_NET_SOCK_SLEEP` (`35`) | Socket user-context serialization (`connect`/`bind`/`listen`/`setsockopt`/`AF_UNIX`) | Paired `sock_lock_pair(a, b)` in ascending address order (`LOCK_ORDERING.md` §4) |
| `unix_table_lock` / `fib_lock` / `tcp_hash_lock` / `neigh_lock` / `sk_backlog_lock` | `SpinLockIrq` | `LOCK_RANK_NET_STACK` (`75`) (sub-ranks `73`..`76` strictly `< DRV_HWQ` `78`) | `AF_UNIX` abstract table, routing FIB, 4-tuple hash tables, ARP/NDP neighbors, TCP TCB, socket RX/TX queues & backlog | Ordered strictly `unix/fib (73) < hash/neigh (74) < sk_backlog/netdev_tx (75) < LOCK_RANK_DRV_HWQ (78)` |

- **Socket Locking Pattern (Linux Backlog Model):** User syscalls hold `sk->sk_lock` (`LOCK_RANK_NET_SOCK_SLEEP = 35`) ONLY while mutating socket state, NOT across blocking `wait_event` or `uaccess` where avoidable; when a packet arrives in SoftIRQ while `sk_lock` is held, SoftIRQ enqueues the `Skb` onto `sk->backlog` under `LOCK_RANK_NET_STACK` (`75`), and the user thread drains `backlog` before releasing `sk_lock`.
- **IRQ Context Matrix:**
  - `virtio_net_irq`: **HardIRQ** — disables RX IRQ (NAPI) and schedules `NET_RX_SOFTIRQ`.
  - `net_rx_softirq` & TCP hrtimer callbacks: **SoftIRQ** — never sleeps, never touches `rtnl_mutex`/`sk_lock` (`< 50`), uses `LOCK_RANK_NET_STACK` (`75`) -> `LOCK_RANK_DRV_HWQ` (`78`) -> `LOCK_RANK_WAITQ` (`82`).
  - All socket syscalls: **Process/Syscall** context.

---

## 6. Hardened `--prove-strict` Obligations Table

| Target Symbol / Unit | Tier | Contract / Invariant / Theorem | `K_CORE` / Pass-D |
| --- | --- | --- | --- |
| `cm_skb_push` / `cm_skb_pull` / `cm_skb_put` | **P2** | `requires c.head <= c.data && c.data <= c.tail && c.tail <= c.end && c.end <= c.cap`; `returns(r => r.err != 0 \|\| (r.head <= r.data && r.data <= r.tail && r.tail <= r.end && r.end <= r.cap))` | `K_CORE` (elides packet buffer bounds) |
| `cm_parse_ipv4` | **P2** | `returns(p => p.err != 0 \|\| (p.hdr_len >= 20u32 && p.hdr_len <= p.tot_len && p.tot_len <= buf_len))` | `K_CORE` (elides L3/L4 slice bounds) |
| `cm_parse_ipv6` | **P2 + P3** | Extension-header loop `invariant hops <= 8u32 && off <= buf_len`; `decreases 8u32 - hops` | `K_CORE` |
| `cm_parse_tcp_options` | **P2 + P3** | Option loop `invariant off <= opt_end`; strictly advances `off += opt_len` (`opt_len >= 2` or `1` for NOP/EOL); `decreases opt_end - off`; proves `wscale <= 14u8` | `K_CORE` (prevents 0-length option DoS hang!) |
| `cm_tcp_update_rto` | **P2** | `returns(st => st.rto_ms >= 200u32 && st.rto_ms <= 120000u32)` | `K_CORE` |
| `cm_cmsg_next` | **P2** | `requires off <= total_len`; `returns(r => r.done \|\| (r.next_off > off && r.next_off <= total_len && r.data_off + r.data_len <= total_len))` | `K_CORE` |
| `net_proofs.dew`: `lemma_skb_cursor_chain_safe` | **P4** | Proves arbitrary sequences of `push`/`pull`/`put`/`trim` preserve `0 <= head <= data <= tail <= end <= cap` | Theorem (`0 assume`) |
| `net_proofs.dew`: `lemma_tcp_opt_walk_terminates` | **P4** | Proves malicious TCP headers with `opt_len == 0` or `opt_len == 1` or truncated options terminate in `<= 40` iterations | Theorem (`0 assume`) |
| `net_proofs.dew`: `lemma_tcp_seq_between_wrap` | **P4** | Proves modular 32-bit `cm_tcp_seq_between` handles `0xFFFF_FFFF -> 0x0000_0000` wraparound accurately | Theorem (`0 assume`) |
| `net_proofs.dew`: `lemma_inet_cksum_zero_valid` | **P4** | Proves appending computed RFC 1071 checksum makes re-checksum evaluate to `0` | Theorem (`0 assume`) |

---

## 7. Adversarial Edge Cases & Failure Modes

1. **TCP Option-Length-0 / IPv6 Extension-Header-Chain DoS:** Malformed TCP option with `len = 0` or IPv6 packet with 100 chained Destination Options headers -> rejected cleanly in Zone-1 parser (`-EINVAL` / silent drop), guaranteed finite loop bound.
2. **SYN Flood & Half-Open Connection Exhaustion:** Bounded SYN backlog (`sk_max_ack_backlog`), automatic SYN-cookie fallback (SipHash-2-4 keyed by CSPRNG secret + 64s time bucket) when SYN queue fills, so legitimate clients still connect without unbounded kernel memory consumption.
3. **TCP RST / Blind Injection (RFC 5961):** In-window `RST` only resets on exact `seg.seq == rcv.nxt`; otherwise sends a Challenge ACK (rate-limited), matching modern Linux RFC 5961 hardening.
4. **IPv4 Fragmentation Bomb (Teardrop / Overlapping Fragments):** Reassembly queue caps total memory (`4 MiB`), max fragments per datagram (`64`), 30-second timeout, and drops overlapping fragments cleanly.
5. **`AF_UNIX` `SCM_RIGHTS` Cyclic FD Leak:** Process sends `sv[0]` over `sv[1]` and `sv[1]` over `sv[0]`, then closes both FDs -> `AF_UNIX` in-flight GC detects zero external references and breaks the cycle without leaking kernel memory or FDs.
6. **TCP `TIME_WAIT` Port Exhaustion & `SO_REUSEADDR`:** `TIME_WAIT` sockets use a tiny lightweight `TcpTimeWait` struct (`64` bytes, not full `Socket`!) with 60s expiry and PAWS/timestamp recycling so rapid loopback connections never exhaust ephemeral ports.
7. **Loopback Self-Deadlock:** Sending from `lo` to `lo` defers RX to `NET_RX_SOFTIRQ` rather than recursing synchronously into `tcp_rcv`, preventing `sk_lock` self-deadlock on single-socket self-connect (`connect(s, self_addr)`).

---

## 8. Multi-Tier & Upstream Test Matrix

- **Tier 0 (`tests/unit/` — `just test-unit`):**
  - `test_skb_model.dew`: push/pull/put/trim boundary & failure tests.
  - `test_net_parse_model.dew`: real Wireshark captures (Eth/ARP/IPv4/IPv6/ICMP/UDP/TCP/VLAN) + 500 fuzzed corrupt headers (`ihl < 5`, `opt_len == 0`, bad checksums, truncated IPv6 ext headers).
  - `test_tcp_fsm_model.dew`: full 3-way handshake, simultaneous open, 4-way FIN close, simultaneous close, RST validation, 32-bit seq wraparound, RTO backoff, SACK loss recovery.
- **Tier 1 (`tests/sim/test_net_sim.dew` — `just test-sim`):**
  - Dual-endpoint simulated TCP/UDP/IPv4/IPv6/ARP/NDP network over a lossy/reordering virtual wire (5% drop, 10% reorder, 50ms RTT); verifies 10 MiB SHA-256-exact TCP stream transfer, `AF_UNIX` `SCM_RIGHTS` cyclic GC, `AF_NETLINK` `RTM_GETLINK`/`GETADDR`/`GETROUTE`.
- **Tier 2 (QEMU x86-64 & riscv64 `just test-qemu`):**
  - QEMU `-netdev user,id=n0 -device virtio-net-pci,netdev=n0` (and RV64 `virtio-net-device`): DHCP/static IP, ICMP ping to QEMU SLIRP gateway `10.0.2.2`, HTTP TCP fetch, loopback TCP/UDP/Unix stress.
- **Tier 3 (Upstream Conformance Suites — Milestone M8/M11):**
  - **`packetdrill`:** Core RFC 9293 TCP scripts (`handshake`, `fast_retransmit`, `sack`, `window_scale`, `rto`, `time_wait`, `reset_rfc5961`, `simultaneous_open`, `zero_window_probe`).
  - **gVisor `test/syscalls/linux/`:** `socket_test`, `socket_inet_loopback_test`, `socket_ipv4_udp_unbound_test`, `socket_ipv6_udp_unbound_test`, `socket_ip_tcp_loopback_test`, `socket_unix_stream_test`, `socket_unix_dgram_test`, `socket_unix_seqpacket_test`, `socket_unix_pair_test`, `socket_netlink_route_test`, `sendfile_socket_test`.
  - **Linux `kselftest/net/`:** `reuseport_bpf` (non-eBPF subset), `so_txtime`, `unix_scm_rights` GC test, `tcp_fastopen` / `fin_ack_lat`.
  - **Real Applications:** `curl` HTTP/1.1 download, Redis `redis-server` + `redis-benchmark` over loopback, `iperf3` throughput check.

---

## 9. Exit Gate Checklist

- [ ] `kernel/00_uabi/net_abi.dew` verified by `just check-uabi` on `x86_64` and `riscv64`.
- [ ] `just check-layers` passes cleanly (`virtio_net.dew` in `70_net` -> `60_drivers/virtio_core.dew`).
- [ ] `just prove-strict` verifies `skb_model.dew`, `net_parse_model.dew`, `tcp_fsm_model.dew`, `net_proofs.dew`, and all `70_net/` files with **0 `assume`**.
- [ ] `just audit-proofs` confirms P2–P4 contracts including TCP option-walk & IPv6 ext-hdr termination.
- [ ] `just audit-unsafe` confirms 5-point `// SAFETY:` blocks and `<= 260` unsafe LOC.
- [ ] `just audit-locks` confirms `LOCK_RANK_NET_SOCK_SLEEP` (`35`) < `LOCK_RANK_NET_STACK` (`75`) < `LOCK_RANK_DRV_HWQ` (`78`) < `LOCK_RANK_WAITQ` (`82`).
- [ ] `just test-unit`, `just test-sim`, `just build-all`, and `just test-qemu` (loopback + VirtIO-net SLIRP) pass cleanly.
- [ ] M8 Tier-3 gate: `packetdrill` core TCP suite, gVisor `socket_*` tests, and `curl`/Redis loopback pass.
