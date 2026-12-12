# Rung 12 — TCP sobre IPv6: el camino de wire (TCPv6)

- **Estado:** wire path completo, pendiente de integración con rung 01
- **Worktree:** `~/workspace/rustux-team/tcp-ipv6/` — rama `rung/tcp-ipv6`
- **Base:** commit `021d3d5`
- **Referencias:** tracking issue `issues/12-tcp-ipv6.md`, README AF_INET6

## Alcance (lo que hace ESTE rung)

El camino TCP sobre IPv6 a nivel de wire — lo que el rung 01
(AF_INET6) declara explícitamente fuera de su alcance ("no IPv6 TCP
wire path yet (no NDP-gated tcp_tx, no SYN retransmit), so
non-loopback destinations answer ENETUNREACH"):

- `net::build_tcp6` — Ethernet + IPv6 + TCP, checksum por
  pseudo-header RFC 8200 (`csum6`, next header = TCP), hop limit 64,
  opciones MSS, rechazo limpio de payloads > u16.
- `e1000::tcp_tx6` — transmisión TCPv6, gemelo de `tcp_tx`:
  ventana anunciada con patch + re-sellado, loopback (::1 / nuestra
  link-local) por la cola `LO_Q` + `lo_drain`, resto por `tx_eth`.
- `e1000::ip6_demux` — demux IPv6 vivo + loopback: brazo TCP
  (unicast a nosotros, checksum validado antes de parsear) y brazo
  NDP (NS para nosotros → NA, hop 255 obligatorio; NA bien formado
  → aprende la caché de vecinos). Retoma run-569: el brazo NDP
  exigía `ip.dst == us`, pero el NS llega al multicast de nodo
  solicitado, así que ningún peer vivo recibía NA — arreglado
  (sin gate de dst para NDP; NS por target, NA unicast-a-`us`).
- `e1000::route_mac6` + caché ND6 (8 entradas, solo aprendizaje
  solicitado) — loopback/link-local propio estático, fe80::/10
  on-link por NS + giro del anillo como `arp_resolve`; global sin
  gateway → `None` (el socket responde ENETUNREACH, conducta del
  rung 01, preservada).
- `user::tcp_rx6` + `tcp_rst6` + `tcp_isn6` — entrada de demux,
  RST de puerto cerrado, e ISN SipHash sobre la 4-tupla plegada.
- `e1000::tcp6_selftest` (demo_net) — NDP + handshake completo +
  datos en ambos sentidos + FIN, dos conexiones, como `tcp_selftest`.
- `kernel/user/tcp6test.S` — prueba de socket espejo de `tcptest.S`
  (sockaddr_in6, ::1), lista para cuando aterrice la familia.

## Lo que NO hace (rung 01, sin duplicar)

- `socket(AF_INET6)`, `sockaddr_in6`, `bind`, `getsockname` /
  `getpeername`, `TCPSOCKS6` / `Tcp6Sock`, `tcp6_send` / `tcp6_recv`,
  `/proc/net/tcp6` — todo en `~/workspace/rustux-team/af-inet6/`
  (trabajo en curso, sin commitear al escribir esto).
- La máquina de estados TCPv6 de socket (SynRecv → backlog →
  `accept`): `tcp_rx6` es la costura de integración, no la máquina.

## Método: record → port → diff → gate

- **record** — `record/ref_tcp6.py`: constructor de referencia
  independiente escrito desde RFC 8200 / RFC 793 / RFC 1071 (no
  copiado de `net.rs`); matriz de 10 casos → `cases.json`.
  Validación viva contra Linux con raw sockets: BLOQUEADA — el
  contenedor niega `CAP_NET_RAW` (`socket(AF_INET6, SOCK_RAW,
  IPPROTO_TCP)` → `EPERM` como root); la referencia RFC + el diff
  byte-exacto + el selftest de wire son la verificación en su lugar.
- **port** — `kernel/src/net.rs` (`put_ip6` generalizado con
  `next`, `build_tcp6`, `wire_bounds_selftest` extendido),
  `kernel/src/e1000.rs` (bloque v6, demux, `tcp6_selftest`),
  `kernel/src/user.rs` (`tcp_rx6`, `tcp_rst6`, `tcp_isn6`),
  `kernel/src/main.rs` (llamada demo_net).
- **diff** — `record/diff.py`: compila `host_harness.rs` (incluye
  el `net.rs` real con un `kalloc` stub) y compara byte a byte
  contra la referencia: **10/10 casos**.
- **gate** — parcial (ver abajo).

## Estado del gate

- [x] diff 10/10 (wire builder byte-exacto vs referencia RFC)
- [x] `tcp6test.S` ensambla y enlaza (`as`/`ld`, 9384 bytes)
- [x] fmt: `cargo fmt --check` del árbol ya falla en baseline con
      rustfmt 1.100.1 (87 hunks solo en `e1000.rs` en HEAD, 5 en
      `net.rs`) — ver AUDIT.md. Retoma run-569: el diff heredado
      traía 34 hunks nuevos en `e1000.rs` (121 total); corregido
      formateando solo los dos bloques nuevos del rung — `e1000.rs`
      vuelve a 87 = baseline exacto, `net.rs` sigue en 5. `user.rs`
      no se pasa por rustfmt (OOM documentado, rung 05).
- [x] `cargo test -p klib` — 331 passed, 0 failed (2026-12-10,
      con el lock tomado)
- [x] `cargo clippy --target x86_64-unknown-uefi -p kernel` —
      exit 0 en demo_net Y en plain (2026-12-10 04:18 UTC, con el
      lock tomado vía helper `build-lock.sh`). 103 warnings en
      demo_net / 104 en plain, todas en código preexistente
      (muestreadas: `main.rs:386` `nseen`, `main.rs:445/547`,
      `user.rs:2969/13093/32245/45146`); ninguna en las líneas del
      rung (`net.rs` 728+, `e1000.rs` 1927+/2921+, `user.rs`
      54846+/54919+/55543+, `main.rs:1962`). Retoma run-569, gate
      run 4 con lock: esa última afirmación era FALSA (4 warnings
      en líneas del rung, ver AUDIT §5) — corregidos: clippy exit 0
      demo_net y plain, 100/100 warnings, 0 en líneas del rung
      (verificado por script de rangos). Captura completa en
      `docs/tcp-ipv6/gate-clippy-full.log` (generado en run 4).
- [x] Hallazgo de build documentado: un `cargo clippy -p kernel`
      a pelo NO compila en un worktree fresco — 3 errores
      `include_bytes!` de artefactos generados (`vdso.so`,
      `ext2_test.img`, `hello.elf`) que solo existen tras `make`
      (el `$(KERNEL)` depende de ellos). No es defecto del rung:
      tras `make kernel/user/hello.elf kernel/user/vdso.so
      kernel/src/ext2_test.img`, clippy pasa. La vía correcta del
      gate es `make build`/`make run`, no cargo directo.
- [ ] `make run` exit 33 — PENDIENTE (RAM disponible 1543 →
      1221 MB durante el gate run 4, por debajo del umbral 1,5 GB
      para QEMU -m 1G; QEMU ajena del checkout principal en curso;
      no se fuerza)
- [ ] rust-anything gate formal — N/A (`rust-anything` 5.2.0
      instalado y verificado, pero el gate exige un crate puenteado
      y `~/linux-ref` no existe; el equivalente aplicable es el
      record/diff propio 10/10)
- [ ] PR de verificación vía fork — PENDIENTE (tras el gate local)

## Puntos de integración con rung 01 (para el coordinador)

1. `Tcp6Sock` necesita campos de wire para salir del loopback:
   `snd_nxt`, `rcv_nxt`, `peer_mac`, `ctl_at`, `ctl_tries`,
   `fin_acked` (hoy solo tiene `peer_slot` inline). Sin ellos no
   hay handshake real que enchufar.
2. `tcp6_send` necesita un brazo de wire: peer no-loopback →
   `e1000::tcp_tx6(peer_mac, peer_ip, ...)` en vez del anillo
   `RXBUF6`; el loopback puede quedarse en el anillo o pasar por
   `tcp_tx6` → `LO_Q` → `ip6_demux` (frames reales, mismo camino
   que v4).
3. `tcp6_connect` no-loopback: SYN por `tcp_tx6` + espera
   SYN-ACK con el reloj de retransmisión (`tcp_retx` tiene su
   gemelo pendiente) en vez de completar inline.
4. `user::tcp_rx6` es la costura: hoy RST de puerto cerrado; al
   aterrizar los campos (1), el match por 4-tupla + mint de hijo
   en SYN de listener se porta de `tcp_rx` verbatim (`peer_ip6`
   por `peer_ip`, `tcp_tx6` por `tcp_tx`, `tcp_isn6` para el ISN
   del hijo). La máquina de estados (`tcp_rx_conn`) es agnóstica
   al ancho de dirección más allá de los campos del endpoint.
5. `route_mac6` ya resuelve fe80::/10 por NDP; el connect
   no-loopback la usa como `route_mac` en v4.
6. `tcp6test.S` se cablea a `USER_ELFS` + mkinitrd + suite cuando
   la familia exista (hoy fallaría con EAFNOSUPPORT; NO añadirlo
   antes o rompe el suite).

## Limitaciones conocidas (documentadas, no escondidas)

- Sin gateway IPv6: destinos globales → ENETUNREACH (como v4 sin
  ruta, pero aquí siempre).
- Sin fragmentación ni extension headers: `parse_ipv6` no los
  camina; el demux solo actúa con `next == 6 | 58`, el resto se
  descarta. Igual que el corte deliberado de v4.
- Sin retransmisión SYN/FIN en el camino de socket (el selftest
  demo sí retransmite; el `tcp_retx` de socket es trabajo de la
  integración con rung 01).
- ND6 sin SEND ni máquina de estados: mismo nivel de confianza que
  la caché ARP (ver AUDIT.md).
- Checksum cero se transmite como 0xffff (RFC 8200 §8.1) — aplicado
  en `build_tcp6` y en el re-sellado de `tcp_tx6`.
