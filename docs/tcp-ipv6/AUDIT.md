# Scoped security audit — rung 12, TCP over IPv6 wire path

Diff auditado: `kernel/src/net.rs` (`put_ip6` + `build_tcp6` +
`wire_bounds_selftest`), `kernel/src/e1000.rs` (bloque v6,
`ip6_demux`, brazos ET_IPV6 en `drain_desc` / `virtio_rx_one` /
`lo_drain`, `tcp6_selftest`), `kernel/src/user.rs` (`tcp_isn6`,
`tcp_rst6`, `tcp_rx6`), `kernel/src/main.rs` (una llamada demo_net),
`kernel/user/tcp6test.S` (nuevo, sin cablear al suite).

## Veredicto: PASS, 0 confirmed findings

Revisión manual acotada al diff (hunter/critic/verifier en un solo
paso — subagentes no disponibles en esta sesión). cve.now barrido
vía búsqueda web (sin MCP en este agente): clases abajo.

## 1. Bounds (wire builders)

- `build_tcp6`: `options.len() % 4` y `<= 40` antes de nada;
  `hlen`/`tlen`/`total` con `checked_add`; `total > u16::MAX` o
  `f.len() < 14 + total` → 0 antes de escribir un solo byte.
  Todas las escrituras caen en `f[..14+total]`: `put_eth_v6`
  (14B), `put_ip6` (40B en `at=14`), TCP en `t=54..54+tlen`.
  `tlen as u16` seguro (`tlen <= total <= 65535`). Probado por el
  diff 10/10 incluido el caso `oversize` (66 000B → 0) y por el
  `wire_bounds_selftest` extendido.
- `put_ip6` generalizado: los tres call sites existentes pasan
  `NH_ICMPV6` explícito — comportamiento idéntico al anterior.
- `tcp_tx6` re-sellado de ventana: `n >= 74` siempre (14+40+20),
  así que `n - 14 - 40` no underfluye y `f[t..n]` con `t=54` es
  válido. `LO_Q` con guarda `LO_N < 4`, igual que `tcp_tx`.
- `ip6_demux`: `parse_ipv6` acota `plen` al buffer; `parse_tcp`
  exige `doff` en `[20, len]`; la checksum se valida ANTES de
  parsear el segmento. NS/NA: `rest.len() >= 28` antes de leer
  `rest[22..28]`; `build_na` en buffer de pila de 86B exactos.
- `route_mac6`: caché ND6 de 8 entradas, iteradores acotados,
  evicción FIFO en slot 0; el giro de resolución es acotado
  (4M rondas como `arp_resolve`) y solo drena anillos existentes.
- `tcp6_selftest`: buffer `f` de 160B; frame máximo 90B
  (14+40+20+16) y NS/NA 86B. `fold`/`try_into().unwrap()` sobre
  slices fijos de 16B — infalible.
- `tcp_isn6` / `tcp_rst6`: misma aritmética `wrapping_add` que
  sus gemelos v4; `tcp_rst6` nunca responde a un RST.

## 2. Clases CVE del subsistema (cve.now, búsqueda web 2026-12-10)

| CVE | Clase | Aplicabilidad |
|---|---|---|
| CVE-2026-64024 (9.4) | ISN predecible por `tcp_tw_isn` per-CPU rancio (drop paths entre `tcp_v{4,6}_rcv` y `tcp_conn_request`) | **N/A por diseño** — `tcp_isn6` calcula el ISN fresco por llamada (SipHash + rdtsc, sin estado guardado, sin TIME_WAIT, sin variable per-CPU que un drop pueda dejar puesta) |
| CVE-2026-143262 (8.1) | UAF `ireq->ipv6_opt` en `tcp_v6_send_synack` / `tcp_v6_syn_recv_sock` (migración de request socket + CALIPSO) | **N/A** — no hay request sockets, ni CALIPSO, ni `ipv6_opt`, ni migración; la costura `tcp_rx6` debe clonar solo escalares al portar el mint de hijo (como hace v4) |
| CVE-2026-143276 | UAF `ireq->pktopts` en `tcp_v6_send_synack` (flowlabel reflect) | **N/A** — no hay request sockets ni reflexión de flowlabel (emitimos flow label 0 siempre) |
| CVE-2026-98300 | Carrera `tcp_v6_rcv` close() entre check de estado y `skb_clone_and_charge_r` → `sk_forward_alloc` inconsistente | **N/A** — demux serializado por BKL, sin close concurrente en el camino RX; no hay contabilidad forward-alloc |
| CVE-2026-68379 | Leak de ref TIME_WAIT en `tcp_v{4,6}_rcv` (fallo PSP) | **N/A** — no hay sockets TIME_WAIT ni PSP |
| CVE-2026-31669 (9.8) | UAF MPTCP IPv6 en `__inet_lookup_established` (slab sin SLAB_TYPESAFE_BY_RCU) | **N/A** — no hay MPTCP ni ehash/RCU |
| CVE-2024-56644 | Leak de dst IPv6 en `ip6_negative_advice` (PMTU) | **N/A** — no hay caché de dst ni PMTU; no procesamos Packet Too Big |
| CVE-2025-39770 | GSO/TSO IPv6 con extension headers pide offload no soportado | **N/A** — no hay GSO/TSO ni offload; no emitimos ni caminamos extension headers |
| CVE-2025-38432 (clase) | Checksum TCP calculada sin poner a cero el campo antes | **Mitigado** — `build_tcp6` pone el campo a cero antes de `csum6`, misma disciplina que `build_tcp4` |
| NDP spoofing (clase, sin CVE de kernel) | Envenenamiento de caché de vecinos | **Aceptado, documentado** — aprendizaje solo de NA bien formado (`target == src`, TLLA presente, hop 255); mismo nivel de confianza que la caché ARP, sin SEND; un atacante on-link ya puede spoofear ARP igual. Retoma run-569: el gate `ip.dst == us` del brazo NDP descartaba todos los NS vivos (llegan al multicast de nodo solicitado) — arreglado: NS por target, NA unicast-a-`us`; verificación viva pendiente de `make run` |

## 3. Divergencias documentadas (no bugs)

- Checksum cero → 0xffff (RFC 8200 §8.1), aplicado en
  `build_tcp6` y en el re-sellado de `tcp_tx6`. Los receptores con
  regla de residuo aceptan ambos valores; el diff 10/10 lo cubre
  (ningún caso da checksum cero).
- `tcp_rx6` responde RST a TODO segmento v6 (no hay tabla de
  sockets v6 en este árbol): correcto hoy, y es exactamente el
  brazo fallback de `tcp_rx`. Deja de ser correcto en el momento
  en que exista un listener v6 — la integración con rung 01 debe
  portar el match antes de exponer el primer listener.
- Contadores `TCP_IN_SEGS` / `TCP_OUT_SEGS` / `TCP_OUT_RSTS` /
  `TCP_CSUM_BAD` compartidos v4+v6 (son contadores TCP, no
  "TCPv4"): `/proc/net/snmp` agrega ambas familias sin
  distinguirlas. Honesto y documentado; separarlas es trabajo
  futuro si alguien lo necesita.
- `route_mac6` no resuelve globales (sin gateway v6): el socket
  responde ENETUNREACH. Fail-closed, no fail-open.

## 4. Formato

`cargo fmt --check` del árbol ya falla en baseline con rustfmt
1.100.1 (87 hunks solo en `e1000.rs` en HEAD, 5 en `net.rs`):
deriva de versión, no del diff. El diff sigue el estilo del
código vecino al que espeja (`tcp_selftest`, `tcp_tx`,
`build_tcp4`) y no reformatea líneas preexistentes — precedente
run-554 ("~5300 lines unrelated contributor rustfmt churn" se
excluyeron del commit a propósito). Verificación: hunks de
`net.rs` en baseline 5 → 5 tras el diff (misma clase, la línea
nueva cae dentro del hunk preexistente de `build_tcp4`).

CORRECCIÓN retoma run-569: la verificación de `net.rs` era
correcta, pero `e1000.rs` NO estaba limpio — el diff traía 34
hunks nuevos (87 baseline → 121), todos dentro de las líneas
del rung (`tcp6_selftest` e `ip6_demux`/`tcp_tx6`). Corregido
formateando solo esos dos bloques nuevos: `e1000.rs` vuelve a
87 = baseline exacto, sin tocar líneas preexistentes. El audit
sigue en PASS, 0 confirmed; la afirmación de fmt queda así
corregida, no borrada.

## 5. Pendiente de verificación (no del audit)

- `cargo clippy --target x86_64-unknown-uefi` y `cargo test -p klib`:
  HECHOS el 2026-12-10 04:18 UTC (clippy exit 0 demo_net y plain,
  klib 331/331 PASS — `gate.log` run 2) y RE-HECHOS con lock en la
  retoma run-569 (`gate.log` run 4, `make build` exit 0): clippy
  exit 0 demo_net y plain, 100/100 warnings, 0 en líneas del rung;
  klib 331/331 PASS; full log `gate-clippy-full.log` generado.
  CORRECCIÓN run-569: la afirmación heredada "ninguna [warning]
  en las líneas del rung" era falsa — había 4 (1 clippy
  `manual_is_multiple_of` en `build_tcp6`, 3 dead_code en
  `route_mac6`/`nd6_lookup`/`tcp_isn6`, costura sin llamador
  hasta que aterrice rung 01); el primero se arregló de verdad
  y los 3 últimos llevan `#[allow(dead_code)]` con comentario
  de seam (precedente ahci/apic/cpu/elf).
  `make run` exit 33 y gate rust-anything siguen pendientes por
  RAM / `~/linux-ref` inexistente (rust-anything 5.2.0 ya
  instalado; ver README del rung). El audit no sustituye al gate.
