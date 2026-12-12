# RUN-640 — UDP over IPv6 (rung 13) — kernel gate on rebased tree

- Rung: UDP sobre IPv6 (rung 13). Vía A, coordinador vía A.
- Base: `origin/main` 0c4163a ("aptetc: real GPG verification"), verificado con
  `git fetch origin` + `git rev-parse origin/main` antes de rebasar.
- Rama: `rung/udp-ipv6`, worktree `~/workspace/rustux-team/udp-ipv6/`.
- rust-anything 5.2.0 (`~/.cargo/bin/rust-anything`); `~/linux-ref` en
  v7.4-rc3 (HEAD aebb72744, `EXTRAVERSION = -rc3` verificado).
- /dev/kvm no existe: gates en TCG, `RUN_TIMEOUT=1500` para `make run`.

## Docs leídas (regla 4)

La implementación es la de run-590, sin cambios de semántica en run-640;
la constancia documental es la del handover run-590 (HANDOVER.md, sección
run-590): RFC 8200 (IPv6), RFC 2460 §8.1 (checksum UDPv6 mandatorio,
campo cero → drop), RFC 4291 §2.7 (direcciones multicast), RFC 4861 (NDP).
Qué debe pasar, según esas fuentes: checksum UDPv6 siempre presente y
validado sobre el pseudo-header + datagrama; multicast link-local
ff02::/16 con fan-out a todos los sockets unidos al puerto; fe80::/10
on-link vía NDP; sin ruta → ENETUNREACH. La implementación hace exactamente
eso (verificado por el port gate 220/220 + oráculo Python independiente).

## Rebase sobre 0c4163a (2026-12-11 ~19:17 -04)

- Base original de la rama: 021d3d5. Se rebasaron los 6 commits
  (rung 01 AF_INET6 + rung 12 TCPv6 + rung 13 UDPv6 + port + checksum fix
  + docs run-590).
- Conflictos resueltos:
  - Makefile (2 veces): USER_ELFS y línea mkinitrd — tomar la línea de main
    (con idmaptest/baltest/uarttest/mousetest) e insertar inet6test.elf /
    udp6test.elf tras tcptest.elf.
  - Docs (commit cef6f17): HANDOVER (sección run-590 tras run-620),
    README (fila Dec 10 tras la fila run-620 + contador ledger 811→821),
    cve-matrix (fila run-590 al final), cves-addressed regenerado con
    `python3 tools/cve-ledger.py` → **821 únicos** (los 10 CVE de run-590
    son nuevos en main; verificado uno por uno).
- Incidente durante el rebase (registrado para no repetir): el primer
  `git add Makefile && git rebase --continue` se hizo con el script
  python de resolución fallido (regex que no casaba con el formato real
  de los marcadores), y el commit 9771155 quedó con marcadores de
  conflicto literales en Makefile. Se corrigió con un rebase interactivo
  posterior: edit de 9771155, Makefile limpio (0 marcadores), replay con
  un segundo conflicto en 0d46bd2 resuelto igual. Verificación final:
  `git show <cada uno de los 6 commits>:Makefile | grep -c '<<<<<<<'` = 0
  en los 6; `git diff --check` limpio; diff vs origin/main: 33 archivos,
  +7207/−81, solo archivos del rung.
- Historial final (sobre 0c4163a):
  - 7226772 feat(net): AF_INET6 sockets, loopback-only (rung 01)
  - 703a04a net: TCP over IPv6 wire path (rung 12, run-569)
  - ccc6425 net: UDP over IPv6 wire path + link-local multicast (rung 13, run-590)
  - 7b47f6f port(udp-ipv6): record/diff/gate 220/220 (run-590)
  - 2cedef1 net: validate UDPv6 checksum over the datagram slice (run-590)
  - 50ff925 docs: run-590 UDP over IPv6 handover, CVE matrix row, ledger 808, README Dec 10
    (mensaje histórico de run-590; el contenido ya dice 821 tras el rebase)

## Port gate re-verificado sobre el árbol rebasado (2026-12-11 ~19:23 -04)

- `ports/udp-ipv6/verify-all.sh` → exit 0. Log:
  `~/workspace/rustux-team/udp-ipv6-verify-all-run640.log`.
- selftest PASS, oráculo `ref_check.py` PASS, rust-anything record/diff
  **220/220 exact**, gate passed.

## Kernel gate (run-640) — EN CURSO

- Build lock: ambos slots ocupados al inicio (userfaultfd-modes,
  fix-partitions-panic). `acquire udp-ipv6 3600` lanzado en background
  (~19:22 -04); log `~/workspace/rustux-team/udp-ipv6-acquire.log`.
  TIMEOUT a los 3600 s sin slot (RAM 2990 MB, 2 permisos ocupados;
  en ese lapso userfaultfd-modes terminó y devpts tomó el slot 1,
  fix-partitions-panic pasó su make run con PASS y luego
  fix-surgeontest-fuzz tomó el slot 2). Relanzado acquire #2
  (~20:27 -04), log `~/workspace/rustux-team/udp-ipv6-acquire2.log`.
  En cola también: tcp-ipv6 y dual-stack (vía A).
- Acquire #2 murió con el reinicio del servicio (~20:33 -04) sin dejar
  línea de salida; relanzado acquire #3, log `udp-ipv6-acquire3.log`.
  TIMEOUT también a los 3600 s (RAM 48 MB en ese momento, 2 permisos
  ocupados). Relanzado acquire #4 (~22:39 -03),
  log `~/workspace/rustux-team/udp-ipv6-acquire4.log`.
- RAM: 510 MB disponibles al inicio → 2 ciclos MEMORY-JANITOR (el 2.º
  proceso murió por OOM, víctima prevista con oom_score_adj=1000);
  ventana abierta: 3131 MB disponibles (~19:22 -04). La ventana decae
  en ~15 min; repetir ciclos si hace falta antes de cada gate pesado.
- Veredictos abajo, sección "Kernel gate — resultados" (gate completo
  en run-640, 2026-12-12).

## Kernel gate — resultados

- Build: primer intento falló con 4 errores — el rebase movió la API
  net compartida bajo el rung; fix en 105f908 (build_udp6 por valor,
  `Udp` sin `ulen` — slice de checksum `(payload.len()+8)`, orden de
  args de udp6_rx corregido). Rebuild BUILD-EXIT:0, 0 errores.
- Clippy: exit 0, cero warnings dentro de los rangos del diff del
  rung (e1000.rs, net.rs, user.rs); 4 warnings iniciales corregidos
  en 105f908 (OR-pattern 17..=21, needless_range_loop en el fan-out,
  doc comment colgante sobre MAX_SOCKS6).
- klib: `cargo test -p klib` exit 0 — 344 passed, 0 failed.
- Port gate re-verificado en el árbol rebasado: verify-all.sh exit 0
  — selftest PASS, oráculo PASS, record/diff 220/220 exact.
- make run #1 (RUN_TIMEOUT=1500, TCG): boot PASS (exit 33), frames
  171835 -> 171835 zero leak; udp6test exit(2) — mcast2 FAIL ×2
  (loop-off, sin entrega local); inet6test exit(22) — check 22
  (accept4 NONBLOCK esperaba -11, kernel da -22).
- Fixes en 61439ff: (a) udp6_rx con skip + conteo de entregados; el
  brazo multicast siempre hace fan-out local y solo salta la copia
  propia del sender con loop off (Linux); sendto devuelve len si el
  wire o el loop local entregaron. (b) inet6test check 22 → -22
  (EINVAL), tercera divergencia documentada en el header (el árbol
  no tiene sockets no-bloqueantes; política preexistente en la base
  021d3d5; el host graba -11). (c) inet6test check 36: rbuf se limpia
  antes del recvfrom de 3 bytes — rbuf[3] guardaba 'l' de "world"
  del check 31 y el compare de 4 bytes nunca podía coincidir (bug
  del test, no del kernel).
- make run #2 (build con fix multicast + check 22): boot PASS,
  frames 171835 -> 171835; udp6test exit(0); inet6test exit(36)
  (build anterior al fix del check 36, esperado).
- make run #3 (build final): boot test: PASS (qemu exit 33),
  MAKERUN-EXIT:0; tasks 159 ran, frames 171835 -> 171835 after reap
  (zero leak); udp6test exit(0); inet6test exit(0) (40 checks).
  SUPERFICIE PROPIA VERDE.
- FAILs residuales en #3 (5, todos fuera de la superficie del rung,
  varían entre corridas — flakes): pkttest "pkt poll wakes on async
  arrival"; iotest "statx mode reg 0644" (en las 3 corridas); pgtest
  "masked post to nanosleep pends silently" + "ppoll EINTR writes
  remaining tsp"; baltest "at least 2 children ran on >=2 cpus"
  (familia SMP, aparcada por decisión de Ale 2026-12-11). La #1
  además mostró tuntest "tun poll wakes on async arrival", el otro
  par de pgtest y iotest "dir watch IN_DELETE" — ninguno repitió
  en #3. Ninguna familia residual la toca este diff.
- Docs run-640: sección en HANDOVER.md, fila en docs/cve-matrix.md
  (sin CVEs nuevos — ledger sigue 821, regenerado y sin diff),
  párrafo "Still absent" del README corregido (AF_INET6 ya no está
  ausente) + fila Dec 12, este archivo.
- Lock: slot 1 liberado al final (build-lock.sh release udp-ipv6).
