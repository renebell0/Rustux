# RUN-639 — rung 12 TCP over IPv6, retoma (vía A)

- **Fecha:** 2026-12-11 (19:15 -04) → 2026-12-12 00:37 -03
- **Rama:** `rung/tcp-ipv6` — base `0c4163a` ("aptetc: real GPG verification")
- **Commits tras el rebase:** `d0bab5f` (impl, run-569, aplicado limpio) +
  `da60793` (docs, conflictos resueltos a mano: HANDOVER + README +
  cve-matrix + cves-addressed; ledger regenerado 806 → **819 CVEs**,
  +8 por los rungs fusionados en main desde la base vieja, incl. los 2
  de este rung: CVE-2026-31669, CVE-2025-39770)
- **Limpieza:** binario sin trackear `docs/tcp-ipv6/record/host_harness`
  borrado al retomar (lo regenera `diff.py`; no commiteado).
- **linux-ref:** `~/linux-ref` en v7.4-rc3 (`EXTRAVERSION = -rc3`,
  HEAD `aebb72744`) — verificado; el gate formal rust-anything sigue
  N/A (sin crate puenteado), el equivalente aplicable es el
  record/diff propio 10/10.

## Lock (cola, nunca salto)

- Acquire 1: timeout 3600 s sin slot (devpts + fix-partitions-panic,
  luego userfaultfd-modes / fix-surgeontest-fuzz).
- Acquire 2: muerto por SIGTERM del runtime a los ~13 min (sin slot).
- Loop 6×300 s: 6 timeouts (devpts + fix-surgeontest-fuzz).
- Loop 6×300 s: 6 timeouts (mismos dueños).
- Loop 6×300 s: slot 1 adquirido en el intento 3 (~01:47 UTC) por
  la regla de rancio del propio script: el slot de devpts superó
  2 h de mtime (tomado 23:51 UTC) y el `acquire` lo limpió y lo
  tomó (RAM 1744 MB). Los dos QEMU de los dueños ya no corrían
  cuando se verificó (01:35 UTC) — estaban entre fases del gate.
  Total en cola: ~2,5 h. El otro slot lo tomó después `dual-stack`.
- Ciclos MEMORY-JANITOR entre intentos (script en /tmp, oom_score_adj
  1000, chunks 256 MB): ventanas de 1928 / 4215 / 2124 / 4621 / 5333 /
  6276 MB. `drop_caches` no intentado (bloqueado).

## Gates livianos post-rebase (con lock, run-639)

- `make build` (CARGO_BUILD_JOBS=1): **exit 0** (753 s).
- clippy `--target x86_64-unknown-uefi -p kernel`: demo_net **exit 0**,
  99 warnings; plain **exit 0**, 99 warnings; **0 warnings en líneas
  del rung** en ambos modos (verificado por script de rangos contra
  el diff post-rebase: net.rs, e1000.rs, user.rs, main.rs).
- `cargo test -p klib`: **344 passed, 0 failed** (331 baseline + 13
  smp_balance de main; el rung no añade tests klib).
- fmt (rustfmt 1.100.1): net.rs **5 hunks = baseline 5**; e1000.rs
  **88 = baseline 88** (la base subió de 87 a 88 por rungs
  fusionados en main; sin hunks nuevos del rung).
- record/diff (`docs/tcp-ipv6/record/diff.py`, rustc vía PATH del
  toolchain stable — `rustc` no está en el PATH por defecto):
  **10/10 casos byte-exact** (re-verificado post-rebase).
- `tcp6test.S`: `as` + `ld` OK, 9384 bytes.
- Imágenes de test regeneradas por los builds (ext3/ext4/gpt/virtio)
  restauradas con `git checkout` antes de commitear.

## make run (el gate que faltaba)

- Intento 1: **FAIL (qemu exit 124)** — `timeout 1500` mató QEMU con
  el suite al ~90% (última salida: pipetest4 0 failures, guest
  [328.7s]; quedaban pipetest5 → mousetest). Sin stall-watch de
  cuelgue (solo los avisos benignos de idle a 30/60 s), sin wedge:
  el suite avanzaba, solo lento (~4,5x TCG; la primera parte de la
  corrida compartió CPU con el QEMU del otro slot). No es fallo del
  kernel ni del rung: timeout de pared, no veredicto.
- Intento 2 (sin QEMU ajena, RAM 5333 MB tras ciclo de presión):
  **boot test: PASS (qemu exit 33)** — **157 tasks, frames 171856 ->
  171856 (zero leak)**, log 3429 records, 3 dropped, guest [309.8s].
- Per-task: nettest/tcptest/udptest/wgettest **exit(0)** (DNS skips
  por ICMP, diseño run-616); dpkgtest **0 failures, exit(0)**;
  fstest exit(1) (el fallo asm preexistente, 1 de ~5 checks).
- FAILs residuales (familias conocidas, ninguno en la superficie
  del rung — net.rs/e1000.rs/user.rs v6, sin tocar):
  pkttest 1 (pkt poll wakes), iotest 1 (statx mode reg 0644),
  thrtest 3 (SA_RESTART poll/ppoll EINTRs, SIGSTOP/SIGCONT replays
  read), pgtest 5 (familia stop/cont: setpgid, group waiter x2),
  baltest (spread >=3 cpus / >=2 children en >=2 cpus — flake
  documentado, aparcado por Ale), sigtimedwait (wakes on in-set
  arrival), signalfd (nonblock empty -> EAGAIN), tuntest (tun poll
  wakes). Ninguno toca TCP/IPv6/NDP.
- Los logs de /tmp de la corrida 2 se perdieron en un reinicio del
  servicio de la VM (también /tmp/memjanitor.py y los logs de build
  y clippy); los números de arriba se leyeron directamente de la
  salida de las herramientas y quedan aquí como registro.

## run-demo / tcp6_selftest (superficie propia, NO verificado en guest)

- `make run-demo` (timeout 1500): **FAIL preexistente de base** —
  el boot paniega antes de llegar a la red:
  `nvdriver: MSI-X decode/validation selftest false` →
  `PANIC: panicked at kernel/src/main.rs:1421:5: assertion failed:
  nv_msix`. Log completo en `docs/tcp-ipv6/gate-run-demo-639.log`.
- Causa: `msix_selftest()` (nvdriver.rs:794) exige un controlador
  NVMe real (clase 01/08/02) en el bus; el QEMU de `run-demo`
  (Makefile:372) no adjunta ningún dispositivo NVMe (tampoco NIC).
  El `run` plano sí adjunta `-device nvme` (y por eso pasa).
- Verificado preexistente: `git diff origin/main` de
  `kernel/src/nvdriver.rs` y `Makefile` está **vacío**; mi diff
  solo añade 1 línea en `main.rs` (la llamada demo_net). No es
  regresión del rung.
- Además, `tcp6_selftest` solo corre con MAC de rol demo
  (`mac[5]` 0x01/0x02, e1000.rs:1927); el `run` plano usa MAC
  slirp (0x56) y retorna sin correr; `run-demo` ni siquiera tiene
  e1000. La prueba en guest del selftest exige el setup manual de
  dos guests con MACs :01/:02 (no hay script en tools/). Queda
  como pendiente documentado, no como bloqueante del PR: la prueba
  del wire es el diff 10/10 + suite verde sin regresión.
- NO se tocó el Makefile ni el demo path: arreglar `run-demo`
  (añadir NVMe + NIC) es un fix de base fuera del alcance del rung;
  se deja al coordinador / vía B.

## Veredicto run-639

GATE VERDE en la superficie del rung + suite PASS con cero leak.
Residuales documentados, ninguno bloqueante según el criterio del
mantenedor (PR #7). Listo para PR de verificación (push al fork +
PR lo gestiona el coordinador; este agente NO abre el PR).
