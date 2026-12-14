# Rung 08 swap — notas del DIAG (lote 6 "Bloqueados / bisect")

Sesión: 2026-12-12 ~21:36 -03. Agente del rung 08 (retomado).
Estado heredado: impl completa (fb74b7c9 + 587a3b9a), GATE NO PASADO —
swaptest exit(8), 8 FAILs de contabilidad/swapoff. README en "still missing".

## Verificado al arrancar
- rust-anything 5.2.0 en ~/.cargo/bin/rust-anything: OK.
- ~/linux-ref en v7.4-rc3 (HEAD aebb72744, EXTRAVERSION = -rc3): OK.
- AGENTS.md leído fresco (worktree + checkout principal, mismo contenido).
- Rama rung/swap HEAD 587a3b9a, árbol limpio. Merge-base con 03994eb:
  021d3d5f — la base está VIEJA, hay 81 commits entre 021d3d5f y 03994eb.
  origin/main = upstream/main = fork/main = 03994eb (verificado con fetch).
  -> REBASE OBLIGATORIO antes de concluir nada (regla dura).
- RAM: ~660 MB disponibles (crítico, umbral 1500 MB). Sin QEMU corriendo.
- qemu/mtools/OVMF AUSENTES (reinicio barrió apt). sudo sin contraseña: OK.
  Reinstalar antes de cualquier gate.
- NO existe ningún archivo DIAG por nombre en el worktree ni en
  ~/workspace/rustux-team/ (solo swaptest.c y swaptest.elf). El DIAG existe
  como plan escrito en HANDOVER.md §rung 08 (4 puntos) — lo escribo yo
  como bloques printf en swaptest.c (autorizado por el brief).

## swaptest.c leído entero (255 líneas)
8 FAILs, todos contabilidad/swapoff; la mecánica pasa (PAGEOUT, mincore,
swap-in con patrón intacto, pswpin/pswpout ≥ 16, EBUSY con páginas fuera,
DONTNEED a ceros, fork con slots compartidos, munmap). Falla:
1. SwapFree 256 kB justo tras swapon (¡SwapTotal 256 kB PASA!)
2. SwapFree 192 kB con 16 páginas fuera
3. swapoff tras swap-in (espera 0)
4. SwapTotal 0 tras swapoff
5. swapoff inactivo -> EINVAL
6. swapon de nuevo (espera 0)
7. swapoff tras munmap
8. SwapTotal 0 al final
Los 3–8 pueden ser cascada de un solo `used != 0` persistente: si un
swapoff falla con EBUSY, el dispositivo sigue activo y todos los
cheques siguientes (EINVAL, re-swapon EBUSY, SwapTotal 0) fallan en cadena.
La clave es el fallo 1: SwapTotal pasa pero SwapFree falla ANTES de
cualquier madvise propio -> `used != 0` en el instante del chequeo, o
bug de render de meminfo, o slot ajeno en ese instante.

## Lectura estática (kernel/src/swap.rs, 284 líneas — leído entero)
- activate(): used=0, total=slots; NO limpia el array slots (ni
  deactivate()). En primera activación los slots parten en cero (init
  estático), así que esto no explica el fallo 1... salvo que un slot
  quedara con frame != 0 y refs == 0 por algún camino que no pasa por
  slot_free (entonces used no lo cuenta pero slot_alloc lo salta por
  frame != 0 — eso DARÍA used bajo, no alto; al revés: no explica).
- slot_alloc +1 / slot_free -1 a refs 0: balanceado por inspección.
- meminfo: SwapTotal = total*4, SwapFree = (total-used)*4: correcto.
- vmstat nr_swapcached = used (línea 34200): lectura independiente de
  meminfo — el DIAG lo usa como segundo testigo.
- sys_swapon: uid 0, SWAPSPACE2, EBUSY si activo. sys_swapoff ->
  deactivate: EINVAL si nombre no coincide / inactivo, EBUSY si used != 0.
- swap_out_one / swapout_range (clock, pass 1 ACCESSED, pass 2 PAGEOUT),
  try_swap_fault (slot_free tras copiar), swap_discard_range: balanceados
  por inspección. Unmap/teardown/mmap-replace llaman slot_free.

## Sospecha principal (sin probar): contaminación entre tests
- ia32test hace un process_madvise COLD real de 1 página (compat 440) y
  la munmapea INMEDIATAMENTE después (ia32test.c:2548-2556). pmtvtest
  también hace COLD/PAGEOUT reales sobre páginas propias (pmtvtest.c:105,120).
- Solo swaptest llama swapon/swapoff (grep en kernel/user/*.c).
- Problema de la hipótesis: la ventana ajena (COLD -> munmap) es de
  microsegundos en el propio test; para explicar el fallo 1 (SwapFree
  justo tras swapon) swaptest tendría que ser preemptado justo ahí, y
  para los 8 fallos el slot ajeno tendría que vivir durante toda la
  ventana de swaptest (38.5–41.7 s guest en la corrida 1). Poco plausible
  como causa única; queda abierta una fuga determinística de `used`.
- El DIAG dirime: nr_swapcached en 4 puntos + errno del swapoff.

## Plan DIAG (a aplicar sobre swaptest.c, temporal, se revierte tras el gate)
4 bloques printf("swaptest: DIAG ..."):
- (a) tras swapon: SwapTotal / SwapFree / nr_swapcached (vmstat).
- (b) tras PAGEOUT de 16: SwapFree / nr_swapcached / pswpout.
- (c) antes del swapoff tras swap-in: SwapFree / nr_swapcached +
  `swapoff r=%ld errno=%d`.
- (d) antes del swapoff final: SwapFree / nr_swapcached +
  `swapoff r=%ld errno=%d`.
Lectura:
- nr_swapcached == 0 y SwapFree != 256 en (a) -> bug de render meminfo/proc.
- nr_swapcached == 1 constante en (a)-(d) -> slot ajeno (contaminación).
- nr_swapcached == 16 tras PAGEOUT propio pero SwapFree != 192 ->
  meminfo miente (used real 16, render mal) — improbable, (a) lo separa.
- nr_swapcached crece sin bajar tras swap-in/munmap -> fuga de `used`
  (algún camino no llama slot_free).
- swapoff errno EBUSY con nr_swapcached == 0 -> bug en deactivate
  (used fantasma sin slots) o nombre.
- swapoff errno EINVAL con dispositivo activo -> nombre no coincide.

## Progreso 2026-12-12 ~21:36–21:50 -03
- Rebase COMPLETO sobre 03994eb: 68b87ccf (impl) + ef652ca1 (docs) +
  770be163 (fix: marcadores sobrantes en cve-matrix — el resolver
  automático falló con HEAD vacío y el `git add` los commiteó; se
  corrigió con commit propio) + 99286b33 (notas) + 8ccf6b77 (DIAG).
  HEAD actual 8ccf6b77, base 03994eb verificada ancestro, 0 marcadores
  en todo el árbol (grep verificado). Conflictos resueltos: Makefile
  (USER_ELFS + mkinitrd: lista HEAD + swaptest insertado tras shmtest),
  user.rs (comentario madvise: REMOVE de HEAD + COLD/PAGEOUT míos),
  HANDOVER (secciones nuevas de HEAD + sección rung 08 después),
  cve-matrix (separador + fila swap).
- DIAG aplicado y commiteado (8ccf6b77): diag_print() con
  SwapTotal/SwapFree/nr_swapcached/pswpin/pswpout en (a) tras swapon,
  (b) tras PAGEOUT 16, (c) antes del swapoff tras swap-in con
  `swapoff r=%ld errno=%d`, (d) antes del swapoff final con errno.
  gcc -fsyntax-only limpio.
- Toolchain: apt lo reinstaló OTRO agente (PID 70788:
  `apt-get install -y qemu-system-x86 mtools ovmf` — idéntico a lo que
  necesitaba). Verificado: qemu-system-x86_64, mcopy, mformat,
  /usr/share/ovmf/OVMF.fd presentes. No instalé nada yo.
- RAM: oscila 660 MB–5,5 GB; al lanzar el acquire había 5558 MB libres.
- Lock: ambos slots tomados (bitmap-alloc, perf-sampling). Acquire
  `swap 3600` lanzado en background (proc_ed67c2bef08c), en espera.
- Push: ruta nueva por orden de Ale — bundle, nunca snapshot
  (AGENTS.md actualizado). Solo si gate verde.

## Progreso 2026-12-13 ~00:05–00:10 -03 (retoma, agente nuevo)
- Estado heredado VERIFICADO: HEAD b20740b6, base 03994eb al día
  (fetch: origin/main = 03994eb), árbol limpio, DIAG presente en
  swaptest.c (líneas 84–95, 211, 269), rust-anything 5.2.0,
  ~/linux-ref v7.4-rc3 (aebb72744, EXTRAVERSION = -rc3). RAM al
  arrancar: 5179 MB libres.
- Toolchain BARRIDO de nuevo por el restart drain: sin qemu/mtools/
  ovmf (listas apt también vacías). Reinstalado: `apt-get update &&
  apt-get install -y qemu-system-x86 mtools ovmf` — verificado:
  qemu-system-x86_64, mcopy, mformat, /usr/share/ovmf/OVMF.fd.
  cargo vive en ~/.cargo/bin (no en PATH del shell).
- Lock: acquire `swap 3600` lanzado ~02:06 UTC (proc_97742cc612df).
  Cola durante la espera: run-613 + perf-sampling, luego
  cve-ledger-validation (slot 1) + seq-buf (slot 2). seq-buf terminó
  su 1.er gate 02:48 (RUN_RC=2) y relanzó retry inmediato (mismo
  slot). cve-ledger-validation en QEMU desde ~02:56; seq-buf retry
  en QEMU desde ~02:58. run-606 también en cola desde 02:10.
- RAM: osciló 5179 -> 1326 -> 4036 (janitor) -> 1127 -> 5382 ->
  1677 -> 4682 (janitor OOM-killeado, por diseño) -> 85 MB (ciclo
  janitor AJENO en curso, 2 procesos) -> 2996 -> 4771 -> 3162.
  Ciclos MEMORY-JANITOR propios: 2 (02:1x y 02:30).
- ACQUIRE #1 EXPIRÓ 03:06 UTC sin slot: ACQUIRE_EXIT=1,
  "timeout sin slot (RAM 3284 MB, 2 permisos ocupados)",
  dueños cve-ledger-validation + seq-buf. Decisión: RELANZAR un
  2.º acquire (3600 s) en vez de reportar bloqueado — los dos gates
  en curso están a mitad de corrida y la cola avanza (seq-buf ya
  terminó una vez); el bloqueo es contención temporal, no
  estructural. Si el 2.º también expira, se reporta bloqueado por
  lock con dueños y RAM.
- Acquire #2 lanzado 03:10 UTC (3600 s).
- Acquire #2 EXPIRÓ 04:11 UTC sin slot: ACQUIRE2_EXIT=1,
  "timeout sin slot (RAM 3489 MB, 2 permisos ocupados)".
  Dueños al cierre: run-613 (slot 1) + run-610 (slot 2).
  Carreras perdidas durante #2: slot 2 libre 03:23 -> lo tomó
  run-611 (RAM 125 MB en ese instante, janitor lo abrió a 5270 MB
  pero tarde); slot 1 libre ~04:02 (cve-ledger liberó tras su 3.er
  QEMU) -> lo tomó run-613. cve-ledger-validation encadenó 3 QEMU
  bajo el mismo lock (02:56, 03:18, 03:54). seq-buf hizo 2 gates,
  run-611 1 gate (ipc-namespaces). Espera total: 2 acquires x 3600 s
  = 2 h sin slot; contención de 5+ agentes (run-606 en cola desde
  02:10, run-610, run-611, run-613, rbtree) por 2 slots, carrera
  pura cada 15 s sin cola justa.
- RESULTADO: BLOQUEADO POR LOCK. El gate DIAG NO se corrió (ningún
  swap-gate-*.log existe). No hay bundle ni PR draft. Estado listo
  para retomar en cuanto haya slot: HEAD con DIAG commiteado, base
  03994eb, toolchain instalado, notas al día. Retoma: verificar base
  (rebase si main avanzó), janitor, acquire, make build, make run
  (timeout 5400), log swap-gate-*.log.

## Pasos pendientes (actualizado)
1. ~~Rebase~~ HECHO. 2. ~~Toolchain~~ REINSTALADO 2026-12-13.
3. Acquire #2 en curso; con slot: janitor, make build, make run
   (timeout 5400), log a ~/workspace/rustux-team/swap-gate-*.log.
4. Con el DIAG: fix probado (máx 2 gates) o diagnóstico cerrado.
5. Solo si gate verde: commit, bundle, PR draft, reportar.

## Gate DIAG corrido 2026-12-14 (base 49907c8e) — VEREDICTO: contaminación
- Rebase 871cff6d -> sobre 49907c8e (266 commits de main): conflictos
  Makefile (unión, swaptest tras shmtest) + HANDOVER (ambas mitades);
  resto limpio. Fix semántico del rebase: PROC_GFILES 19->20 (main
  añadió una entrada, swap añade "swaps") — el primer build lo cazó
  (E0308). lstest.S piso 110 sin cambio: simulación getdents da 132
  registros en el prefijo de 4096 B con y sin swaptest (índice raíz
  110, empuja uno fuera; conteo saturado idéntico).
- Gate 1 (slot 1, TCG, 2 QEMU en paralelo): build rc=0, klib 403/403,
  clippy rc=0 (209 warnings preexistentes; 1 en swap.rs: name_matches
  muerta — se usa en el fix). make run: swaptest exit(2), 2 FAILs;
  suite wedged en la cola tras pipetest4 (t=412 s guest, log
  congelado, flake de base conocido) — QEMU matado con la superficie
  ya leída, lock liberado.
- DIAG: (a) SwapTotal=256 SwapFree=256 nr_swapcached=0; (b) 256/192/16
  pswpout=16; (c) 256/256/0 pswpin=pswpout=32, swapoff r=0; (d)
  256/224/8 pswpin=40 pswpout=52, swapoff r=-1 errno=16 (EBUSY).
  Contabilidad propia EXACTA en (a)-(c): no es fuga de `used` ni bug
  de render. pswpout 52 = 44 propias (16+16+4+4+4) + 8 ajenas:
  pmtvtest hace process_madvise PAGEOUT de 8 páginas (0x8000) mientras
  el dispositivo está activo y sale sin tocarlas; los slots quedan
  hasta que su zombie se cosecha. Los 8 FAILs originales eran la
  misma contaminación cayendo en la primera ventana (layout/timing
  distintos); sobre 49907c8e cae solo en la segunda: 2 FAILs.
- Fix (chico, semántica Linux verificada en linux-ref v7.4-rc3
  mm/swapfile.c try_to_unuse): swapoff NO debe EBUSY con páginas
  fuera; las swappea de vuelta. swap_unuse_all camina cada mm una
  vez (dedupe pml4, compat + ventana usuario), entrada viva ->
  hoja presente con flags de la VMA, entrada Exited -> se suelta con
  el slot, un shootdown al final; ENOMEM si no puede asignar.
  swaptest: DIAG retirado (test limpio), check EBUSY -> unuse +
  patrón intacto, SwapFree exacto con poll acotado (slots ajenos
  drenan al cosecharse el dueño). Commit 18591e64.
- Gate 2 (fix): pendiente de slot al escribir esto.
- Gate 2 CORRIDO 2026-12-14 (slot 2, HEAD 18591e64, base 49907c8e):
  build rc=0, klib 403/403, clippy rc=0 (208 warnings, todos
  preexistentes fuera del diff), swaptest 0 FAILs exit(0) — incluido
  "swapoff with pages out unuses them" + patrón intacto — y lstest
  exit(0). Cola de suite wedged otra vez (bash Stopped tras
  pipetest3/4 + surgeontest exit(2), task-dump idle t=438 s guest):
  flake de base conocido, superficie leída, sin boot PASS ni línea
  de frames. Residuales: familias base/timing (xat2test secret x3,
  pidfdtest, sigtimedwait/signalfd, capstest/idmaptest Cap*, baltest
  spread, pidns5test, iotest/pkttest wake), ninguno en swap.
  Veredicto: LISTO PARA PR (bundle + borrador), con el wedge y la
  falta de boot PASS declarados; el boot job de CI es la prueba
  restante.
