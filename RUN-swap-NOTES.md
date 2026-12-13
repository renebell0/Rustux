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

## Pasos pendientes
1. ~~Rebase rung/swap sobre 03994eb~~ HECHO (HEAD 8ccf6b77).
2. apt reinstall: qemu-system-x86, mtools, ovmf (+ verificar make run).
3. Aplicar DIAG, build-lock.sh acquire swap, MEMORY-JANITOR, make build,
   make run (timeout 5400), log a ~/workspace/rustux-team/swap-gate-*.log.
4. Con el DIAG: fix probado (máx 2 gates) o diagnóstico cerrado.
5. Solo si gate verde (criterio mantenedor): commit, bundle
   ~/workspace/rustux-push/swap.bundle (03994eb..HEAD), verify, PR draft
   ~/workspace/rustux-team/swap-pr-draft.md, reportar al coordinador.
   NO pushear (lo sube el agente principal por navegador/Codespace).
