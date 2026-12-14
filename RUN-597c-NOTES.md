# RUN-597c — notas de bisect (rung 81 ext2 unlink/rmdir+truncate)

## Estado
- Rama del rung `rung/ext2-unlink-truncate`, HEAD `4717473`, sobre base
  `03994eb`. Host 11/11 + oracle 2/2. Kernel gate bloqueado: `make run`
  muere 2/2 justo después de `nvdriver: r620 transport framing selftest
  true`, sin panic ni fault, QEMU exit 0 (`-no-reboot`: triple fault ->
  salida 0) + 4 bytes `0x01` en serie.
- La superficie propia del rung imprime verde antes del crash
  (`ext2w: open true ino 12 wrote 18 sync true readback true rmdir true
  truncate true`, línea 455 de ext2-gate3-makerun.log).

## Medición estática (disassembly del kernel.efi, método `__rust_probestack`)
- Frames medidos por el `mov $N,%eax; call __rust_probestack` del prólogo:
  - `rustux_main`: base 03994eb = **30.392 B (29,68 KiB)**;
    árbol ext2 = **87.688 B (85,63 KiB)**; árbol ext4 (build 10-dic) =
    **87.688 B (85,63 KiB)**. Delta rung-base = +57.296 B (+55,97 KiB).
  - `ring_sendrecv_selftest` (nvdriver.rs:2347; cmdq 16 KiB + msgq 16 KiB
    + scratch 4 KiB + frame_copy 4 KiB + bad_frame 4 KiB + cmdq2 16 KiB
    + msgq2 16 KiB = ~76 KiB de arrays): **78.192 B (76,36 KiB)** en los
    tres binarios (base, ext2, ext4).
  - Otros self-tests del cluster (mismo en los tres): bigfw 59.736 B
    (58,34 KiB), 47.384 B (46,27 KiB), 44.280 B (43,24 KiB),
    42.024 B (41,04 KiB).
  - `main + ring_sendrecv`: base 106 KiB; ext2/ext4 162 KiB.
- Secuencia exacta en el binario del rung (main 0x1400eee86):
  `call rpc620_selftest (0x1400ff310)` -> print r620 -> assert ->
  `call ring_sendrecv_selftest (0x140102660)` -> print ring send/recv
  (nunca llega). El crash está DENTRO de `ring_sendrecv_selftest`
  (o en su prólogo/probestack), no en el print ni en el assert.
- `frts_verify_selftest` está constant-folded a `mov $1,%al; ret` en
  el build del rung (0x140101120). No es el crash.
- OJO: el worktree `base-check/` está en `021d3d5`, NO en 03994eb; el
  binario de base válido es `~/workspace/rustux/target/.../kernel.efi`
  (03994eb, build 12-dic 21:01, el que generó
  ext2-gate3-makerun-base.log).

## Anomalía que rompe la teoría simple de "stack fijo"
- ext4 (mismo main 85,63 KiB + mismo ring 76,36 KiB) PASÓ
  ring_sendrecv en makerun2 y makerun3 (10-dic) y murió después:
  makerun3 tras `scattered staging selftest true` (siguiente:
  bigfw, 58,34 KiB) con inundación de `0x01` (3,4 MB); makerun2 con
  `#PF rip=0x39936ac0 rsp=0x3fe508e0 cr2=0x3ac000de` a los 10,16 s.
  Un límite de stack fijo no explica pasar un callee de 76 KiB y
  morir en uno de 58 KiB desde el mismo caller. Hipótesis vivas:
  (a) el límite varía por boot (la dirección de carga varía por boot:
  #UD rip 0x375fa153 en el rung vs 0x3760a1c8 en la base);
  (b) el crash de ext2 no es pura profundidad sino estado previo;
  (c) los binarios de ext4 que corrieron makerun2/3 no son el medido.
- La base 03994eb pasa el cluster y muere a los 183 s con
  `#GP rip=0x37517138 rsp=0x1b4e0` tras surgeontest fuzz site 150.
  El rip NO se puede resolver a VMA sin la base de carga de esa
  corrida (la carga varía por boot). Es un fallo distinto del del
  rung (el rung nunca llega a la suite).

## Gate 4a (bisect, rama scratch, NO en la rama del rung)
- `rung/ext2-unlink-truncate-bisect1`: `ring_sendrecv_selftest()` ->
  `true` (con el print marcado SKIPPED-bisect), resto intacto.
- Lectura del resultado:
  - Muere en el siguiente self-test de frame grande
    (sec2/gsp/frag/scat/bigfw) -> mecanismo = profundidad de stack
    en el cluster; fix = achicar el frame de `rustux_main` (sacar
    los arrays del self-test ext2 a static/heap o partir main) y/o
    los arrays de los self-tests.
  - Llega a la suite / PASS -> el trigger era específico de
    ring_sendrecv en este árbol; fix = achicar sus arrays y/o el
    frame de main; la superficie del rung queda gateable.
  - Muere en el mismo punto (tras r620, antes del print de ring) ->
    el crash NO está en ring_sendrecv: re-diagnosticar (print/assert
    o estado previo).

## Fix probable (si se confirma profundidad de stack)
- CORRECCIÓN a la sospecha inicial: `Ext2Fs` NO mide ~8,5 KiB sino
  **~33.044 B (~32,3 KiB)**: `cache: [Option<CacheEnt>; 8]` con
  `CacheEnt { blk u64, dirty bool, used u64, data: [u8; 4096] }` =
  4.120 B x 8 = 32.960 B + Super + io + clock + now. Los dos
  `Ext2Fs` del self-test (fase 1 escritura + fase 2 rmdir/truncate)
  suman ~64,5 KiB si LLVM no reutiliza sus slots, y eso explica el
  delta de +57 KiB del frame de main (29,68 -> 85,63 KiB).
- El frame de main creció +57 KiB por el bloque self-test ext2
  (arrays `img` 4 KiB + `bad` 4 KiB + `fs` 8 KiB + Ext2Fs ~32,3 KiB x2
  y el buffer de args de kprintln en rsp+0x3460). La base ya tenía
  el bloque de lectura (16 KiB); el rung añadió el bloque de
  escritura fase 1 + fase 2. Mover esos arrays a statics (como
  EXT2W_IMG) o a heap, o extraer el self-test ext2 a una función
  separada, devuelve el frame de main a ~30 KiB y el total
  main+ring a ~106 KiB (el valor que la base ya pasa).
- El stack UEFI que usa el boot es el que limita; el valor exacto
  del límite no está medido (candidato: 128 KiB, sin verificar).

## Gate 4a + fix + gate final (2026-12-14, base 49907c8e)
- Gate 4a (bisect1 26c6de71, ring stubbed): build rc=0, klib
  403/403, clippy rc=0; ext2w surface true; whole nvdriver
  cluster true (SEC2/gsp/frag/scattered/bigfw); suite reached
  pipetest4/surgeontest tail wedge (bash Stopped, timeout 124).
  Verdict per table: ring-specific trigger = boot-stack depth
  confirmed in practice (main+frag 144 KiB passes, main+ring
  162 KiB triple-faulted 2/2).
- Fix 494e14cf: ext2w self-test phases extracted to
  #[inline(never)] ext2w_selftest_phase1/2 (one ~32.3 KiB
  Ext2Fs per frame; rustux_main no longer carries +57 KiB).
- Gate final (HEAD 494e14cf on 49907c8e): build rc=0, klib
  403/403, clippy rc=0 (0 warnings in rung lines);
  ring send/recv true, cluster true, ext2w rmdir/truncate
  true; suite to the same known tail wedge (timeout 124).
  Logs: ~/workspace/rustux-team/ext2-gate4a-*.log,
  ext2-gate-final-*.log.
