# Diseño — fsync/fdatasync reales + políticas de writeback (rung 11, run-605)

## Estado actual (base 021d3d5 + motor ext2 vendorizado)

- `kernel/src/ext2w.rs` (rung 02, vendorizado sin modificar):
  `Ext2Fs` con caché writeback de 8 bloques, `sync()` vuelca los
  sucios al dispositivo. Sin `flush` de la caché volátil del
  dispositivo en `sync()` (cada `ata::write_d` ya hace FLUSH;
  AHCI/virtio/NVMe no se vaciaban) y sin transiciones de
  `s_state`: un crash tras escribir dejaba el fs marcado
  "limpio" (`s_state == 1`) con datos posiblemente inconsistentes.
- La VFS (`kernel/src/user.rs`, `VFILES`/`VDIRS`) es RAM pura; el
  root instalado se copia a RAM (`copy_root_dir`) y nada persiste
  por `write(2)`. La integración VFS (un `FdKind` ext2-backed)
  es el próximo rung, no este.
- `fsync`/`fdatasync`/`syncfs`/`sync_file_range`/`sync` eran
  inertes: `fd_fsync` devolvía 0 para casi todo fd válido,
  `sync(2)` (162/36) devolvía 0 sin tocar nada, y
  `sync_file_range` ignoraba offset/nbytes.

## Alcance de este rung

**Durabilidad, no VFS.** Lo escrito por el motor persiste; los
syscalls de sync dejan de ser inertes.

1. **Port `ports/writeback/`** (record → diff → gate): política
   pura — contabilidad de sucio, umbrales background (4 bloques)
   / throttle (7 bloques) / expiración (500 ticks @ 100 Hz),
   distinción fsync-vs-fdatasync por archivo, validación de
   `sync_file_range`. Referencia C independiente + harness
   digest; `rust-anything record 219, diff 219/219, gate PASSED`.
   El port se copia al kernel como `kernel/src/writeback.rs`.
2. **Endurecimiento del motor** (diff propio sobre el vendored):
   - `BlockIoMut::flush()` (default `true`) + `DiskIoMut::flush`
     por transporte (ata FLUSH / AHCI / virtio / NVMe / SCSI);
     `Ext2Fs::sync()` vacía la caché volátil del dispositivo
     tras volcar bloques sucios — el punto de durabilidad de
     fsync, como `blkdev_issue_flush`.
   - `s_state`: `open()` escribe `s_state = 2` en disco de
     inmediato (rw mount de ext2 Linux: un crash mientras está
     montado deja el fs marcado); `sync()` nunca lo restaura a 1
     (pueden venir más escrituras tras un sync); solo `close()`
     (unmount) escribe `s_state = 1` tras el sync final. Un crash
     deja `s_state=2` y el próximo `open()` rechaza el fs hasta
     e2fsck. Verificado contra el comportamiento de ext2 real (el
     oráculo e2fsck exige `close()` antes de aceptar la imagen).
   - `dirty_stats()`: bloques/bytes sucios para la contabilidad
     del writeback.
3. **Motor montado en el arranque** (`writeback::wb_mount`, best
   effort): tras el scan de discos y `copy_root_dir`, si una
   partición es ext2 limpio y plano, se abre `Ext2Fs<PartIoMut>`
   sobre ella. `open()` escribe la marca dirty (`s_state = 2`)
   de inmediato — montar sí toca el disco, como un rw mount de
   ext2 real; el cierre limpio llega por `reboot(2)`
   (`wb_unmount`). Si el root es ext3/ext4 o está sucio, el motor
   queda desmontado y `sync(2)` sigue vaciando las cachés de los
   transportes.
4. **Writeback periódico**: `apic::timer_tick` evalúa la
   política sobre un snapshot atómico (sin locks, apto para IRQ)
   y, cuando toca vaciar, postea `wb_flush_deferred` al work-ring
   de la CPU 0 (mismo patrón que `tick_svc_defer`); el ítem
   re-toma el BKL y hace `sync()` del motor. Los syscalls de la
   familia sync también drenan el pendiente si está vencido.
5. **Syscalls reales**:
   - `sync(2)` (162 x86_64, 36 i386): `sync()` del motor si está
     montado + `BLKFLSBUF` de cada disco presente. Nunca falla
     (Linux: `sync()` no devuelve error).
   - `fsync`/`fdatasync`: `EBADF` si no hay fd / `O_PATH`;
     bloque → flush del transporte (ya existía); `File`/`Ram`/
     `Dir`/`Proc`/`ProcMem`/`Dev` char → 0 (nada que vaciar);
     pipe/socket/epoll/eventfd/timerfd/signalfd/inotify/fanotify/
     pidfd/perf/uring/uffd/mqueue/tun/netlink/landlock/nsfd/
     mount/fsctx/stdin/consola/kmsg → `EINVAL` (Linux: sin
     operación fsync → `EINVAL`). `fdatasync` lleva el flag para
     la futura integración VFS; hoy vacía lo mismo que `fsync`
     (superconjunto permitido por POSIX).
   - `syncfs(fd)`: `File`/`Ram`/`Dir` → sync del motor si está
     montado, si no 0; resto `EINVAL` (sin cambio salvo `Dir`,
     que Linux sí acepta).
   - `sync_file_range` (277 x86_64, 314 i386-split, io_uring op
     8): orden Linux — primero `EBADF`, luego validación
     (`flags & ~7`, `offset < 0`, `nbytes < 0` → `EINVAL`;
     `nbytes == 0` = hasta EOF); luego el ruteo por tipo de fd.
6. **Pruebas**: `kernel/user/fswbtest.c` (syscalls: matrices de
   error + éxitos), self-test de arranque fase 3 (política +
   escribir + sync + releer con el lector), host harness +
   oráculo e2fsck (`tools/ext2w-hosttest/`).

## Fuera de alcance (próximos pasos)

- Integración VFS: `FdKind` ext2-backed, `open`/`write` sobre
  el root montado, `mount -o rw`.
- Doble/triple indirecto, ext3 (journal), ext4 (extents +
  `metadata_csum`) en escritura.
- `sync_file_range` con `WAIT_BEFORE`/`WAIT_AFTER` por rango
  (hoy el vaciado es del fs entero: superconjunto correcto).

## Verificación (sin rust-anything contra upstream ni ~/linux-ref)

- Port: record 219 / diff 219/219 / gate PASSED.
- `tools/ext2w-hosttest/`: unit tests + oráculo (`e2fsck -fn` +
  `debugfs` sobre imagen real de `mke2fs -t ext2`).
- Self-test de arranque + `make run` (QEMU exit 33, frames sin
  leak), `cargo test -p klib`, `cargo clippy --target
  x86_64-unknown-uefi`, `cargo fmt --check` en archivos tocados.
