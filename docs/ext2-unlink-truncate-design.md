# Diseño — ext2: unlink/rmdir + truncate (hijo de ext-write)

## Estado actual (base 021d3d5 + rung 02 vendorizado)

- `kernel/src/ext2.rs`: lector ext2/3/4, sin escritura; verificador
  independiente del escritor.
- `kernel/src/ext2w.rs`: motor de escritura del rung 02 (vendorizado
  aquí vía cherry-pick de `2ee5e3b` — la rama del rung 02 no está
  fusionada en la base; este rung es su hijo y construye encima).
  `Ext2Fs<I: BlockIoMut>` con caché writeback de 8 slots, alloc/free
  de bloques e inodos, mapa directo + indirecto simple, `dir_lookup` /
  `dir_insert` / `dir_remove`, `create_file` / `mkdir` / `write_file` /
  `read_file_cached` / `unlink`. `open()` rechaza ext3 (journal),
  ext4 (extents/64bit/`metadata_csum`), fs sucios e `inode_size > 256`.
- La VFS (`kernel/src/user.rs`) sigue siendo RAM pura: `fs_unlink` /
  `fs_rmdir` / `fs_truncate` / `fd_ftruncate` ya existen con los
  errnos Linux correctos (EISDIR, ENOTEMPTY, ENOTDIR, EFBIG…) sobre
  VFiles. Este rung NO cablea syscalls al motor ext2 (eso exige un
  `FdKind` ext2-backed + `mount -o rw`, trabajo posterior, igual que
  en el rung 02): las operaciones viven en la librería `Ext2Fs` y se
  prueban con el harness host + oráculo Linux + self-test de arranque.

## Alcance de este rung (run-597)

**`rmdir(dir_ino, name)`** — Linux `rmdir(2)` sobre disco:
- Rechaza `.` / `..` / nombre vacío, no-directorios, directorios no
  vacíos (`ENOTEMPTY` en la capa syscall) y mapas que el escritor no
  puede liberar (`freeable`, abajo).
- `dir_is_empty`: escanea todos los bloques del dir; cualquier
  entrada viva que no sea `.`/`..` → no vacío; una entrada malformada
  (`rec_len` < 8, no múltiplo de 4, fuera del bloque) → `None`
  (rehusar antes que borrar un dir cuyo contenido no se ve).
- Orden: validar todo (vacío, links del padre > 0, `used_dirs` del
  grupo > 0) → `dir_remove` → `free_map` → `free_inode` → `used_dirs
  - 1` → links del padre - 1 + mtime/ctime. Si `free_map`/`free_inode`
  falla tras el `dir_remove`, la entrada se restaura (`dir_insert`,
  mismo patrón que `unlink`).

**`truncate(ino, len)`** — Linux `truncate(2)` sobre disco:
- Solo ficheros regulares (`is_file`; directorios → `None` / EISDIR
  en la capa syscall). Rechaza extents y doble/triple indirecto, y
  `len` mayor que la capacidad indirecta-simple (`EFBIG` en la capa
  syscall: (12 + bs/4) · bs — 274.432 B a bloques de 1 KiB).
- Achicar (`truncate_shrink`): libera cada bloque de datos en
  `[ceil(len/bs), nblocks)`, borra sus punteros (directos en el inodo,
  indirectos en el bloque indirecto), libera el bloque indirecto
  cuando queda vacío, descuenta `i_blocks` en sectores de 512 B, y
  pone a cero la cola del último bloque parcial conservado (Linux lo
  hace en `block_truncate_page`; sin esto, un re-extend posterior
  expondría bytes viejos más allá del EOF).
- Extender: solo mueve `i_size` (+ palabra alta en el offset 108
  para ficheros regulares); el rango nuevo es un hueco que se lee
  como ceros (sparse, igual que `write_file` pasado el EOF).
  `truncate` al mismo tamaño reescribe `i_size` y actualiza
  mtime/ctime (semántica Linux).
- Un shrink exige además que el tamaño *actual* quepa en la
  capacidad indirecta-simple: si no, `free_map` abortaría a mitad
  del rango doble-indirecto tras haber liberado bloques (ver
  auditoría).

**Endurecimiento de `unlink` (rung 02, mismo agujero):**
- Nuevo helper `freeable(sb, node)` = mapa simple + tamaño dentro de
  la capacidad indirecta-simple. `unlink` lo comprueba ANTES de
  `dir_remove` cuando va a liberar (último enlace); con más de un
  enlace solo decrementa y no necesita el chequeo. `rmdir` y el
  shrink de `truncate` usan el mismo predicado.
- Sin el chequeo, `free_map` libera los bloques directos e
  indirectos y luego devuelve `None` al primer bloque lógico
  doble-indirecto — aunque no haya nada asignado ahí — dejando
  bloques liberados todavía referenciados por el inodo. La ventana
  solo existe en imágenes ajenas/corruptas (el escritor nunca crea
  mapas así), pero el fallo debe ser limpio, no media liberación.

## Bug real encontrado en el fixture del rung 02

El `mini_fs()` de los tests decía en su comentario "root dir=21"
(itable 5..20) pero el código ponía `i_block[0] = 13` y las entradas
`.`/`..` en el bloque 13 — dentro de la tabla de inodos. Al crear el
fichero 52, la asignación first-fit alcanzaba el inodo 65, cuyo slot
cae justo en el bloque 13, y `write_inode_raw` sobrescribía el
bloque del directorio raíz: el lector dejaba de encontrar `sub`.
Ese es el fallo real detrás del "6th test failed" del rung 02 (su
fix del nombre con NUL era real pero insuficiente). Corregido:
bloque raíz 13 → 21 (el bitmap ya lo marcaba usado y los contadores
de libres ya lo contaban). Verificado por bisección host: rompe
tras 52 ficheros antes del fix, 11/11 tests pasan después.

## Verificación (sin rust-anything ni ~/linux-ref en esta sesión)

- `tools/ext2w-hosttest/`: mismo harness del rung 02 (`#[path]` a
  los ficheros reales del kernel). 5 tests nuevos en `ext2w.rs` +
  1 test oráculo nuevo: `rmdir_empty_nested_and_refusals`
  (no-vacío, fichero, `.`/`..`, inexistente, links del padre y
  `used_dirs` restaurados, reuso first-fit del inodo),
  `rmdir_frees_grown_dir_blocks` (dir de 2 bloques con 100 ficheros,
  contadores restaurados), `truncate_shrink_frees_blocks` (20.000 B
  → 5.000 B libera 15 datos + indirecto; → 0 libera todo),
  `truncate_extend_sparse_and_tail_zero` (cola a cero verificada por
  re-extend; hueco a ceros; escritura tras hueco),
  `truncate_refusals` (dir, pasado del máximo, mismo tamaño).
  Oráculo `linux_oracle_accepts_rmdir_and_truncate`: `e2fsck -fn`
  limpio + `debugfs` (`ls -l /` sin los nombres borrados) sobre la
  imagen mutada.
- Self-test de arranque en `main.rs` (fase 2): mkdir + fichero,
  rmdir rechaza no-vacío, unlink + rmdir ok; truncate
  2500 → 1500 → 2500 (cola a cero) → 9000 (hueco a ceros) → 0,
  con lecturas en trozos de 1 KiB para no cargar el stack de boot.
- `cargo test -p klib` (regresión), `cargo clippy --target
  x86_64-unknown-uefi`, `cargo fmt --check` (solo archivos propios),
  `make run` (exit 33, frames sin leak) — ver HANDOVER run-597.
- `rust-anything` 5.2.0 verificado instalado
  (`~/.cargo/bin/rust-anything`); el gate formal record→diff no
  aplica sin `~/linux-ref` (no existe; no se clona sin orden del
  coordinador). El diff aplicable aquí es el oráculo: Linux mismo
  (`e2fsck`/`debugfs`) juzga la imagen mutada, y el lector
  independiente `ext2.rs` la re-lee antes.

## Fuera de alcance (próximos pasos)

- Integración VFS: `FdKind` ext2-backed, `mount -o rw`,
  `sync(2)`/`fsync(2)` cableados al motor; entonces `unlink(2)` /
  `rmdir(2)` / `truncate(2)` / `ftruncate(2)` llegarán al disco.
- Doble/triple indirecto (`free_map`/`truncate_shrink`/`rmdir`
  rehúsan hoy en vez de liberar a medias), `link`/`rename`.
- ext3: replay del journal + journaling. ext4: extents de escritura
  + `metadata_csum` (crc32c) en cada estructura mutada.
- `flush` de la caché volátil del dispositivo en `sync()` (hoy cada
  `ata::write_d` ya hace FLUSH; AHCI tiene `flush()`, virtio/NVMe
  pendientes de cablear).
