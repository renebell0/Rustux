# Diseño — escritura con journal en ext3 / JBD2 (rung 09 ext3-journal)

Continúa el rung 02 (ext-write, `docs/ext2-write-design.md` en su worktree):
el rung 02 construye la escritura ext2 sin journal y **rechaza** explícitamente
los fs con `HAS_JOURNAL`. Este rung pone el journal: transacciones JBD2,
commit y recovery, para que escribir con journal deje de corromper y un
corte no pierda lo confirmado.

## Record — formato JBD2 en disco (todo big-endian)

Fuentes: `include/linux/jbd2.h`, `fs/jbd2/{journal,commit,recovery,
revoke,transaction,checkpoint}.c` en `~/linux-ref` (tag v7.4-rc3,
verificado run-622, 2026-12-12: `EXTRAVERSION = -rc3` en el
Makefile) y el oráculo local: `kernel/src/ext3_test.img`
(`mke2fs -t ext3`, `dumpe2fs`: blocksize 1024, journal inode 8,
1024 bloques, sequence 1, start 0, sin features de checksum).
Verificación run-622 contra el C: superblock checksum con semilla
`~0` (`journal.c: jbd2_superblock_csum` — `jbd2_chksum(~0, sb,
sizeof)`); semilla de bloques de transacción
`j_csum_seed = jbd2_chksum(~0, uuid)` (`journal.c:1497,2338`);
LAST_TAG en el último tag de CADA descriptor antes de volcar el IO
(`commit.c:731`); checksums de descriptor/commit con la cola a cero
y `j_csum_seed` (`commit.c:90-108`, `journal.c:1007`); recovery en
3 pasadas `PASS_SCAN → PASS_REVOKE → PASS_REPLAY` (`recovery.c:
306-310`); revoke cancelado por reescritura posterior
(`revoke.c: jbd2_journal_cancel_revoke`); DELETED no consume menos
bloques — ver la nota resuelta abajo.

- Magic `0xc03b3998`. Tipos de bloque: 1 descriptor, 2 commit,
  3 superblock V1, 4 superblock V2, 5 revoke.
- Superblock (bloque 0 del journal, struct de 1024 B): header 12 B;
  `s_blocksize`@12, `s_maxlen`@16, `s_first`@20, `s_sequence`@24,
  `s_start`@28, `s_errno`@32, features@36/40/44, `s_uuid[16]`@48,
  `s_nr_users`@64, `s_dynsuper`@68, `s_max_transaction`@72,
  `s_max_trans_data`@76, `s_checksum_type`@80 (1=crc32, 4=crc32c),
  `s_num_fc_blks`@84, padding, `s_checksum`@252
  (`crc32c(superblock)` con el campo a cero, sobre 1024 B, semilla
  `~0` — NO la semilla UUID; la UUID es solo para los bloques de
  transacción), `s_users[16*48]`@256. `s_start == 0` = journal limpio (nada que
  recuperar); `s_sequence` = primer commit ID esperado.
- Features incompat: REVOKE 0x1, 64BIT 0x2, ASYNC_COMMIT 0x4,
  CSUM_V2 0x8, CSUM_V3 0x10, FAST_COMMIT 0x20. Soportados aquí:
  REVOKE, 64BIT, ASYNC_COMMIT (solo afecta a durabilidad del commit,
  no al replay), CSUM_V2, CSUM_V3. Rechazados: FAST_COMMIT, bits
  desconocidos, y CSUM_V2+CSUM_V3 a la vez. Sin v2/v3 no se verifica
  checksum; con v2/v3 `s_checksum_type` debe ser 4 (crc32c). La v1
  (compat CHECKSUM) se rechaza: su checksum es otro algoritmo.
- Descriptor: header + tags. Tag v3 (`journal_block_tag3_t`, 16 B
  siempre): blocknr u32, flags u32, blocknr_high u32, checksum u32
  (`crc32c(uuid+seq+block)`: seed `crc32c(~0, uuid)`, luego el seq
  en BE, luego el bloque de datos). Tag legacy (v2 / sin checksum):
  blocknr u32, checksum u16 (truncado, low 16 bits), flags u16,
  blocknr_high u32 solo con 64BIT: 8 B (32-bit) o 12 B (64-bit).
  Flags: ESCAPE 1, SAME_UUID 2, DELETED 4, LAST_TAG 8. Sin SAME_UUID,
  16 B de UUID siguen al tag. LAST_TAG cierra la lista de tags del
  bloque descriptor (siempre presente en el último tag de cada
  descriptor; el fin de la transacción lo marca el commit, no
  LAST_TAG). Los bloques de datos siguen al descriptor en orden,
  uno por tag. Con v2/v3 los últimos 4 B del descriptor guardan
  `crc32c(uuid+descriptor)` con la cola a cero.
- ESCAPE: si un bloque de datos empieza por el magic, se escribe con
  los primeros 4 B a cero y el flag ESCAPE; el replay restaura el
  magic. Sin esto un bloque de datos se confundiría con un header.
- Commit (64 B): header + `h_chksum_type` (4=crc32c),
  `h_chksum_size` (4), `h_chksum[8]` (el [0] es
  `crc32c(uuid+commit_block)` **sobre el bloque entero** con
  `h_chksum[0]` a cero), `h_commit_sec` u64, `h_commit_nsec` u32.
- Revoke: header + `r_count` u32 (bytes usados del bloque, header
  incluido) + números de bloque u32 (u64 con 64BIT); con v2/v3 cola
  de checksum igual que el descriptor.
- Recovery en Linux (`fs/jbd2/recovery.c`): 3 pasadas — PASS_SCAN
  (busca el fin del log), PASS_REVOKE (arma la tabla de revocados),
  PASS_REPLAY (reaplica lo no revocado). Solo se reaplica lo que
  tiene commit válido con checksum; una cola rota se descarta con
  todo lo posterior. Regla de revoke: un bloque escrito en la
  transacción T se salta si existe un revoke con `revoke_seq > T`
  (`tid_gt` en `revoke.c`); reescribir el bloque cancela su revoke.

## Módulo nuevo: `kernel/src/jbd2.rs` (core puro, sin alloc)

- Sin `unsafe`, sin alloc, solo `klib::crc::crc32c` (Castagnoli, ya
  verificado en klib contra el C original). `BlockIo` de lectura es
  el de `ext2.rs`; la escritura vive en el trait propio `JournalIo`
  (log por índice de journal + home por nº de bloque del fs) para no
  depender del `BlockIoMut` del rung 02, todavía en su worktree.
- `JournalSuperblock`: parse/validación/serialización + checksum del
  superblock. `parse_header`, `walk_tags` (callback, sin arrays),
  `parse_commit`, `walk_revoke`, verificación de checksums.
- `Journal<I: JournalIo>`: `open` (solo parse+validación; si
  `s_start != 0` exige `recover()` antes de escribir), `recover()`
  (scan+revoke+replay por pasadas, acotadas: 64 transacciones y 128
  revokes por pasada; al final `s_start = 0`, `s_sequence` = siguiente,
  log reiniciado), `begin` / `append` / `revoke` / `commit` /
  `checkpoint` / `abort`. `recover()` verifica todos los checksums
  antes de escribir un solo bloque en home (verify-pass); su
  `RecoveryInfo` devuelve además la hora del último commit
  reaplicado (`last_commit_sec`/`nsec`, como el
  `last_trans_commit_time` de Linux) para distinguir journals
  obsoletos tras un reformateo.
- Escritor: descriptor reservado antes de sus datos; los datos se
  escriben al hacer `append` y el descriptor se vuelca al llenarse
  (32 tags) o en `commit`; el commit lleva checksum y hora; el orden
  en disco es descriptor → datos → (revoke) → commit → superblock
  en `checkpoint`. Un corte antes del commit deja huérfanos que el
  scan ignora (sin descriptor válido no hay replay) y el log se
  reinicia desde ahí. `abort()` rebobina `head` al inicio de la
  transacción. Límite documentado: 32 tags por descriptor en staging
  y 32 revokes por transacción; el journal lleno devuelve `false`
  (sin checkpoint parcial). `commit()` se niega si un `append`
  fallido dejó un descriptor reservado sin tags: confirmarlo
  dejaría un hueco sin escribir entre los datos y el commit y el
  scan perdería la transacción.
- **El superblock se actualiza en cada `commit()`**
  (`s_start`/`s_sequence` a la transacción sin checkpoint más
  antigua): sin esto, un corte tras un commit pero antes del
  checkpoint dejaría `s_start = 0` y la transacción confirmada se
  perdería. El commit solo es durable cuando `commit()` devuelve
  `true` (commit + superblock escritos).
- `MemJournal`: `JournalIo` sobre un `&mut [u8]` plano (journal en
  `[jstart, jstart+jlen)`, home por bloque absoluto). Lo usan los
  tests host y el self-test de arranque.

## Costura con el rung 02 (pendiente de su entrega)

- El adaptador kernel `JournalIo` sobre `ext2w::BlockIoMut` + el mapa
  del inodo 8 (`ext2::block_map`) va en un rung posterior o en la
  integración: este rung entrega el motor JBD2 puro y su recovery,
  no el cableado a `Ext2Fs` ni a syscalls. `Ext2Fs::open` seguirá
  rechazando fs con journal hasta que ese cableado exista; el motor
  se prueba contra imágenes reales por debajo de esa capa.
- `format()`: crea un superblock V2 limpio (para tests y futuro
  mkfs); no borra el resto del log (igual que `lazy_journal_init`:
  el recovery se apoya en secuencia+checksum, no en ceros).

## Verificación (run-622: con `~/linux-ref` v7.4-rc3 y record/diff del run-621)

- `tools/jbd2-hosttest/`: crate host que incluye el `jbd2.rs` real
  (`#[path]`) + `klib/src/crc.rs` + `ext2.rs` con los transportes
  stubbeados (mismo patrón que `ext2w-hosttest`). Unit tests del
  módulo + `tests/oracle.rs`: (1) el superblock del journal real de
  `ext3_test.img` parsea con los valores de `dumpe2fs`; (2) round-trip
  escribir → corte simulado → recuperar (solo lo confirmado, la cola
  rota se descarta, el revoke se honra, el escape se restaura);
  (3) oráculo Linux: imagen `mke2fs -t ext3` (plana y con
  `journal_checksum`), transacciones escritas por este motor,
  `debugfs logdump` las lista y `e2fsck -fy` sale 0 o 1 (1 =
  errores corregidos; también éxito) y `e2fsck -fn` sale 0.
- Self-test de arranque en `main.rs` (imagen sintética en BSS).
- `cargo test -p klib` (regresión), `cargo clippy --target
  x86_64-unknown-uefi`, `cargo fmt --check`, `cargo check -p kernel`
  en ese target. `make run` y el gate rust-anything quedan pendientes
  (RAM y herramienta; ver reporte).

## Fuera de alcance / desviaciones documentadas

- DELETED — RESUELTO run-622 (no es desviación): la run-621 asumía
  que un tag DELETED no consumía bloque de datos. Verificado contra
  `~/linux-ref` v7.4-rc3: `count_tags` y `jbd2_do_replay` en
  `fs/jbd2/recovery.c` avanzan un bloque de datos por CADA tag sin
  mirar el flag, y nada en `fs/jbd2/` pone ni lee
  `JBD2_FLAG_DELETED` (solo el `#define` en `jbd2.h:216`). El motor
  ahora trata cada tag igual (slot = nº de tag, replay incluido) y
  el test `deleted_tag_consumes_data_block_like_linux` lo cubre
  (journal plano + flag parcheado a mano: scan alineado, 2/2
  bloques reaplicados). El escritor sigue sin emitir DELETED.
- Revokes por pasada: la tabla de revokes cubre solo la pasada en
  curso (64 transacciones). Un revoke de una pasada posterior no
  suprime un replay de una pasada anterior; el estado final sigue
  siendo correcto porque el replay es en orden de transacción y un
  bloque revocado y nunca reescrito está libre (su contenido no se
  observa). Linux lo hace en una sola pasada global con tabla hash.
- `ASYNC_COMMIT` se acepta para replay; la garantía de durabilidad
  del commit asíncrono no se implementa (no hay barreras de escritura
  más allá del orden de las llamadas; en disco real el adaptador
  debe hacer flush — ATA ya lo hace por escritura según el rung 02).
- Sin `data=journal` (solo metadatos, como ext3 por defecto), sin
  fast-commit, sin journal externo (`s_journal_dev != 0` se rechaza
  en `open`: solo journal interno por inodo 8).
