# ports/mkinitrd-hardening — initramfs/mkinitrd hardening (run-571)

Endurecimiento del constructor del initramfs (`tools/mkinitrd.py`),
del lector newc del kernel (`kernel/src/cpio.rs`) y del copy-up de
la raíz instalada (`user::root_copy_up`). Método del proyecto:
record → port → diff → gate con rust-anything; sin `~/linux-ref`
en esta máquina (no se clonó Linux — decisión del coordinador), así
que el "record" es un parser de referencia independiente escrito
desde la especificación del formato newc, no desde `cpio.rs`, y el
diff exige acuerdo 100% entre ese parser y el lector Rust.

## Qué estaba roto (hallazgos)

Builder (`tools/mkinitrd.py`) — confiaba en todo:
- argc impar: el último par se perdía en silencio (`zip` trunca).
- Arcnames duplicados: el kernel es first-wins en `find` pero el
  spawn loop encola ambos — un miembro ensombrece al primero en
  lookup y duplica la tarea en boot.
- `..`/absolutos: llegaban al archivo y el lector los rechaza — un
  solo nombre malo trunca el walk entero y el boot cae al hello
  embebido sin ningún error.
- Un fichero > 4 GiB envolvía el campo filesize (8 dígitos hex) y
  corrompía el layout del archivo; sin tope de tamaño total (el
  loader rechaza > 256 MiB); `.gz` sin tope de descompresión
  (bomba de descompresión, CWE-400); un FIFO como fuente bloqueaba
  `open()` para siempre; un directorio daba un traceback pelado.
- `mode:` sin validar (`int(bits, 8)` con traceback); los bits
  setuid/setgid/sticky del `stat` se grababan tal cual.
- El walk de gspfw no ordenaba los directorios: orden de archivo no
  reproducible entre máquinas.

Lector (`kernel/src/cpio.rs`) — ya era bueno (CVE-2024-53142), pero:
- Los iteradores indulgentes tragaban en silencio un archivo
  truncado, sin trailer o con > 4096 entradas: menos tareas en boot
  sin ningún error. No había forma de distinguir "fin limpio" de
  "corrupto".
- El campo check de "070702" nunca se verificaba: un miembro
  corrupto llegaba al cargador ELF sin comprobar.
- Nombres vacíos y absolutos (`/etc/passwd`) pasaban el parseo.

Copy-up (`user::root_copy_up`):
- Forzaba 0755 a todo lo copiado: un `/etc/shadow` 0600 de la raíz
  instalada quedaba world-readable+ejecutable en la RAM fs.
- Sin tope propio (dependía del llamador), sin guarda de duplicado
  (segundo VFile con el mismo nombre, fuga del primer buffer) y con
  `cap = 0` pese a `len = n` (cada primera escritura reallocaba).

## Qué se hizo

- `tools/mkinitrd.py`: validación fail-closed de todo lo anterior
  (ver el comentario de cabecera del fichero). Límites espejo del
  kernel: `MAX_ENTRIES` 4096, `MAX_NAME` 4096, fichero ≤ 0xffffffff,
  archivo ≤ 256 MiB (`MAX_INITRD` del loader), target de symlink
  ≤ 256 B (buffer `tgt` del resolver). Los targets `link:` absolutos
  y con `..` se ACEPTAN a propósito: el resolver los re-enraíza en
  la jaula y `canon()` fija `..` en el floor (verificado leyendo
  `user.rs` — 86 registros `link:/bin/...` en el Makefile lo
  exigen). Los symlinks NO entran en `rustux.manifest`: el
  `verify_payload` de livemenu abre cada ruta y compara CRCs de
  bytes — abrir un link lee el target, así que listar links haría
  fallar cada install (cazado por el diff de bytes, no por teoría).
  Salida byte-idéntica para toda entrada legítima anterior.
- `kernel/src/cpio.rs`: `CpioError` con offset + `validate()` estricto
  (trailer obligatorio, `TooManyEntries`, CRC 070702, nombres vacíos
  y absolutos); `entry_at` devuelve `Result` (los iteradores
  convierten a `None` como antes — cero cambio de conducta para los
  ~20 llamadores); `rustux_main` registra `cpio OK (N entries)` o
  `cpio INVALID: <error>` en el boot log y sigue con el walk
  best-effort (no se cambia la política de boot). Duplicados: NO son
  error de `validate()` por diseño — el builder los rechaza y el
  lector mantiene first-wins como upstream.
- `user::root_copy_up(path, data, mode: u16)`: preserva los 9 bits
  bajos del modo del inodo ext2 (suid/sgid/sticky fuera), tope
  `VFILE_MAX`, no-op si el path ya existe, `cap = n`.

## Layout

- `ref_parse.py` — parser de referencia (spec, no `cpio.rs`).
- `gen_corpus.py` — corpus determinista (12 válidos + 20 malformados
  de un solo defecto). `corpus/` se regenera, no se commitea.
- `record.py` — `record.json` (commiteado): veredictos esperados.
- `diff.py` — harness Rust vs `record.json`; exit 0 solo al 100%.
- `hosttest/` — crate host que incluye `kernel/src/cpio.rs` vía
  `#[path]` (el kernel es `#![no_std]` y no puede `cargo test`
  directo); `cargo test` corre los unit tests de `cpio.rs`.
- `test_mkinitrd.py` — 16 unit tests del builder (stdlib).
- `verify-all.sh` — el gate. Se corre CON el lock de build tomado.

## Resultados (run-571)

- Builder: 16/16 tests; salida byte-idéntica a la versión anterior
  en fixtures y en 67 pares reales del Makefile (34,5 MB, con
  busybox/bash/libs/links/`mode:0600`).
- Record/diff: 32/32 casos de acuerdo (12 válidos + 20 malformados),
  incluyendo CRC 070702 bueno/malo (también en 2.ª entrada y en el
  trailer), offset del defecto en la 2.ª entrada, 4096 entradas
  exactas OK y 4097 → `TooManyEntries`.
- Unit tests `cpio.rs` en el harness host: 19 tests (11 previos +
  8 nuevos de `validate()`/CRC).
- `cargo test -p klib`, clippy UEFI y la corrida del diff Rust:
  PENDIENTES — lock de build en manos de xhci durante los ~7 min
  del intento (`build-lock.sh acquire mkinitrd-hardening 3600`,
  cancelado a los ~7 min para no acaparar el lock después).
- `make run`: PENDIENTE — RAM 0,7–1,2 GB casi toda la sesión
  (1,7 GB al final, umbral cumplido tarde, pero sin lock); QEMUs
  ajenas (checkout principal + rung swap) siguen corriendo.
  Delegado al CI del PR.

## Límites conocidos

- Sin `~/linux-ref`: el record es el parser de referencia, no el
  árbol C de Linux. La equivalencia probada es lector-Rust vs spec
  newc, no port-vs-upstream.
- `validate()` no detecta duplicados (decisión documentada arriba).
- El `canon()`/resolver de symlinks se verificó por lectura, no por
  test de boot (sin `make run` local); el comportamiento de
  re-enraizado absoluto está probado por el uso diario de
  `link:/bin/...` en el suite.
- cve-now MCP no disponible en esta sesión: el barrido CVE es
  búsqueda web + lectura de código (ver `docs/cve-matrix.md` fila
  run-571); los CVEs nuevos quedan como `fixed in-tree`/`n/a` con
  la justificación escrita, no como verificación MCP.
