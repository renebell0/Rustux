# Rustux — Namespaces / Cgroups / Capabilities: plan

- **Rung owner:** Rol Seguridad / Namespaces
- **Worktree:** `~/workspace/rustux-team/namespaces/` — rama `rung/namespaces`
- **Base:** commit `021d3d5`
- **Tracking issue:** `~/workspace/rustux-team/issues/04-namespaces.md`
- **Estado:** investigación completa a 2026-12-09; primera porción en curso (rung 0)
- **Método del proyecto:** record → port → diff → gate con rust-anything
  (AGENTS.md leído fresco al inicio del rung, como pide el propio archivo).

## Limitaciones del entorno (verificadas, no supuestas)

- **No hay árbol C de referencia:** `~/linux-ref` NO existe en esta máquina.
  No se clona Linux sin avisar al coordinador. Todo lo de este plan se
  verifica desde el código Rustux existente, la documentación y las
  especificaciones (man pages, `user_namespaces(7)` vía web). El diff
  record→port se hace contra comportamiento grabado en un host Linux
  (esta VM corre Linux) y contra la especificación, no contra el árbol C.
- **rust-anything no instalado todavía** (`which rust-anything` vacío a
  2026-12-09 23:05 -03; se instala en otro proceso). El gate con
  rust-anything queda pendiente hasta que esté; el análisis, el port y el
  diff contra host Linux avanzan igual.
- **RAM:** ~836 MB disponibles; `make run` (QEMU `-m 1G`, `-smp 4`) solo
  con >1,5 GB libres. Si la máquina no lo aguanta, la verificación QEMU
  se declara pendiente, no se fuerza.
- **Builds:** `CARGO_BUILD_JOBS=1` y solo con el lock tomado
  (`mkdir ~/workspace/rustux-team/.build-lock`, atómico; liberar con
  `rmdir`). Nada de builds pesados en paralelo con otros agentes.
- **Nada de push directo a main, nada de merges.** Cuando un rung pase el
  gate local, PR de verificación desde el worktree/rama vía fork (el repo
  es de rustuxdev, no nuestro). Fusionar lo decide el mantenedor o Ale.
  Fuera de alcance: gastar plata, tocar credenciales/cuentas.

## 1. Estado actual verificado (base 021d3d5)

Todo lo de esta sección se leyó en `kernel/src/user.rs`,
`kernel/src/syscall.rs` y los tests de `kernel/user/`; nada es de memoria.

### 1.1 Namespaces que existen (5 de 8)

| Tipo | Flag | Estado | Runs | Tests |
|---|---|---|---|---|
| UTS | `CLONE_NEWUTS` 0x04000000 | Real: tabla `UTSTABS` con hostname/domain por slot; `sethostname` con scope | run-95 | `utstest.c` |
| IPC | `CLONE_NEWIPC` 0x08000000 | Real: tabla identidad; SysV IPC + mqueue filtran por slot; purge en teardown | run-96, run-402 | `ipctest.c` |
| MNT | `CLONE_NEWNS` 0x00020000 | Real: `Mount.ns` por entrada; `unshare` copia el árbol (`mnt_copy_tree`); `mnttab_release` purga mounts del ns; `mount`/`umount2`/`statmount`/`listmount`/`open_tree`/`move_mount`/`fspick`/`mount_setattr`/`fsopen`/`fsmount` con scope por ns | run-98, run-512 | `mntnstest.c`, `mnttest.c` (813 líneas) |
| NET | `CLONE_NEWNET` 0x40000000 | Real y con enforcement: loopback por ns, aislamiento de bind, `ENETUNREACH` al cable, `AF_PACKET`/netlink/TUN denegados, unix por ns | run-105/106 | `netnstest.c` (231 líneas) |
| PID | `CLONE_NEWPID` 0x20000000 | Real, **plano (sin anidado)**: vpid allocator por tabla; traducción en el borde (`getpid`/`getppid`/`wait4`/`kill`); `pidcni` (children-target) distinto de `pidni` (membership); `setns` PID solo mueve `pidcni` | run-99–104 | `pidnstest.c`, `pidns2/3/4test.c` |
| USER | `CLONE_NEWUSER` 0x10000000 | **No existe.** `clone` → `ENOSYS` (no está en `KNOWN`); `unshare` → `EINVAL`; `setns` → `EINVAL` | — | — |
| CGROUP | `CLONE_NEWCGROUP` 0x02000000 | **No existe.** Mismo patrón: `ENOSYS`/`EINVAL` | — | — |
| TIME | `CLONE_NEWTIME` 0x00000080 | **No existe.** `unshare` → `EINVAL` (no está en `KNOWN`); `clone` → `ENOSYS` | — | — |

Infraestructura común (runs 371, 402, 511, 512):

- `unshare(272)`, `clone(56)` / `clone3(435)` con los 5 `CLONE_NEW*`
  implementados; gate `CAP_SYS_ADMIN` = `uid == 0`; `CLONE_NEWNS` implica
  `CLONE_FS`; `CLONE_NEWNS|CLONE_FS` en `clone` → `EINVAL`;
  `CLONE_NEWPID` + `CLONE_THREAD|SIGHAND` → `EINVAL`; anidado PID →
  `EINVAL` (lee `pidcni`).
- `setns(308)` nativo + `346` i386: fds `NsFd` (un solo tipo) y `Pidfd`
  (multi-tipo); validación todo-o-nada antes de mover slots; regla
  `pidns_is_ancestor` sobre `pidcni`; regla `mntns_install`
  (grupo de hilos vacío + `fs->users == 1`); Landlock `NAMESPACE_USE`
  primero, luego `uid == 0`.
- `nsfs`: `/proc/<pid>/ns/{uts,ipc,net,mnt,pid}` — 5 tipos, sin
  `user`/`cgroup`/`time`; link `ns:<tipo>:[ino]` con
  `ino = tipo<<32|slot`; `NS_GET_NSTYPE` (0xb701) es el único ioctl
  (`NS_GET_PARENT`/`NS_GET_USERNS`/`NS_GET_OWNER_UID` → `ENOTTY`);
  `listns(470)`.
- Capstone de composición: `containerstest.c` — `unshare` UTS+IPC+MNT+PID
  en un solo llamado, las 4 aislaciones a la vez.

### 1.2 Landlock — completo v1–v12 salvo CAPABILITY (runs 499–510)

- `landlock_create_ruleset(444)` / `add_rule(445)` / `restrict_self(446)`,
  nativo + i386. `VERSION` reporta **12**.
- Derechos FS (v1–v3, v5, v7, v9), NET TCP/UDP por puerto (v4, v10),
  scopes señal + unix abstracto (v6), flags `LOG_*`/`TSYNC`/`NO_NEW_PRIVS`
  (v7/v8/v11), máscaras quiet (v11).
- **v12 `NAMESPACE_USE` (run-510):** regla tipo 3, OR-agregado por
  ruleset, enforcement en `sys_unshare`, `sys_clone_g` (cubre `clone` y
  `clone3`), `open_tree` CLONE y `fsmount`. **Verificado en `lltest.c`**
  (~160 probes, hijos hasta exit 209).
- **v12 `CAPABILITY_USE`: rechazado con `EINVAL` al reclamarlo** — no hay
  modelo `capable()` contra el que hacerlo cumplir. Es el hueco que el
  rung K1 (abajo) cierra.

### 1.3 Capabilities — modelo colapsado (el hueco central)

- `capget(125)`: reporta siempre efectivo/permitido = máscara completa
  bits 0..40 (`{0xffffffff, 0x1ff}`), heredable = 0. Versiones
  `0x19980330`/`0x20071026`/`0x20080522`; versión desconocida → `EINVAL`
  + escribe la versión preferida (como Linux).
- `capset(126)`: acepta **inertemente** — nada puede bajar del set
  completo; `EPERM` si el pid no es el propio.
- **No hay** `cap_effective`/`cap_permitted`/`cap_inheritable`/
  `cap_bounding`/`cap_ambient` por tarea; **no hay** `capable()`;
  **no hay** file capabilities (`security.capability` no aparece en
  todo el árbol); **no hay** `securebits`; **no hay** líneas `Cap*` en
  `/proc/<pid>/status` (verificado: `status` imprime
  `Uid:\t0\t0\t0\t0\tGid:\t0\t0\t0\t0` **hardcodeado**, aunque la
  tarea haya hecho `setuid` — bug de honestidad, lo arregla el rung 0).
- Todo gate de privilegio en el kernel es `uid == 0` (grep: decenas de
  sitios, p. ej. `CAP_SYS_ADMIN`, `CAP_SYS_TIME`, `CAP_DAC_OVERRIDE`,
  `CAP_SYS_NICE`, `CAP_SYSLOG`). `Task` sí tiene `nnp` (no_new_privs),
  triple uid (`uid`/`ruid`/`suid`), triple gid (`egid`/`rgid`/`sgid`) y
  grupos suplementarios (máx. 32, documentado; Linux `NGROUPS_MAX`
  65536).
- `prctl`: `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG`,
  `PR_SET_CHILD_SUBREAPER` existen; `PR_CAPBSET_*` / `PR_CAP_AMBIENT`
  **no** aparecen.

### 1.4 Cgroups — nada

- No hay tabla de cgroups, no hay `cgroupfs`, no hay `/proc/cgroups`,
  no hay `/sys/fs/cgroup`, no hay controladores (cpu/memoria/cpuset/io),
  no hay `cgroup.procs` ni `cgroup.controllers`.
- `clone3` con `cgroup != 0` → `EINVAL` (run-297, con test en
  `cl3test.c`); `CLONE_NEWCGROUP` → `ENOSYS`/`EINVAL`.
- Lo único que existe y roza el tema: `sched_setaffinity` + `Task.cpu_mask`
  (máscara de afinidad por tarea, migración perezosa) y el `smp-balancer`
  de otro rung. Eso es afinidad, no cpuset: no hay pertenencia a grupo
  ni herencia de grupo.
- `docs/kernel-map.md` menciona "memory cgroup" solo como fila del mapa
  de `mm/` (upstream), no como código Rustux.

### 1.5 Monturas: propagación solo almacenada

- `Mount.prop` existe y `mount_setattr`/`open_tree_attr` lo escriben;
  `statmount` lo reporta. **Nada lo lee para propagar**: un mount en un
  ns nunca se propaga a otro (ni shared, ni slave, ni private con
  efecto, ni unbindable). `mount_attr_commit` con `AT_RECURSIVE` camina
  por prefijo de path dentro del ns del llamador.
- `MOUNT_ATTR_IDMAP` (0x100000) → siempre `EINVAL` ("no user namespaces
  exist here") — depende del rung U1.

### 1.6 Divergencias documentadas que hereda este plan

- PID ns plano: sin anidado (slice-1). `setns(pidfd-de-zombie, NEWPID)`
  puede tener éxito donde upstream da `ESRCH` (needs_validation, run-511).
- `fork()`/`clone_vm` derivan `pidni`/`pidcni` del `pidcni` del padre.
- `listns` sin filtro de visibilidad por userns (todos los ns son del
  init); `ns_id = tipo<<32|slot` (consistente internamente, distinto de
  upstream).
- Landlock: reglas `quiet` no persistidas (sin consumidor de auditoría);
  `capset` inerte; `add_rule` lee el attr antes del lookup del fd
  (orden de errno distinto a upstream).
- `unshare(CLONE_NEWPID)` es "pending" (arma el próximo hijo) — la
  divergencia pending-vs-persistente es preexistente (run-510).
- `clone` con `CLONE_NEWUSER|CGROUP|TIME` da `ENOSYS`, no `EINVAL`
  (flag desconocido en `KNOWN`); `unshare` da `EINVAL`. Upstream:
  `clone(CLONE_NEWUSER)` como no-root **tiene éxito** (creación no
  privilegiada) — el comportamiento actual es conservador pero
  incompatible; el rung U1 lo cambia deliberadamente.

## 2. Rungs ordenados

Orden = dependencias primero; cada rung es un PR de verificación
independiente con su propio gate. Nada de un PR gigante con todo.

### Rung 0 — Superficie de identidad en /proc (ESTA SESIÓN)

**Qué:** hacer observable y honesta la identidad que el kernel ya tiene.

- `/proc/<pid>/status`: `Uid:`/`Gid:` reales (`ruid euid suid fsuid`,
  `fsuid = euid` — no existe `setfsuid`; igual `fsgid = egid`) en vez
  del `0 0 0 0` hardcodeado; líneas `Cap*` nuevas reflejando el modelo
  colapsado actual: `CapInh 0`, `CapPrm`/`CapEff`/`CapBnd` máscara
  completa bits 0..40 (`000001ffffffffff`), `CapAmb 0`.
- `/proc/<pid>/uid_map`, `/proc/<pid>/gid_map`: lectura con el mapa
  identidad del init userns, formato upstream `%10u %10u %10u\n`
  → `         0          0 4294967295\n` (verificado en host Linux y en
  `user_namespaces(7)`: "the kernel provides dummy user and group ID
  mapping files for this namespace").
- `/proc/<pid>/setgroups`: lectura `allow\n`.
- Escrituras en los tres archivos → `EPERM` (fail-closed: el mapa
  identidad es fijo; no hay userns donde escribir). Documentado como
  `needs_validation` para el caso raíz-en-init-ns (no testeable desde
  esta VM, que corre dentro de un userns).
- Test `kernel/user/idmaptest.c`: lectura de los tres archivos +
  `status` antes/después de `setuid`/`setgid` en un hijo + matriz
  de errores de escritura; cableado en `USER_ELFS` + `mkinitrd` +
  piso de registros de `lstest.S` (104 → 105).

**Por qué primero:** es la interfaz exacta que el rung U1 hará
escribible; fija el formato y el test antes de que exista estado
mutable. Arregla además un bug de honestidad real (`status` mintiendo
el uid). Cero estado nuevo del kernel, cero cambio de semántica de
privilegios: el riesgo es solo de formato de texto.

**Criterio de aceptación:** `idmaptest` 0 fallos; `make run` exit 33;
frames sin leak; `cargo clippy --target x86_64-unknown-uefi` limpio en
lo tocado; auditoría scoped (el diff es solo generación de texto proc
+ un test C).

### Rung U1 — User namespace, núcleo

**Qué:** `UserTab` con la misma disciplina users-counted que
`UTSTABS`/`IPCTABS`/`NETTABS`/`MNTTABS`/`PIDTABS` (slot 0 = init,
pinneado); `CLONE_NEWUSER` en `clone`/`clone3`/`unshare`/`setns`
(creación **no privilegiada**, como upstream); `uid_map`/`gid_map`
escribibles **una sola vez** con las reglas de validez de
`user_namespaces(7)` (3 campos, último > 0, líneas con `\n`;
unprivilegiado solo puede mapear su propio euid; con `CAP_SETUID` en el
padre, rangos arbitrarios dentro del mapa del padre); `setgroups`
`deny` antes de escribir `gid_map` (o `EPERM` al escribir `gid_map`
con `setgroups == allow`); overflow uid/gid 65534 para ids sin mapa;
`/proc/<pid>/ns/user` + `NS_GET_USERNS`/`NS_GET_OWNER_UID`;
`NS_GET_PARENT` para userns; `listns` con el tipo USER
(`1<<25` en la máscara `ns_type`); `capget`/`capset` y `status Cap*`
leídos contra el mapa del userns del llamador.

**Depende de:** rung 0 (formato + tests de lectura).
**Riesgos:** es el rung que cambia el modelo de seguridad: un uid 0
dentro de un userns NO es root fuera; cada `uid == 0` del kernel debe
revisarse para decidir si es "root en init" o "capable en el userns
del objeto". La auditoría debe listar cada sitio tocado. Reglas duras:
nunca mapear un rango que el padre no tenga mapeado; `setgroups` deny
es obligatorio antes de `gid_map` (CVE-2014-8989 es de este family);
un mapa vacío = todo overflow, nunca acceso.
**Aceptación:** test C con `unshare(CLONE_NEWUSER)` no-root,
mapeo root→sí-mismo, hijo con euid 0-dentro / no-root-fuera
(`open` de un archivo 0600 de otro uid → `EACCES`), doble escritura
→ `EPERM`, `gid_map` sin `deny` → `EPERM`, `ns/user` + ioctls,
`make run` exit 33, frames iguales, clippy, auditoría + sweep CVE
(`user namespace` / `uid_map` / `overflow uid`).

### Rung U2 — Userns + monturas con idmap

**Qué:** `MOUNT_ATTR_IDMAP` deja de ser `EINVAL`: `mount_setattr` /
`open_tree_attr` aceptan un fd de userns y guardan el idmap en el
`Mount`; `stat`/`chown` dentro de un mount idmapeado traducen
uid/gid por el mapa; `open_tree` CLONE con idmap; `setns` a un userns
con las reglas de ancestro (`pidns_is_ancestor` análoga: solo el
propio o descendiente, y solo con `CAP_SYS_ADMIN` en el padre).
**Depende de:** U1. **Riesgo:** traducción de ids en paths de
`dac_check`/ACLs — la traducción debe ocurrir en el borde, nunca
mutar el uid almacenado.

### Rung U3 — Userns + creación no privilegiada de namespaces

**Qué:** con un userns propio, `unshare(CLONE_NEWPID|NEWNS|NEWNET|
NEWUTS|NEWIPC)` y `mount()` dejan de exigir `uid == 0` global y
pasan a exigir `CAP_SYS_ADMIN` **en el userns del llamador**; el
gate `uid != 0 → EPERM` de `sys_unshare`/`sys_clone_g` se convierte
en `capable(CAP_SYS_ADMIN, userns)`. El capstone: contenedor rootless
(`unshare --user --map-root-user` + resto) en un test C.
**Depende de:** U1 + K1 (el `capable()` real). **Riesgo:** es el cambio
de privilegios más amplio del plan; cada sitio `uid == 0` tocado
necesita su prueba negativa (no-root sin userns sigue `EPERM`).

### Rung K1 — Modelo real de capabilities

**Qué:** `Task` gana `cap_effective`, `cap_permitted`,
`cap_inheritable`, `cap_bounding`, `cap_ambient` (u64, bits 0..40);
`capable(cap)` = bit en effective **del userns del objeto** (por
ahora init); `capset` real (bajar sets, con las reglas de
`capsh`/`prctl`: no subir permitted sin inheritable/bounding,
`EPERM` en pid ajeno, `EPERM` al intentar subir effective fuera de
permitted); `execve` recalcula por `pP' = (X & cap_bset) | (pI & pP)`
+ file caps si el binario tiene `security.capability` (nuevo xattr,
lectura en el path de exec); `PR_CAPBSET_READ/DROP`,
`PR_CAP_AMBIENT{,_RAISE,_LOWER,_CLEAR_ALL}`, `PR_SET_SECUREBITS`;
`capget`/`status Cap*` leen los sets reales; `no_new_privs` limpia
file caps en exec (como upstream).
**Depende de:** nada (puede ir en paralelo a U1), pero U3 y L1 lo
necesitan. **Riesgo:** es el rung con más superficie de regresión:
cada `uid == 0` que se convierta a `capable()` debe mantener el
comportamiento para root y no abrir nada para no-root. Hacerlo en
dos pasos: K1 añade el modelo sin tocar los gates; K2 migra los gates
uno por uno con test por gate.
**Aceptación:** test C de `capset` (bajar `CAP_SYS_ADMIN` y verificar
que `mount` pasa a `EPERM`), `capget` post-`capset`, bounding set,
ambient + `execve`, `make run` exit 33, frames, clippy, auditoría +
sweep CVE (`capability` / `capset` / `securebits` / `ambient`).

### Rung K2 — Migración de gates `uid == 0` → `capable()`

**Qué:** migrar los gates de privilegio por familia, con test negativo
por familia: `CAP_SYS_ADMIN` (mount, setns, unshare, keyctl, bpf…),
`CAP_SYS_TIME` (reloj), `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`
(`dac_check`, `open_by_handle_at`), `CAP_SYS_NICE`, `CAP_SYSLOG`,
`CAP_SYS_CHROOT`, `CAP_SETUID`/`CAP_SETGID`, `CAP_FOWNER`,
`CAP_CHOWN`, `CAP_NET_ADMIN`, `CAP_SYS_BOOT`, `CAP_SYS_PACCT`,
`CAP_MKNOD`. Cada familia: un commit, su test, su fila en
`docs/cve-matrix.md`.
**Depende de:** K1. **Riesgo:** olvidar un sitio = privilegio residual
por uid; sobre-migrar un sitio = regresión de root. La auditoría
lleva la lista completa de sitios `uid == 0` (grep) con marca
migrado/no-aplica.

### Rung C1 — Cgroup namespace

**Qué:** `CgTab` identidad (misma disciplina que los demás);
`CLONE_NEWCGROUP` en `clone`/`clone3`/`unshare`/`setns`;
`/proc/<pid>/ns/cgroup` + `NS_GET_NSTYPE`; `listns` tipo CGROUP;
`/proc/<pid>/cgroup` con la línea `0::/` (init) — el archivo ya
existe en upstream para todo proceso, hoy ausente en Rustux.
**Depende de:** nada. **Riesgo:** bajo; es identidad pura, como el
NET ns antes de su enforcement.

### Rung C2 — cgroupfs v2, esqueleto

**Qué:** `cgroupfs` como fs sintético montable en `/sys/fs/cgroup`
(`mount -t cgroup2`); jerarquía de nodos `Cgroup` (padre/hijos,
refcount, `cgroup.procs` con migración de tareas entre grupos);
archivos de control: `cgroup.controllers`, `cgroup.subtree_control`
(enable/disable con la regla "no procesos en el hijo al habilitar"),
`cgroup.procs` (escritura mueve la tarea; `0` = self),
`cgroup.events`, `cgroup.stat` básico; `/proc/<pid>/cgroup` con la
ruta real del grupo; `cgroup` de un proceso muere con su último
miembro; `mkdir`/`rmdir` crean/borran grupos (rmdir con procesos →
`EBUSY`).
**Depende de:** C1 (el ns da el root de la jerarquía visible).
**Riesgo:** medio: la migración de tareas toca el scheduler
(`cpu_mask` vive en `Task`; el grupo debe ser consultado al
migrar). La jerarquía es estado nuevo con refcounts — la auditoría
revisa cada free por doble-free / use-after-free.

### Rung C3 — Controladores cpu y memoria

**Qué:** `cpu.max` (`$MAX $PERIOD`, throttle por cgroup en el
scheduler), `cpuset.cpus` (restringe `Task.cpu_mask` a la
intersección grupo∧tarea), `memory.max` + `memory.current`
(contabilidad por grupo en el buddy allocator: cada `alloc_frames`
carga al grupo del llamador; superar `max` → `ENOMEM` en el
llamador, no pánico global). `memory.events` con `max` counter.
**Depende de:** C2. **Riesgo:** alto: el throttle y el accounting
tocan paths calientes (scheduler, allocator). Empezar con
accounting solo-lectura (`memory.current` sin enforcement) y
activar el límite en un segundo paso con test de estrés.

### Rung C4 — cgroup v1 (solo si Ale lo pide)

**Qué:** `mount -t cgroup` con subsistemas (`cpu`, `memory`,
`cpuset`, `devices`…), `tasks`/`cgroup.procs` v1, jerarquías
múltiples. **Nota:** upstream lo mantiene por compatibilidad pero
todo lo nuevo es v2; este rung es opcional y va el último, o no va.
Decisión pendiente de Ale/coordinador.

### Rung T1 — Time namespace

**Qué:** `TimeTab` con offsets `CLOCK_MONOTONIC` y `CLOCK_BOOTTIME`
(ns); `CLONE_NEWTIME` en `clone`/`unshare`/`setns`;
`/proc/<pid>/timens_offsets` (lectura/escritura con las reglas
upstream: solo `CLOCK_MONOTONIC`/`CLOCK_BOOTTIME`, solo antes de
que el primer hijo entre, solo con `CAP_SYS_TIME` en el userns
padre); `clock_gettime`/`timerfd`/timeouts leen el reloj con el
offset del ns del llamador; `/proc/<pid>/ns/time`.
**Depende de:** U1 (la creación exige userns) + K1 (gate
`CAP_SYS_TIME`). **Riesgo:** medio: los deadlines absolutos
(`wait_deadline`, `abstime_deadline`) deben interpretarse en el
reloj del ns; un offset mal aplicado rompe `nanosleep`/`poll`
en todo el sistema. Test de `clock_gettime` con offset ±1h y de
`timerfd` relativo/absoluto.

### Rung M1 — Propagación de monturas

**Qué:** grupos de propagación: `MS_SHARED`/`MS_SLAVE`/
`MS_PRIVATE`/`MS_UNBINDABLE` reales; `mount --make-shared` propaga
monturas nuevas al grupo; `umount` en shared propaga el desmontaje;
`MS_REC` recursivo; `pivot_root`/`chroot` no rompen el grupo;
`mount_setattr` con `AT_RECURSIVE` respeta el grupo.
**Depende de:** nada (es ortogonal), pero conviene después de U2
(idmap + propagación interactúan en `open_tree` CLONE).
**Riesgo:** medio-alto: la propagación es recursión sobre el árbol
de mounts con refcounts; el `mnt_copy_tree` de `unshare` debe
copiar el grupo, no solo el árbol. La auditoría revisa ciclos
(grupos que se propagan a sí mismos) y el `mnttab_release` con
grupos compartidos entre namespaces.

### Rung M2 — PID namespaces anidados

**Qué:** quitar la limitación flat-only: `PidTab` con padre, niveles
(`level`), `vpid` por nivel; `unshare(CLONE_NEWPID)` dentro de un ns
no-root; `setns` con la regla de ancestro completa (no solo
"propio o root"); `/proc` dentro de un ns anidado muestra solo su
subárbol; reaping del init del ns (cuando muere el init, mueren
todos — `SIGKILL` al grupo).
**Depende de:** nada, pero es el rung más delicado del árbol PID.
**Riesgo:** alto: la traducción de pid es por nivel y el `kill`/`wait4`
deben resolver en el nivel correcto; un error aquí es escape de
contención. Hacerlo después de U3 (el anidado se prueba dentro de
un contenedor rootless).

### Rung L1 — Landlock `CAPABILITY_USE`

**Qué:** levantar el `EINVAL` del run-510: regla tipo 3 con
`permissions == CAPABILITY_USE`; `ll_cap_allow(t, cap)` consultado
en cada sitio que migre a `capable()` (K2); `restrict_self` con un
ruleset que maneja `CAPABILITY_USE` recorta el bounding set efectivo
del dominio.
**Depende de:** K1 + K2. **Riesgo:** bajo-medio: es enforcement sobre
un modelo que ya existe; el riesgo es de omisión (un sitio sin gate),
no de estado nuevo.

### Rung X — Capstone: contenedor rootless end-to-end

**Qué:** un solo test C que hace lo que hace `unshare --user --map-root-user
--mount-proc --pid --fork` + red + cgroup: userns propio, pid ns,
mount ns (con `proc` propio), uts, ipc, net (loopback propio),
cgroup ns + grupo propio con `cpu.max`, y dentro corre un hijo que
verifica: es uid 0 dentro / no-root fuera, no ve procesos de fuera,
no ve mounts de fuera, su red es solo loopback, su `cpu.max` limita.
**Depende de:** U1+U2+U3, C1+C2+C3, K1+K2, T1 opcional. Es el cierre
del rung, no un inicio.

## 3. Grafo de dependencias

```
rung 0 (proc identidad) ──> U1 (userns núcleo) ──> U2 (idmap) ──> U3 (rootless ns)
                                  │                                  │
                                  └────────> T1 (time ns) <──────────┘
                                             (necesita K1 para CAP_SYS_TIME)
K1 (modelo caps) ──> K2 (migración de gates) ──> L1 (Landlock CAPABILITY_USE)
   │                    │
   └──────> U3 ─────────┘
C1 (cgroup ns) ──> C2 (cgroupfs v2) ──> C3 (cpu/mem) ──> X (capstone)
M1 (propagación) ──> U2 (interacción open_tree CLONE)
M2 (pid anidado) ──> X
X necesita: U1+U2+U3, C1+C2+C3, K1+K2
```

## 4. Riesgos transversales (aplican a todos los rungs)

1. **Confundir "uid 0 dentro" con "root fuera".** Es el riesgo #1 de
   todo el plan. Cada rung que toque privilegios lleva una lista
   explícita de los sitios `uid == 0` revisados y su veredicto.
2. **Refcounts de tablas con slots u8.** Todas las tablas de namespaces
   usan `users: u8` y `MAX_TASKS` slots; un `share` sin `release` o un
   `release` doble recicla un slot vivo (el run-511 ya cazó 5 bugs de
   esta clase). Cada rung nuevo con tabla replica el patrón y su
   auditoría incluye un test de estrés de alloc/release.
3. **TOCTOU entre snapshot y pin** (run-511 N2, documentado): sin
   `task_lock`/RCU, el `setns` por pidfd puede ver slots que cambian.
   Es un riesgo semántico, no de OOB; se documenta, no se finge
   resuelto.
4. **Límites de la VM:** `MAX_TASKS` (224), `MAX_MOUNTS`, `MAX_FDS`
   (16), grupos suplementarios (32) — cada rung nuevo con tabla
   acotada documenta su techo y su `ENOMEM`/`ENOSPC` cuando se llena,
   nunca un pánico.
5. **Divergencias fail-closed:** cuando upstream permite algo que
   Rustux no puede modelar todavía, la respuesta es `EPERM`/`EINVAL`
   documentada, nunca un éxito silencioso que finja la semántica.
6. **El método record→port→diff→gate exige un C de referencia.**
   Sin `~/linux-ref`, el "record" es comportamiento grabado en host
   Linux + especificación. Si el coordinador restaura `~/linux-ref`,
   los rungs U1/C2/K1 son los primeros candidatos a port con
   rust-anything de verdad (son los que tienen un C canónico claro:
   `kernel/user_namespace.c`, `kernel/cgroup/cgroup.c`,
   `kernel/capability.c`).

## 5. Qué NO entra en este plan

- `io_uring`, USB, GPU, swap (otros rungs / oleada 2).
- Seccomp v2 / eBPF (fuera de alcance; seccomp ya existe).
- SELinux/AppArmor (no hay LSM genérico; Landlock es el LSM).
- cgroup v1 salvo decisión explícita (rung C4 opcional).
- `userfaultfd`/`perf` ya existen; no se tocan.

## 6. Verificación por rung (checklist común)

- [ ] Test C compilado como prueba (`kernel/user/<nombre>.c`,
      convención `check()`, exit = fallos) + cableado (`USER_ELFS`,
      línea `mkinitrd`, piso de `lstest.S`).
- [ ] `cargo test -p klib` en verde (si el rung toca `klib`).
- [ ] `cargo clippy --target x86_64-unknown-uefi` limpio en lo tocado.
- [ ] `make run`: exit 33, suite en verde, `frames X -> X` sin leak.
- [ ] Auditoría scoped del diff + sweep `cve-now` de las clases del
      rung; fila en `docs/cve-matrix.md` + sección en `HANDOVER.md`
      (formato establecido) + `python3 tools/cve-ledger.py`.
- [ ] README actualizado (feature + milestone) cuando el rung lo
      amerite.
- [ ] Commit impl y docs por separado, en la rama del rung.
- [ ] PR de verificación vía fork; nada fusionado desde acá.
