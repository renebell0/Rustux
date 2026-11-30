# Rustux

<p align="center">
  <a href="https://youtu.be/2G_8bwKKcFk">
    <img src="https://img.youtube.com/vi/2G_8bwKKcFk/maxresdefault.jpg" width="880"
      alt="Rustux in 52 seconds — watch on YouTube">
  </a>
</p>

*▶ [Watch Rustux in 52 seconds](https://youtu.be/2G_8bwKKcFk): OVMF
boot footage, the record→port→diff→gate method, real
bash/BusyBox/apt, the self-installing ext2 disk with
`apt install -y nginx` at exit 0, DOOM on `/dev/fb0`, the native NT
`.exe` personality, the Nov 26 driver + IPC shelf, and IPv8 on the
wire.*

An incremental reimplementation of the Linux kernel in Rust, verified against
the original C kernel's recorded behavior — the first kernel to speak
IPv8 on the wire, and already running native Windows `.exe` binaries
alongside Linux ELF with no Wine in sight.

The C kernel source is the reference and stays untouched in a separate tree
(`$LINUX_REF`, default `~/linux-ref`). Each unit is ported one at a time with
[rust-anything](https://github.com/erkamyaman/rust-anything): the original's
behavior is recorded to `cases.jsonl`, the Rust port must match every recorded
case (`diff`) and pass `gate` before it is adopted.

<p align="center">
  <img src="docs/assets/rustux-boot.gif" alt="Rustux booting under OVMF/QEMU — GOP framebuffer console: memory map, APIC, PCI, e1000 DHCP, then the 61-task userspace suite including a real static BusyBox, GNU bash, and native PE .exe tasks">
</p>

*Booting under OVMF/QEMU: memory map, APIC and PCI bring-up, the e1000
driver doing ARP/IPv4 ping/DHCP over slirp, then the 61-task userspace
test suite — including real BusyBox applets, dash, dynamically
linked GNU bash 5.2, and the NT-personality `.exe` fixtures — on the
GOP framebuffer console (recorded headless via QMP screendump).*

<p align="center">
  <img src="docs/assets/rustux-bash.gif" alt="Interactive GNU bash 5.2 running on Rustux — login prompt, commands typed on the serial console, job control">
</p>

*A scripted session driving real GNU bash 5.2 (`make run-demo`):
every output byte is produced by actual bash under real fork/exec,
dynamic ld.so, pipes and job control (`jobs`, `kill %1`) — live
interactive input over the 16550 UART is `make run-bash` (headless
QEMU cannot feed serial input while a capture channel is attached,
so the session is scripted guest-side).*

<p align="center">
  <img src="docs/assets/rustux-doom-attract.gif" alt="DOOM running on Rustux — the original id engine driving the GOP framebuffer through /dev/fb0">
</p>

*Yes, it runs DOOM.* The original id Software engine (the GPL'd
doomgeneric tree) built static-pie against the new `/dev/fb0` fbdev
device — Linux fb major 29 with real `FBIOGET_VSCREENINFO`/
`FBIOGET_FSCREENINFO` ioctls and positional `write()` frames — plus
the original `DOOM.WAD` game data. The attract demo plays E1M1
full-screen on the GOP framebuffer (`make run-doom`; drop your own
WAD at `kernel/user/doom.wad`).

## A world's first

Rustux carries the first known working implementation of
[draft-thain-ipv8](https://datatracker.ietf.org/doc/draft-thain-ipv8/):
the version-8 header, 32-bit Route Number + 32-bit local addressing,
and native EtherType `0x8080` — proven live between two Rustux
QEMU guests on a socket link:

```
B: ipv8: echo req from rn0x1 10.0.0.1 seq=1 -> replied
A: ipv8: echo reply rn0x2 10.0.0.2 seq=1 (71B native 0x8080)
```

Honest scope: IPv8 is an individual IETF Internet-Draft, not a
standard; its companion protocols (ARP8, ICMPv8, DHCP8, routing)
were never submitted, so Rustux implements only what the draft
actually specifies, plus clearly-labeled first-implementation
choices. IPv8 is an experimental differentiator — IPv6 remains on
the roadmap for real-world compatibility.

## Where the kernel is today

A `#![no_std]` UEFI kernel that boots under OVMF with its own GDT/IDT,
identity-mapped page tables, buddy allocator and slab heap, ACPI/LAPIC/
I/O-APIC interrupt routing, printk ring buffer, PCI enumeration, and an
e1000e NIC driver with real TX/RX DMA rings, MSI-X interrupt delivery,
ARP, IPv4, ICMP echo, and UDP/TCP over e1000 and loopback — plus the
IPv8 path above.

On top of that sits a growing Linux-ABI userspace: ring-3 tasks running
ELFs from a cpio initrd — static-PIE binaries and dynamically linked
ones via `PT_INTERP`/ld.so — a ~150-call syscall surface (plus a
parallel ia32 `int 0x80` table running real 32-bit ELF32 binaries on
low-4GiB compat address spaces) covering
`fork`/`execve`/`waitpid`, real signals with a sigreturn restorer
trampoline — including queued signals (`sigqueue`/`sigqueueinfo`,
`SA_SIGINFO` siginfo_t with real `si_code`/`si_pid`/`si_value`),
`brk`/anonymous and file-backed `mmap`/`munmap`/`mprotect`,
a hierarchical VFS with real symlinks (`symlink`/`symlinkat`,
`readlink`, `lstat` `S_IFLNK`, relative/absolute targets,
ELOOP-bounded resolution) and a generated `/proc` (per-pid
`stat`/`status`/`comm`/`cmdline`/`statm`/`fd`/`fdinfo`, the
`exe`/`cwd`/`root`/`self` links, real utime/stime accounting,
`uptime`/`meminfo`/`loadavg`/`stat`/`cpuinfo`/`mounts`),
pipes, sockets (`socket`/`bind`/
`listen`/`accept`/`connect`, `poll`/`ppoll`/`pselect6`, `epoll`,
`eventfd`, `timerfd`, `signalfd`, `inotify`, `getsockname`/
`getpeername`, `sendfile`), real `statfs`/`fstatfs` capacity
(`df` prints the frame allocator's numbers), a real `/dev` with character
devices (`mknod`, `/dev/null`/`zero`/`full`/`{,u}random`/`tty`/
`console`, `st_rdev`, `DT_CHR`), file metadata
(`chmod`/`chown`/`lchown`/`utimensat`, umask-applied modes,
real atime/mtime/ctime — `ls -l` shows it), `rseq`, a keyboard- and
UART-driven terminal
with a canonical/raw line discipline and full termios, real process
groups, sessions and a controlling tty (`/dev/tty`, `tcsetpgrp`,
SIGTTIN, SIGTTOU with TOSTOP — the whole job-control model), `clone`
flags up to full pthread-style thread groups (`CLONE_VM|FS|FILES|
SIGHAND|THREAD`, `SETTLS`, futex wait/wake, `CHILD_CLEARTID`), and real
`vfork` semantics — a shared-mm child running on the parent's stack
while the parent sleeps, Unix98 PTYs
(`posix_openpt`/`TIOCGPTN`/`TIOCGPTPEER`/`unlockpt`, pts indexes,
hangup semantics), real shared memory (`MAP_SHARED|MAP_ANONYMOUS`
refcounted segments — fork aliases the same frames, private
mappings stay private — plus `memfd_create` with `F_SEAL_*`,
SysV SHM/MSG/SEM), the modern mm shelf
(`mremap`, `madvise`, `mincore`, `mlock*`/`munlock*`,
`process_madvise`, `mseal`, `cachestat`, `memfd_secret`), the
xattr family (`*xattr` + `*xattrat`), the modern syscall shelf
(`clone3`, `close_range`, `epoll_pwait2`, `openat2` with
RESOLVE_*, `process_mrelease`, `pidfd_*`, `futex_waitv`,
`fchmodat2`, `select`, `sched_setattr`/`getattr`, `msync`,
`process_vm_readv`/`writev`, `copy_file_range`, `splice`/`tee`/
`vmsplice`, `fallocate`, `preadv`/`pwritev`, `sigaltstack`,
`execveat` + real credential handover, POSIX per-process
timers, `waitid`), and socket families beyond TCP — `AF_UNIX`
stream/dgram/`socketpair` with `SCM_RIGHTS` fd-passing,
`SOCK_SEQPACKET`, `AF_PACKET`, `AF_NETLINK` route dumps,
`/dev/net/tun`, `recvmmsg`.
The block stack runs from polled ATA PIO through AHCI/SATA,
virtio-blk and NVMe (admin + I/O queues, write path, MSI-X,
multi-namespace, TRIM/discard + flush) behind real
`/dev/sdN`/`vdN`/`nvmeXnYpN` nodes, with a GPT partition scan,
partition minors, SG_IO + virtio-scsi passthrough, `/dev/loopN`
and the CDROM ioctl family; the rest of the virtio fleet is
there too (net datapath with IRQ-driven RX + control queue,
input → evdev, console `/dev/hvc0`, balloon, rng, the modern
non-transitional transport). ext2/ext3/ext4 readers feed a real
`mount()` and partition views, and a GOP framebuffer
xterm-subset console hosts ncurses.
The suite boots a real static **BusyBox** (x86-64 *and* i386),
real Debian **dash**, and dynamically linked **GNU bash 5.2** —
110 tasks, all passing; `make run-bash` boots an
interactive `-bash` login shell on the serial console.
Beyond the suite, `make run-apt` proves real Debian package
management end to end — `apt-get update`/`apt install` fetch from
deb.debian.org over slirp and dpkg unpacks/configures the package
under a kernel pty — and `make run-iso` builds a bootable
**live/install ISO**: El Torito media that offers a live bash
session or an install to disk, ejects itself, and reboots into
the installed system. The install writes a real MBR partition
table and an ext2 root (the kernel mounts it, pivots in, and pid
1 runs from the installed tree behind `login:` SHA-512-crypt
auth) — and on that installed system `apt install -y nginx`
runs the full Debian dependency chain, maintainer scripts and
all, to exit 0: **nginx 1.22.1, installed by real dpkg**.

And the kernel is **dual-personality**: next to the Linux ABI sits a
native NT personality — real PE32+ `.exe` binaries running on a
kernel-owned Windows syscall table, with no Wine-style userspace shim
(its own section below).

Every rung is also security-reviewed: a scoped audit of the diff plus a
check of that subsystem's published kernel CVEs — each gets a written
verdict in [docs/cve-matrix.md](docs/cve-matrix.md) (structurally
absent, explicitly mitigated, or a documented divergence), gathered
into a flat ledger of 496 unique CVEs so far.

**The pace, and what is still missing.** ~600 commits and 341 audited
rungs landed in ten days — the git log is the honest measure of that.
Still absent, deliberately: `AF_INET6` sockets (the NIC drivers carry
an IPv6 link-local + NDP selftest, but the socket family isn't wired —
an nginx `listen [::]` is a real `EAFNOSUPPORT`), SMP (single CPU —
LAPIC timer, no INIT-SIPI AP bring-up), in-kernel filesystem writes
(ext2/ext3/ext4 are read paths; installs write disk from a userspace
mke2, and the installed root rehydrates into a RAM overlay — nothing
writes back yet), mount/user namespaces, cgroups, capabilities,
io_uring, USB, a GPU stack beyond the GOP framebuffer, and swap. Those
are structural rungs, not syscalls — they are where the work goes next.

## A second personality: native Windows `.exe`, no Wine

Wine exists because the kernel underneath it can't speak NT — so an
entire reimplementation of the Win32 stack has to live in userspace.
Rustux speaks NT itself. A PE32+ `.exe` is a first-class executable
format next to ELF: the kernel loads the image, dispatches a
Windows-x64 syscall table, and answers in NTSTATUS. The Win32 layer
shrinks to a thin argument-marshalling thunk instead of a
compatibility tower.

What runs today, end to end:

- **PE32+ loader** — imports, relocations, TLS directory; a normal
  `gcc -O2` MinGW binary with real CRT startup runs its `main` and
  returns.
- **NT syscall surface** — a Windows-x64 service-number table with
  NTSTATUS returns and the `r10`-arg1/stack-args convention:
  `NtReadFile`/`NtWriteFile`/`NtClose`, `NtAllocateVirtualMemory`,
  `NtDelayExecution`, `NtTerminateProcess`/`NtTerminateThread`, plus
  kernel services for files, directories, sections and VM.
- **Real NT object model** — TEB/PEB mapped per process
  (`gs:[0x30]` reads the TEB), per-process handle tables, waitable
  process and thread objects carrying real exit codes.
- **Threads and processes** — `CreateThread` with suspend/resume,
  `CreateProcessA` with `CREATE_SUSPENDED` + `ResumeThread`,
  `WaitForSingleObject` on thread *and* process handles,
  `GetExitCodeProcess`. A Win32 parent spawns a child `.exe`, waits
  on its handle and reads its exit code — natively.
- **The DLL stack Windows binaries link against** — imports resolve
  against synthetic `ntdll.dll`, `kernel32.dll`, `kernelbase.dll` and
  `api-ms-win-*` sets, served by generated Win32→NT translation
  thunks; `msvcrt.dll`/`ucrtbase.dll` resolve against a CRT surface
  (`__getmainargs`, `_initterm`, `malloc`/`free`, `_errno`,
  `puts`/`fwrite`, ...) backed by a writable thunk-state page for
  argv/envp/`FILE[]`/TLS.
- **`LoadLibrary` + the full `DllMain` lifecycle** — dependent-DLL
  loading with a real reference graph, `DLL_PROCESS_ATTACH`/`DETACH`
  and `DLL_THREAD_ATTACH`/`DETACH` in Windows order, and
  `PIMAGE_TLS_CALLBACK` arrays fired through the same notifications —
  MinGW's `__thread` destructor list works.
- **Native NT heap, VM and file services** — reserve/commit/decommit
  virtual memory, section objects, NT file and directory APIs.

Honest scope: this is groundwork, not Windows compatibility — the
surface is a growing subset proved by real MinGW-compiled fixtures
(spawn/wait/exit-code/suspend-resume all verified in the suite), not
arbitrary Windows applications. Ordering details are checked against
real `ntdll` behavior so the architecture is right before the surface
is wide. Linux remains the primary target.

## Milestone timeline

The git history reads like a speedrun — from the first boot proof to
GNU bash and native `.exe` tasks in five days:

| When | Milestone |
|---|---|
| **Nov 18** | **The porting engine.** A bootable `#![no_std]` UEFI kernel plus the first verified C→Rust port — then the `lib/` utility layer arrives in gated waves: math/div64, CRC, SipHash/xxHash/jhash, bitmap, rbtree, string, SHA-1/2 + HMAC, kfifo, llist, seqbuf — each unit `diff`'ed against the C original's recorded behavior before adoption. |
| **Nov 19** | **The data-structure core lands.** rhashtable, xarray, idr, radix/maple tree, genradix, interval tree, assoc-array, kstrtox + string_helpers, percpu counters, printk ring — the foundational libraries every later subsystem stands on, all gate-green. |
| **Nov 20** | **Hardware → wire → ring 3, in one day.** fbcon + boot logo, ExitBootServices, own page tables, buddy + slab/kmalloc, GDT/IDT, LAPIC timer, IST guard stack, the Rustux rename; ACPI + I/O APIC, PS/2 keyboard, PCI, e1000e TX/RX DMA + MSI-X; ARP, IPv4/ICMP ping, **world-first IPv8 on the wire**, IPv6/NDP, UDP + a real DHCP lease, TCP handshake, ChaCha20 CSPRNG — then ring 3: ELF loader, syscall boundary, initrd rootfs, preemptive scheduler, `fork`/`wait4`, pipes, signals, per-task fault isolation, FPU context, poll, UDP+TCP sockets, `brk`/`mmap`, and the glibc-startup ABI. |
| **Nov 21** | **A real Linux userspace.** pthread-class `clone` flags + futex + `CHILD_CLEARTID` + `CLONE_VM`, hierarchical VFS, file-backed `mmap`, real `vfork` — then real **BusyBox**, `PT_INTERP` dynamic `ld.so`, Debian **dash** and **GNU bash 5.2** (interactive `-bash` on the serial console); process groups/sessions, tty line discipline + full job control (`SIGTTOU`/`TOSTOP`); epoll, eventfd, timerfd, signalfd, inotify; a generated `/proc`. |
| **Nov 22** | **Last POSIX gaps → the second personality.** Queued signals, real `statfs`, VFS symlinks, file metadata, char devices + a real `/dev` — then the NT personality lands whole: PE32+ `.exe` loader, NT syscall table with NTSTATUS returns, TEB/PEB, handle tables, the Win32/CRT thunk layer (real MinGW exes end-to-end), NT file/dir/heap/VM services, threads with suspend/resume, section objects, `LoadLibrary` + the full `DllMain` attach/detach lifecycle, TLS callbacks, `CreateProcessA`. The suite stands at 61 tasks, all passing. |
| **Nov 23** | **A real Debian system, installable.** Real `apt-get update` + `apt install` over slirp — DNS, TCP, the full dpkg toolchain (dpkg/dpkg-deb/dpkg-query/dpkg-split + GNU tar + ldconfig) running a package's unpack/configure under a real kernel pty. Unix98 PTYs (`/dev/ptmx`, `/dev/pts/N`, `TIOCGPTN`/`TIOCGPTPEER`, `unlockpt`, termios, hangup). A polled ATA PIO driver → `/dev/sda` block device + `/dev/sr0` with the `CDROMEJECT` ioctl. A GOP framebuffer terminal (xterm subset: SGR colors + persistent bold, DEC line drawing, scroll regions, alt screen, `REP`) that runs color-coded ncurses `htop` over `/proc/<pid>/task` with correct idle-vs-busy CPU accounting. And a **bootable live/install ISO** — OVMF El Torito media with a demo menu: live bash session or stream-to-disk install, eject, reboot onto the installed system. The installed disk skips the menu and boots straight to `login:` — real `/etc/passwd` + `/etc/shadow` + `crypt()` authentication (SHA-512-crypt, termios echo-off), then bash as pid 1. The suite stands at 72 tasks, all passing. |
| **Nov 23 (cont.)** | **It runs DOOM.** The GOP framebuffer becomes a real `/dev/fb0` fbdev device (major 29: `FBIOGET_VSCREENINFO`/`FSCREENINFO`, positional write, seekable), and the original id DOOM engine — doomgeneric, built static-pie — plays the E1M1 attract demo full-screen from the original `DOOM.WAD`. Plus the platform-compat rung: distro-structure xorriso ISO (BIOS+UEFI El Torito, hybrid MBR/GPT) and console-mirrored fault reports for serial-less machines. |
| **Nov 24** | **Two more boot paths and a second ABI.** Legacy BIOS boot via GRUB Multiboot2, then the ia32 compat foundation: ELF32 loader, `int 0x80` syscall ABI, low-4GiB compat address spaces (private PDPT under pml4 slot 0), the physmap supervisor mirror of all RAM, and `set_thread_area` TLS with per-task GDT slots — real i386 BusyBox runs natively. |
| **Nov 25** | **The install lands, then Debian fights back.** The ia32 ABI completes — compat clone/threads, i386 signal frames + sigreturn, compat struct shims, vfork/fcntl64/pipe2/wait4 — a real i386 shell runs external commands and pipelines. The block layer arrives: ATA multi-drive then a real AHCI/SATA driver. ext2: mke2fs parser → `mount()` + partition views → the installer streams real payloads into a fresh ext2 root on an MBR-partitioned disk that boots. Installed-root pivot: the ext2 tree copies into the RAM fs and pid 1 runs from the installed system. Then the proof — `apt update` + `apt install` on the installed system end-to-end (NSS/DNS, mke2 hardlinks), `/bin/sh` becomes real dash (BusyBox `SH_STANDALONE` was shadowing `/usr/bin/dpkg` inside maintainer scripts), an initrd integrity net (crc32 manifest + load-time sidecar verify), `#!` interpreter resolution, update-alternatives — `apt install nano`, then **`apt install -y nginx` exits 0**: a TCP-orphan socket-table sweep (the ENFILE leak), VFILES/VDIRS capacity, the Debian base-passwd set, service stubs + `getent`, `FIONBIO`. And `MAP_SHARED|MAP_ANONYMOUS` becomes real — refcounted shm segments, fork aliases the same frames (phys-verified ownership), private mappings stay private. |
| **Nov 26** | **The driver and IPC shelf.** ext3/ext4 reader + virtio-blk; the virtio fleet — net datapath + IRQ-RX + control queue, input → evdev, console `/dev/hvc0`, balloon, rng, modern (non-transitional) transport; NVMe admin+IO queues with write path, MSI-X, multi-namespace, discard/TRIM + flush; GPT partitions + `/dev` minors (`sda1`, `vda`, `nvme0n1pN`); SG_IO, virtio-scsi, `/dev/loopN`, the CDROM ioctl family. Then sockets wide: `AF_PACKET`, `AF_UNIX` (stream/dgram/socketpair + `SCM_RIGHTS` fd-passing), `SOCK_SEQPACKET`, `recvmmsg`, `AF_NETLINK` route dumps, `/dev/net/tun`. And the modern syscall shelf: `memfd_create` + sealing, `pidfd`, `clone3`, `close_range`, `epoll_pwait2`, `openat2` RESOLVE_* + `process_mrelease`, `futex_waitv`, `mremap`/`madvise`/`mincore`/`mlock`/`process_madvise`/`mseal`/`cachestat`, the xattr family + `memfd_secret`, `select`, `sched_setattr`, `msync`, SysV SHM/MSG/SEM, `process_vm_*`, `copy_file_range`, `splice`/`tee`/`vmsplice`, `fallocate`, `preadv`/`pwritev`, `sigaltstack`, `execveat`, POSIX per-process timers, POSIX message queues, `waitid`, `chroot`, `getdents` + `setrlimit` + `syslog`, `kcmp`, `name_to_handle_at`/`open_by_handle_at`, `acct` + `personality` + `adjtimex`, `unshare`, a real mount table — `mount`/`umount2` + MS_RDONLY enforcement, `statmount`/`listmount`/`quotactl`, and the detached-mount API `open_tree`/`move_mount`/`fspick`/`mount_setattr` — over a hundred suite tasks. |
| **Nov 27** | **The syscall tail closes.** `pivot_root` + the fs-context API + `quotactl_fd`; the keyctl trio (`add_key`/`request_key`/`keyctl`); `sysfs`; a real **seccomp** filter engine; Linux **AIO**; `ioperm`/`iopl` with TSS bitmap plumbing; **`ptrace`** (the last big missing subsystem); **io_uring** with synchronous completion; `vhangup`; `modify_ldt` with real per-task LDTs; **`userfaultfd`**; `perf_event_open` counting mode; real `EPOLLET` + `EPOLLONESHOT`; `msgrcv` **MSG_COPY**; the NUMA pair (`move_pages`/`migrate_pages`); x86_64 `set_thread_area`/`get_thread_area`; **fanotify** (FID-class groups, inode/dir marks, event ring); **`SA_RESTART`** syscall-restart semantics; **`O_TMPFILE`** unnamed inodes; real **`O_PATH`** name-reference fds (`FdKind::Path` — every I/O op EBADF, stat/dirfd/`fchdir`/`AT_EMPTY_PATH` work through them) plus a `newfstatat` `AT_EMPTY_PATH` fix. And the **pty accounting flake family** finally root-caused and closed — a wrong-index `flatten().position()` in the pty retire path's peer-node lookup could silently unlink *any innocent file* (explaining run-346's vanishing file), plus slave/master open-count leaks that stranded pairs; hardened with post-mint counting, virgin-pair rollback, and OFD-keyed minor pinning. Then the deepest bug found yet: the kernel never saved/restored DS/ES across task switches — a compat task's LDT selector leaked its cached segment base into the next compat task (every data access biased by the descriptor base) — found via a new stall watchdog, fixed by per-task ds/es/gs save+revalidate on every switch path. Then **CLOCK_REALTIME absolute-deadline semantics** — `clock_nanosleep`/`timerfd`/`timer_settime`/`FUTEX_WAIT_BITSET` all accepted REALTIME but read the epoch as boot ticks (~54-year sleeps); one shared `abstime_deadline` helper now converts per create-time clockid — and a real ABI bug the new tests caught: `clock_nanosleep` returned *positive* errnos in rax so glibc's negating wrapper read every EINVAL/EFAULT/EINTR back as *success* — flipped to `-errno`. And then **REALTIME deadline rebasing**: a discontinuous `clock_settime`/`settimeofday` now re-slides every CLOCK_REALTIME-anchored deadline (timerfd/posix-timer objects, `mq_timed*` waits, RT-abstime `clock_nanosleep`/futex waits — Linux's realtime-hrtimer rebase, so an armed abstime tracks its epoch instant across jumps), plus full `TFD_TIMER_CANCEL_ON_SET` semantics (read -> `ECANCELED`, poll -> `POLLERR`, blocked readers+pollers woken, no-change sets still cancel). And the **signal-restart semantics** verified against real Linux: a signal that runs a handler *never* restarts `nanosleep`/`poll`/`select`/`epoll`/`futex`/SysV-IPC waits regardless of `SA_RESTART` (`handle_signal` converts `-ERESTART_RESTARTBLOCK`/`-ERESTARTNOHAND` to `-EINTR` — only `-ERESTARTSYS`-class waits like socket/pipe `read`/`recv` replay). The `restart_block` machinery serves the no-handler path: `SIGSTOP`->`SIGCONT` *resumes* `nanosleep`/`poll`/`futex` waits to their original absolute deadline (stash keyed to the replay's entry rip + nr — a handler's own sleep can't steal it), while `epoll`/`semtimedop` surface `EINTR` — every cell of that matrix host-verified. Plus `pselect6`/`ppoll`/`select` write *remaining* time into the caller's timeout buffer on the `-EINTR` return (`poll_select_copy_remaining` — verified bit-exact against a live Linux host, including glibc's timeout-shielding quirk that hides the writeback from libc callers) — and a real errno fix the new checks surfaced: `semtimedop` expiry answered `ETIME` where Linux answers `EAGAIN`. Then the **signal-wait stop/cont matrix** completed the picture: `pause`/`sigsuspend` silently *resume* their wait across `SIGSTOP`→`SIGCONT` (never `EINTR` — Linux-verified), while `sigtimedwait` does `EINTR`; a stopped suspend whose `SIGCONT` finds a caught signal pending ends with the owed mask restore riding the delivered frame. The same work hardened ptrace's resume paths — `CONT(sig)` reinjection, delivery-stops on armed suspends, `DETACH`-with-signal, orphan-detach teardown — and the new checks caught a real infinite-wait bug: `sigtimedwait` with a NULL timeout polled once and returned `EAGAIN`. And the last **signal-mask semantics** landed: a signal masked in the target's `sigmask` posted to a blocked wait now just pends it (delivery on unmask or a later deliverable post — the long-documented masked-wake `-EINTR` quirk closed), and `SIGKILL`/`SIGSTOP` strip out of every mask install — `sigprocmask`/`sigsuspend`/`pselect`/`ppoll`/`epoll_pwait`/`io_pgetevents`/`sigreturn`/handler `sa_mask` — matching Linux's `set_current_blocked`; an `io_pgetevents` `SIGKILL`-bit mask could previously wedge an AIO-blocked task unkillable (audit-caught, gated test). Then the **nested-handler restart arm** got per-frame depth: the single-slot `SA_RESTART` arm was stolen by a handler's own restartable wait (outer frame returned `-EINTR` where Linux replays) — now a bounded seq-tagged arm stack replays innermost-first, recycles `siglongjmp`-abandoned arms, and binds the stop-resume deadline stash to its own arm slot. Then **`PR_SET_PDEATHSIG`** landed with the full Linux shape — posted on the real parent *thread*'s death (reparented orphans still fire, `si_pid` = dying TGID), cleared for every new child, no retrofire for an already-dead parent — and its audit surfaced a real buried bug: an inline-killed child of an already-dead parent never ran its own exit bookkeeping (a `proc_dead` gate in the slot resolver), which is now fixed and gated. Then **signal-send permissions** — `kill`/`tkill`/`tgkill`/`sigqueueinfo`/`pidfd_send_signal` finally ride Linux's `kill_ok_by_cred` (uid-0 | same-tgid | same-uid | `SIGCONT`+same-session), with the full `kill_something_info` id space (`kill(-1)` broadcast filters per-target and answers 0 on any candidate, group kills are any-permitted->0), pid_t truncation on tkill/tgkill so negative ids can't reach broadcast selectors, and `si_pid`/`si_uid` provenance corrected. Then **`PR_SET_CHILD_SUBREAPER`** — orphaned descendants now reparent to the nearest armed real-parent ancestor (tmux/systemd-style subreapers) instead of dropping init-ward: the flag propagates same-tgid like Linux's shared `signal_struct`, the ancestor walk honors the real-parent link through a traced ancestor, zombie grandchildren re-key and re-notify (closing an unwaitable-forever hole), and a dying tracer's still-attached tracees go back to their real parents. And **`SO_RCVTIMEO`/`SO_SNDTIMEO`** — setsockopt was accept-and-drop so every socket block was infinite; now per-socket usec timeouts arm tick deadlines on all 16 wait sites (recv/accept on rcvtimeo, send/connect on sndtimeo), expiry answers `EAGAIN` like Linux `sock_wait_err`, `connect()` takes min(sndtimeo, internal SYN bound), and the unix staged-send parking moved to per-task staging (a shared-slot clobber could park a displaced waiter forever — audit-caught). **`SCM_RIGHTS` through a parked sendmsg** — a blocked unix `sendmsg` carrying rights diverged via `block_switch`, so the fd refs leaked and the rights silently vanished on every wake outcome; the staged record now carries the serialized fd batch, the waker attaches at the true landing tail, and every abort path releases exactly once (disarm-first kills a release->waker re-entry double-free — audit-caught). And the **unix conn teardown order** was inverted — `unix_sock_close` freed the conn before waking its waiters, so any waiter armed under a dying fd (a shared `CLONE_FILES` table close underneath a parked send/recv/poll) stranded forever with its staged record leaked; the wake now runs first and a dead-conn sweep resolves stragglers (EPIPE/EOF/EBADF). The audit chain closed three more same-class holes: the `open[]` flag conflating close with `SHUT_WR` (a peer write-shutdown + close discarded still-readable data — the conn now dies with its last sock, not its last flag, and sends honor `SHUT_RD`/`SHUT_WR` polarity like Linux), the accept-backlog holding conn side-1 before its sock exists (a dead connector's freed conn left a stale index that could splice a reused conn into a later accept), and listener close stranding backlog conns (released with EOF, approximating `ECONNRESET`) — plus `wake_pollers` now fires on unix close/shutdown and on every ring-state change, so a `poll(-1)` wakes on stream data arrival, not just peer death. And **unix credential passing** — `SO_PEERCRED`/`SO_PASSCRED`/`SCM_CREDENTIALS`, the dbus/journald-class ABI: creator creds snapshot at sock+conn mint (peercred survives peer death like `sk_peer_pid`, and a dgram pin snapshots its peer's creds at connect so a reused sock slot can't answer a different party), `SCM_CREDENTIALS` rides the byte-positioned anchor machinery + the staged parked-send record, forged ucreds are overwritten unless uid-0-or-own like `scm_check_creds`, and the getsockopt pair answers Linux's generic `sock_getsockopt` semantics on every socket family. And the **dgram peer pin** became a generation-tagged slot reference (the `sk_peer` analog): the old bare-index/`Name` pin meant a dead slot answered `EAGAIN` and a *reused* slot misdelivered the datagram to an unrelated socket, while a connect()ed dgram's stored name could be redirected by a rebind — now `connect()` resolves once and sends gate on `{si,gen}`, so a dead peer answers `ECONNREFUSED` and clears the pin (Linux's `SOCK_DEAD` dgram arm), and the peer's creds die with the pin. And the unix **`sk_err` soft-error latch** — a mutual dgram disconnect that loses queued datagrams now raises `ECONNRESET` on the surviving peer (POLLERR + one-shot recv, xchg-consumed like `sock_error`), a stream/seqpacket close with unread survivor data latches the same reset (drains first, POSIX order), `SO_ERROR` finally answers the real error instead of echoing the socket type, and seqpacket sends consume the latch — with `AF_UNSPEC` dgram disconnect, peer-swap disconnect, and the `EINVAL` connect-len gates to match. Then the **TCP parked-waiter wrong-party class** closed — TCP wait keys (`TcpConn`/`TcpAccept`/`TcpRecv`) carried raw `TCPSOCKS` slot indices, so a shared `CLONE_FILES` close under a parked connect/accept/recv could free+reuse the slot and a wake or the connect expiry arm would resolve or dead-mark an unrelated socket; the waiters now ride a u64 generation tag minted per sock, both slot-clear paths sweep parked waiters with `EBADF`, and the expiry arm gen-gates its dead-mark. The **datagram-family waiters** got the same fix — `UdpRecv`/`PktRecv`/`NlRecv`/`NlRecvM` carried raw slot indices and `ofd_release` freed them under a `the blocker's fd pins it` assumption that's false under `CLONE_FILES`; the slots are gen-tagged and swept `EBADF`, and the fold closed the poll-layer twin: a parked `poll(-1)` on a dying fd now rescans to `POLLNVAL` (even when the OFD survives via a dup — `dup2` defers the displaced release until after the re-point), and an `epoll_wait(-1)` parked on the dying instance itself resolves `EBADF` instead of stranding. The **non-socket fd families** closed the same class — `ofd_release` freed `EVENTFDS`/`TIMERFDS`/`INOTIFY`/`FANOS` slots and `mq_release` freed dead queues under the same false fd-pin assumption, so each now sweeps its parked waiters `EBADF` before the free (a parked `MqSnd`'s staged payload freed too), and `flock_wake_all` answers `EBADF` on a woken acquire whose OFD owner died mid-wait instead of planting an orphan lock — eight new shared-close strand proofs, every one verified stranding on the pristine kernel and resolving on the patch. |
| **Nov 29** | **Correctness deep-mining.** PID + network namespaces land slice by slice (vpid translation, per-ns loopback, scoped interfaces); a multi-session Heisenbug hunt ends at kernel-stack overflow in IRQ-context death bookkeeping — deep signal-delivery recursion plus oversized scratch arrays blew the 48 KiB kernel stack — fixed with static arrays and a depth-gated deferral queue, which also closed the long-standing MAX_TASKS corruption mystery (cap now 160, the full 137-test suite spawns). **`exit_group` gains real thread-group zap semantics** — detached threads parked in futex waits (liblzma/xz pools inside `dpkg-deb`) no longer outlive their process — with SIGKILL hardened along the way: exempt from suppressible ptrace interception, prioritized ahead of lower pending signals, and able to wake vfork-blocked threads. And the **intermittent `dpkgtest` ENOENT / `lzma` broken-pipe flake** is root-caused to Ring 0 Surgeon's live `.text` store-elision fuzz harness NOP-patching `vdir_rename`'s `nlen` write while 140 sibling suite tasks ran concurrently — closed by gating `/dev/surgeon` `.text` fuzzing on sole-tenant quiescence, `xchg`-atomic single-site ownership with exit auto-restore, `cpuid` SMC pipeline serialization, and write-time `uid == 0` enforcement (`145` suite tasks, zero failures, zero frame leak). And the **TCP lifecycle residuals** close — `shutdown(SHUT_RD)` now wakes a parked sibling reader to EOF and rescans pollers, accept-minted connections clear their listener `parent` (accepted conns stop counting against the backlog bound), and closing a listener RSTs its *whole* accept queue like Linux's `inet_csk_listen_stop` — established-but-unaccepted children no longer orphan for ~12s pinning socket slots. Finally, **namespace privilege + mount-ns teardown + ignored-signal `-EINTR` hardening** (`uid == 0` `EPERM` on `CLONE_NEW*`, transactional `unshare` with implied `CLONE_FS`, `mnttab_release` mount purge + unique `MOUNT_ID`s + `ns`-scoped `statmount`, and `!pend_harmless` gating so default-ignored `SIGCHLD` never causes spurious `-EINTR`) brings the entire 145-task `make run` suite to literal zero `FAIL`s. And the **TCP wait-queue broadcast parity** closes — parked `accept`/`recv` siblings sharing a `CLONE_FILES` fd table now all wake while backlog/`rxl` lasts (single-wake stranded them until the next segment), `recv(…,0)` returns immediately, and window-update ACKs defer until after disarm so loopback re-entry can't double-serve a waiter. And **hardware kernel `W^X` (`CONFIG_STRICT_KERNEL_RWX`) + `CR0.WP` + `PHYSMAP` `NX`** land: early `EFER.NXE` + `CR0.WP`, non-executable supervisor physmap, 4 KiB PE section PTE split (`.text` `R-X`, `.rdata`/headers `R--` `NX`, `.data` `RW-` `NX`), and bounds-checked physmap `poke_text` for Ring 0 Surgeon with live `.text`-write and `.data`-`NX` fault proofs — followed by **hardware `CR4.SMEP` + `CR4.UMIP`** (`CPUID` leaf-7 gated: Ring-0 `ret2usr` calls into `PTE.USER` pages fault `#PF(I/D)` -> `SIGKILL`, and Ring-3 `sgdt`/`sidt`/`sldt`/`str`/`smsw` descriptor-base leaks trap `#GP -> SIGSEGV` directly), plus **PE32+/ELF/initramfs `cpio` header hardening** (PE `opt_size >= 112`, `entry_rva < size`, and page-span `raw_len` clamping; upfront ELF `PT_LOAD` `filesz <= memsz` and single-`PT_INTERP` interior-NUL rejection closing static-fallback confusion; and `cpio` interior-NUL/`..` rejection) and **`ext2/3/4` hostile-image parser hardening** (checked `PartIo` partition bounds, 48/64-bit block math, `CVE-2022-48631` extent-header/depth invariants, and `CVE-2026-92499` dirent `rec_len`/`name_len` gates), and **Linux `execve` `de_thread()` + `unshare_files`/`sighand` + non-`CLONE_VM` `clone(stack)`** (zapping sibling threads on `execve`, promoting non-leader `execve` callers to the leader PID/parentage, unsharing `FDTABS` before `O_CLOEXEC` and `SIGTABS` before handler reset, and disarming stale `clear_ctid`/`sigaltstack` VAs). And **wait/reaper thread-group proof completion** — compiled `CLONE_THREAD` proofs for the run-375 group semantics (`waitid(P_ALL)` group reap, `WUNTRACED` group stop report, thread `setpgid` group-child permission, and the `setpgid` leave-group `ECHILD`-rescan survival+reap discrimination), plus test hardening: a bounded `WNOHANG` reparent probe replacing an unbounded `waitpid(-1)` that could wedge the suite, and `pid > 0` guards on every signal/wait/`setpgid` call so a `wfork()` failure can't broadcast `kill(-1)` to all userland. And **`IA32_GS_BASE` context-switch/`exec` preservation + `arch_prctl` `ARCH_SET_GS`/`ARCH_GET_GS`** land — fixing a silent `mov gs, 0` hardware `GS_BASE` wipe inside `load_data_sels` that had broken `TEB` (`gs:[0x30]`) across all ~20 Windows PE32+ `.exe` tasks — followed by **`kalloc` `CONFIG_SLAB_FREELIST_HARDENED` + double-free/forged-pointer rejection** (ChaCha20-seeded `next ^ secret ^ slot.swap_bytes()` freelist obfuscation, 64-bit live/free header canaries across slab and direct buddy blocks, and `usize::MAX`-safe `kmalloc` order bounds) and **zombie `pidni` lifetime + kernel-stack scratch offload (`MAX_TASKS = 224`)** (deferring `release_pidns()` to `reap()` like Linux `release_task -> put_pid` so `reparent_orphans` and `waitpid(vpid)` resolve zombies cleanly, moving remaining `[..; MAX_TASKS]` stack buffers to statics, and scaling task/pipe/OFD/TCP tables for full 145-task + PE32+ concurrency), and **`net.rs` wire-packet `u16` length bounds + `acpi.rs` RSDP v2 / MADT hardening** (`CVE-2026-97984` packet-length ceiling across IPv4/IPv6/IPv8/UDP/TCP builders and `CVE-2026-92522` RSDP 36-byte checksum + MADT subtable range gate), **`virtio.rs` `net_ctrl` double-post fix + split-virtqueue/LBA/RX-ring hardening** (power-of-2 `qsz`, 32-bit PFN/CDB LBA bounds, posted-descriptor bitmasks, and bounded RX drains across all 7 virtio sub-drivers), and **`nvme.rs` passthrough `PRP2`/`MPTR`/`SGL` DMA confinement + `e1000.rs` 4 KiB-aligned DMA rings** (confining NVMe passthrough DMA strictly to the 4 KiB staging page and replacing `kmalloc` `+16`-shifted rings with page-aligned `alloc_frames` satisfying Intel 82574L's 128-byte `TDBAL`/`RDBAL` hardware alignment while reclaiming ~1.18 MiB across boot selftests), and **`pci.rs` `msix_set` `pmap` / Type-1 bridge BAR bounds + `ata.rs` / `ahci.rs` I/O hardening** (routing MSI-X MMIO via `mm::pmap`, bounding Type-1 bridge BAR walks + visited-bus cycle bitmaps, and fixing `ata::try_write` slave capacity, `u32` LBA wrap, unaligned `&[u32]` UB, and `ahci::issue_packet` bounds), and **`fbcon.rs` geometry/scroll/alt-screen/CSI hardening + `bios.rs` Multiboot2/EBDA bounds** (`CVE-2021-47383` / `CVE-2025-38685` framebuffer size & `scroll_rows` ceilings, full `GRID` alt-screen wipe, `> 16` CSI param truncation, and EBDA/Multiboot2 tag bounds), and **`kbd.rs` SPSC IRQ serialization / AUX filter + `rtc.rs` MC146818 double-read + `apic.rs` PIT/IOAPIC bounds** (closing the `poll()`-vs-`IRQ_KBD` producer race and PS/2 mouse scancode injection, tearing-free CMOS RTC double-reads + strict BCD validation, and `0x20..=0xfe` IOAPIC vector gates), and **`shutdown(2)` socket semantics parity across AF_UNIX/UDP/TCP** (per-family `sk_shutdown` mask with `inet_shutdown`/`unix_shutdown` arm parity — ENOTCONN-latch, listener hangup, SYN_SENT abort — EOF/EPIPE honored at every recv/send/poll consumer, complete waiter sweeps, and pre-connect/pre-accept mask propagation onto unix stream conns), and **x86_64 Ring-0 `cld` / `MSR_SFMASK` + Intel `sysretq` canonical-`RCX` privilege-boundary guard** (`CVE-2008-1367` / `CVE-2012-0217` / `CVE-2014-4699` — clearing `DF` on every IDT/syscall entry while preserving user `DF`, widening `SFMASK` to `TF|IF|DF|NT|AC`, and falling back to `RPL=3`-clamped `iretq` whenever saved `RIP >= 2^47`, `CS != 0x33`, or `TF` is set) and **Linux `FIX_EFLAGS` across `sigreturn` / `rt_sigreturn32` / `ptrace` + canonical `RIP`/`RSP` `EIO` gate** (`CVE-2014-9322` / `CVE-2006-0744` — forcing `RFLAGS.IF=1` on so unprivileged Ring-3 SROP frames can never disable hardware interrupts and freeze the CPU, stripping `NT`/`VM`/`VIF`/`VIP`/`[63:22]` `iretq` `#GP` vectors, and rejecting non-canonical `RIP`/`RSP` in `PTRACE_SETREGS`/`PTRACE_POKEUSER` with `EIO`), and **`0700` `mktemp -d` QMP/HVC socket isolation + `mkinitrd` `umask` normalization** (`CVE-2013-4259` / `CVE-2013-1427` — isolating per-run QEMU sockets/logs, widening `hvcfeed`/`kbdfeed` windows to 600 cycles, and stripping `~0o022` off `initrd.cpio` modes), and **`getsockopt`/`setsockopt` breadth parity + `SO_LINGER` abortive close** (a `SockO` option blob riding all five socket families — SOL_SOCKET/IP/TCP levels with Linux's validation order, buffer floor/cap transform, and `SO_LINGER{onoff,0}` close sending RST so the peer sees `ECONNRESET`), and **`log.rs` `Prb` sequence-skip duplicate-emission fix + `uart.rs` bounded TX spin** (advancing `NEXT_SEQ` to `info.seq + 1` with accurate `DROPPED` accounting over a `64`-descriptor `Prb` ring, clamping `text_len`, and bounding 16550 `LSR_THR_EMPTY` spins), and **NT `NtTerminateProcess` (`0x2C`) + Win32 `TerminateProcess` cross-process termination** (`NULL` sibling drain, `-1`/self group exit, handle-capability-gated foreign process teardown + `NT_PROCS`/`NT_THREADS` signaling, and `STATUS_PROCESS_IS_TERMINATING` / `STATUS_INVALID_HANDLE` parity), and **`klib::x86dec` 2-byte `0x0F` `RSP`-write / `CLD` / `WRGSBASE` patch-verifier hardening + literal `0-FAIL` `ft2test` `/proc/<pid>/stat` sync** (`CVE-2026-98273` / `CVE-2026-99498` — rejecting all 2-byte `RSP`-writing and `CLD`/`STD`/`WRFSBASE`/`WRGSBASE` instructions from Ring-0 live-patching and eliminating the `ft2test` load race for a literal `0-FAIL`, `0-dropped`, `zero-leak` 145-task boot suite), and **TCP `sk_err`/`SO_ERROR` per-cause errno latch + consume-once parity** (`tcp_reset()`'s `SYN_SENT->ECONNREFUSED`/`CLOSE_WAIT->EPIPE`/`CLOSE->ignore` split, `ETIMEDOUT` at both SYN bounds incl. the `tcp_retx` `MAX_TRIES` stall, `xchg`-style consume across `SO_ERROR`/`recv`/`send`, `SO_LINGER{on,0}` abort from any close state, poll/epoll `POLLERR` wakes, and RST'd accept-queue children destroyed like `inet_csk_destroy_sock`), and **`rand.rs` `irq_save` + `crng_fast_key_erasure` ChaCha20 ratcheting + RFC 7539 KAT** (`CVE-2026-53162` / `CVE-2024-35875` — IRQ-safe pool access, 32B ChaCha20 key ratcheting + `write_volatile` zeroization of consumed slots, stuck-`RDRAND` rejection + RDTSC mixing, `ISN_KEY` refresh on `reseed`, and boot-time RFC 7539 §2.3.2 KAT), and **`mm.rs` `PML4[256..512]` physmap ceiling + `Buddy` free-canaries / pointer scrubbing / double-free hardening** (`CVE-2024-53105` / `CVE-2024-57921` — clamping `map_gib <= 128 TiB`, outward-rounding reserved spans, scrubbing intrusive freelist links, and rejecting misaligned/out-of-range/double frees in `Buddy::free_pages`), and **GPT/MBR hostile partition-table hardening + `pio::irq_restore` `IF`-only `sti`/`cli`** (`CVE-2011-1776` / `CVE-2011-1577` — enforcing UEFI 2.10 `MyLBA==1`, power-of-2 `128..=1024` entry sizes over a 1024B buffer, `first_usable>=2`, entry-array/usable disjointness, MBR `start>=1`, pairwise non-overlap, and `arch_local_irq_restore` `RFLAGS.IF`-only discipline), and **`surgeon.rs` monotonic crash-ring wraparound fix + `verify_patch` gate + `copy_root_dir` cycle/separator guard** (`CVE-2023-53709` / `CVE-2026-43341` / `CVE-2024-53142` — closing 8-fault full-ring `REC_HEAD == REC_TAIL` loss, double-gating `patch_nops` via `x86dec::verify_patch`, and filtering cyclic dir inodes & `'/'`/`\0` names), and **SysV `SEM_UNDO` `do_exit` ordering / dying-task `ipcns` scoping + `CLONE_NEWIPC` teardown purge** (`CVE-2026-52923` / `CVE-2010-4083` — applying `SEM_UNDO` in `exit_bookkeeping_body` against the dying task's `ipci` before `wait4` wake, and purging `SHMSEGS`/`MSGQS`/`SEMSETS`/`MQUEUES` on `CLONE_NEWIPC` teardown), and **NT `NtTerminateThread` (`0x53`) + Win32 `TerminateThread`** (capability-gated `NTH_THREAD` termination with idempotent dead-handle `STATUS_SUCCESS`, two-phase task teardown, and `NT_THREADS`/`NT_PROCS` wake signaling), and **`seccomp` `CVE-2009-0835` strict-arch pin + `0xffff_0000` `KILL_PROCESS` severity fix + `cBPF` verifier hardening** (blocking 64-bit strict-mode `int 0x80` escapes, mapping unknown `BPF_RET|BPF_A` actions to `KILL_PROCESS`, enforcing `seccomp_check_filter` alignment/DIV0/shift/MSH rules, and offloading the 4 KiB `SecFilt` off the kernel stack), and **`io_uring` `REGISTER_EVENTFD` generation guard + CQ overflow / `REGISTER_PROBE` zero-init + Linux AIO gates** (`CVE-2023-2236` / `CVE-2023-52903` / `CVE-2026-46315` — generation-guarding registered eventfds against slot reuse, tracking `sq.dropped`/`cq.overflow` without overwriting unread CQEs, zero-initializing `REGISTER_PROBE`, and enforcing `*ctxp==0` & `tv_sec>=0` in AIO), and **`userfaultfd` `mm::pmap` / `checked_add` range hardening + `modify_ldt` `lm=1` rejection** (`CVE-2015-5157` / `CVE-2025-38242` / `CVE-2025-21984` — routing `uffd_fill` through supervisor physmap, closing `UFFDIO_*` `u64` wraparounds, and rejecting 64-bit `lm` LDT descriptors), and **`keyrings` `POS|USR|OTH` ACLs + secret zeroization + `perf_event_open` `CAP_PERFMON`/`vpid`/`E2BIG` gates** (`CVE-2016-0728` / `CVE-2026-99223` / `CVE-2022-49892` — closing cross-UID `KEYCTL_CLEAR`/`UNLINK`/`LINK`/`READ`/`DESCRIBE`/`INVALIDATE` escapes, volatile-wiping revoked key material, and gating system-wide/foreign `perf_event_open` on privilege & `vpid_resolve`), and **`process_vm_readv`/`writev` & `pidfd_*` `ptrace_may_access` + mandatory `FD_CLOEXEC` + `PML4[0..256]` `mrelease` hardening** (`CVE-2026-89766` / `CVE-2022-49171` — blocking cross-UID remote memory read/write and fd cloning with `EPERM`, setting `FD_CLOEXEC` on `pidfd_open`/`pidfd_getfd`, bounding `SSIZE_MAX` iovecs, and zeroing `PML4[0..256]` in `process_mrelease`)., and **`CAP_SYS_TIME`/`CAP_SYS_ADMIN`/`CAP_SYS_NICE` global-operation gates + `setpriority` varargs sign-extension + `prlimit64` validation** (`CVE-2022-0185` / `CVE-2013-1959` — enforcing uid-0 `EPERM` on `clock_settime`/`settimeofday`/`sethostname`/`setdomainname`/`fsconfig`/`fsmount` incl. inherited fs_context fds across `setuid`, `EACCES` on negative nice without `CAP_SYS_NICE`, and `RLIM_NLIMITS`/`rlim_cur <= rlim_max`/cross-uid `EPERM` in `prlimit64`), and **Linux r/e/s uid tracking + the `setuid` permission matrix** (`CVE-2013-1959` class — closing the unprivileged `setuid(0)`-to-root escalation that voided every `t.uid`-keyed capability gate, with fork/exec credential inheritance, the `setreuid` daemon swap semantics, and `CAP_SETGID` gates on the gid/groups family)  And **Linux filesystem DAC enforcement across the whole VFS mutation surface** (`CVE-2026-64394` / `CVE-2026-64398` / `CVE-2025-31171` — `inode_permission`-class owner/group/other mode-bit checks wired into open/exec/truncate, parent write+exec gates on mkdir/mknod/symlink/link/unlink/rmdir/rename with Linux errno ordering, owner-or-CAP_FOWNER chmod, CAP_CHOWN-or-literal-noop chown, and the explicit-vs-NOW-times utimens ownership split — closing the last gap where the run-410 setuid-hardened credential model meant nothing at the filesystem boundary), proven by a compiled 13-check non-root EACCES/EPERM matrix in `credtest`  And **traversal DAC + sticky-bit delete protection + access(2) real-credential evaluation** (the walk half of `inode_permission` — per-component exec-bit enforcement inside `canon_path`/`canon_beneath` with EACCES-outranks-ENOENT precedence, symlink-chain laundering closed by re-checking the resolved path in `resolve_links`, `sticky_may_remove` EPERM gates on unlink/rmdir/rename incl. overwritten victims for the `1777` /tmp semantic, `chdir` final-directory search, and access(2) rewritten to evaluate REAL credentials against class bits — proven by a compiled 12-check traversal/sticky/access matrix in `credtest`)  And **`fs.protected_hardlinks`/`fs.protected_symlinks` semantics** (`CVE-2025-68146` / GHSA-69hj-f68j-2879 attack classes — owner-or-write-permission hardlink gates with EPERM, and symlink follows inside world-writable sticky dirs restricted to link-owner or dir-owner ownership — closing the planted-link-in-`/tmp` victim class, proven across uid 1000/1001 boundaries in `credtest`), and **TCP `MSG_PEEK` + `MSG_WAITALL` recv parity** (`wait_len` dual layouts — legacy per-call parks plus a `TCPW_ALL` REM/GOT park-to-completion form served by `tcp_wall_serve` to contiguous or iovec-scatter destinations because `block_switch` abandons the frame — `MSG_PEEK`/`MSG_WAITALL`/`MSG_CONFIRM` flag acceptance with non-TCP `EINVAL`, peer `sockaddr_in` delivery, latched-`sk_err` preservation, and `MAX_RW_COUNT` capping) And **`fs.protected_regular` write-open gates** (the open-time half of the protected-* series — foreign world-writable files inside sticky `/tmp`-shape dirs answer EACCES to write opens despite permissive mode bits, with the victim's-own-tree exception, proven across three uids in `credtest`)  And **`/proc/<pid>` cross-uid DAC** (`CVE-2011-1020` — the environ/io/wchan sensitive-leaf classes plus `exe`/`cwd`/`root` magic links owner-gated, and the `/proc/<pid>/fd/<n>` cross-dup capability clone closed with EACCES, while stat/status/cmdline stay world-readable like hidepid=off Linux) And **`/proc/<pid>/{fd,fdinfo}` enumeration owner-only** (the run-416 follow-up — foreign uid opens of the fd/fdinfo dirs now answer EACCES before a single fd number enumerates, matching Linux's 0500 owner-only class) And **ptrace per-operation uid re-validation** (`CVE-2001-1384` — a same-uid tracer no longer keeps control of a tracee that re-escalates through the suid dance; every request re-runs the uid-pair check like Linux's ptrace_may_access) And **SIGPIPE delivery on EPIPE send paths** (Linux's `send_sig` half — every stream EPIPE site across TCP, unix stream, pipes, and splice/tee/vmsplice/sendfile now pends SIGPIPE unless `MSG_NOSIGNAL` rode the call, parked senders carry the flag through `wait_ptr2`, datagrams correctly never signal, and zero-length/no-op sends plus partial multi-iovec sends follow Linux's exact ordering and suppression rules) And **`getsockopt(TCP_INFO)` parity** (the 280-byte `struct tcp_info` at `IPPROTO_TCP/11` — Linux state numbering mapped from `TcpState` with `fin_acked` FIN_WAIT1/2 split, `tcpi_rto` backed off by `ctl_tries`, honest mss/pmtu/ssthresh/rcv_space fills, partial-buffer `min(cap,vl)` semantics, UDP/non-TCP `ENOPROTOOPT`, untracked counters left 0) And **`POLLRDHUP` readiness parity** (the 0x2000 half-close bit across `poll`/`pselect`/`epoll` — TCP `fin_rx`/own-`SHUT_RD`, unix stream peer-write-close/own-`SHUT_RD`/peer-gone, unix dgram own-`SHUT_RD` only, request-gated like Linux, `EPOLLRDHUP` aliasing free) And **ptrace proof completion — the 'nanosleep wedge' was test arithmetic, not a kernel bug** (run-418's CVE-2001-1384 gate gains its compiled end-to-end proof: same-uid `PTRACE_SEIZE`, victim suid-dances to root, post-escalation `PTRACE_KILL`/`PTRACE_PEEKDATA` answer EPERM — the multi-session 'wedge' investigation closed with instrumentation evidence that 1ms nanosleep iterations cost a full 10ms tick plus round-robin latency, so the original 6000/15000-iteration sync loops needed 8-20 minutes of wall time the boot never had) And **pipe ring capacity + `F_GETPIPE_SZ`/`F_SETPIPE_SZ` parity** (Linux's 64KiB-default resizable ring — `Pipe.cap` pow2-page capacity over contiguous `alloc_frames` blocks with `PIPE_BUF` kept as the 4096 atomic-write threshold, page-rounded pow2 `F_SETPIPE_SZ` honoring `EPERM` above 1MiB / `EBUSY` under live occupancy / byte-preserving relocate, publish-then-wake `epoll_edge`+`pipe_wake` per the CVE-2023-52672 wr_wait rule, non-pipe `EBADF`, plus the audit-caught `wake_pipe_writers` `min(avail,want)` over-read fix that had corrupted the dpkg tar stream) And **the pgtest signal-flake family is root-caused to scheduler wake latency, not signal loss** (a 600-round hammer proved every timed-out wake arrives late rather than never — the consume machinery is correct — with boot-peak non-preemptive kernel stretches the driver; a least-recently-run scheduler experiment was validated inert and honestly reverted; the permanent PipeRead wedge — handler running before the parent enters the data-less read — is hardened away with spaced repeated firing, and the sigtimedwait bound moves outside the measured spike distribution) And **initrd cpio member DAC enforcement** closes the archive-side filesystem boundary — `c_uid`/`c_gid`/`c_mode` now gate read opens, class-correct exec, and access(2)/statx evaluation, so a restrictive-mode initrd member (the `0600` private-key class) answers `EACCES` to non-root instead of being world-readable through the flat namespace. And **SOL_SOCKET getsockopt/setsockopt residual parity** (~55 host-probed optnames — the `ss`/`systemd`/`curl` probe surface that answered ENOPROTOOPT: `SockO` extended with ~20 fields covering the shared `sk_bound_dev_if` BINDTODEVICE/BINDTOIFINDEX model, per-socket `SO_COOKIE` ids with TCP-accept re-mint, `SO_PEERNAME`/`SO_TXTIME`/`SO_TIMESTAMPING`/`SO_MEMINFO`/`SO_MAX_PACING_RATE` families, sign-bit-optlen EINVAL, and fd-resolution-before-len-check errno ordering) And **fifo semantics proper + `fs.protected_fifos`** land — mknod'd fifos rendezvous through a mint-before-park open (the end counts before the park, so a parked opener is visible to siblings, and the result fd pre-deposits into the resume frame, matching the kernel's waker-completion architecture), both blocking directions pair through the inode's one shared ring with generation isolation and EOF-on-last-writer, and write opens of foreign fifos in sticky world-writable dirs answer `EACCES` even when mode bits allow. And **`/proc/<pid>/mem` lands as a real live-memory window** — ptrace-class gated opens (uid-or-root), lseek-positioned read/write against the target task's live pml4 with per-page EIO clamping, cross-task write proofs, and CVE-2012-0056 (mempodipper) verified protected-by-design since exec never crosses privilege boundaries in rustux. |
| **Every rung** | A scoped security audit plus a cve.now sweep of that subsystem's published kernel CVEs — 615 unique CVEs recorded in [docs/cves-addressed.md](docs/cves-addressed.md) so far. |
## Acknowledgements

- **Linus Torvalds** — for the Linux kernel itself
  ([torvalds/linux](https://github.com/torvalds/linux)), the reference this
  project reimplements unit by unit.
- **[@erkamyaman_ng](https://x.com/erkamyaman_ng)** — for
  [rust-anything](https://github.com/erkamyaman/rust-anything), the
  record/diff/gate porting toolchain that drives every verified port here.

## Layout

- `kernel/` — the kernel itself; a `#![no_std]` UEFI application today
- `ports/` — per-unit work areas: extracted C harness + the verified Rust crate
- `docs/` — [kernel-map.md](docs/kernel-map.md) (subsystem inventory),
  [roadmap.md](docs/roadmap.md) (port order),
  [cve-matrix.md](docs/cve-matrix.md) (per-rung CVE rationale),
  [cves-addressed.md](docs/cves-addressed.md) (flat ledger of every CVE
  checked and protected against — regenerated by
  [tools/cve-ledger.py](tools/cve-ledger.py))
- [HANDOVER.md](HANDOVER.md) — per-rung continuation notes + ABI matrix
- `test/zorin/` — real-OS acceptance fixtures + ladder (see `test/zorin/README.md`)

## Build & test (Ubuntu 24.04 / Zorin OS 18.1)

Verified on Zorin OS 18.1 (Ubuntu 24.04 base) with gcc 13.3, QEMU 8.2.2 + OVMF,
cargo 1.100 via rustup:

```sh
rustup target add x86_64-unknown-uefi
sudo apt install qemu-system-x86 ovmf mtools gcc make

cargo test -p klib   # 327 unit tests for the ported klib modules
make run             # builds kernel.efi -> esp.img, boots under OVMF in QEMU;
                     # PASS when the kernel exits QEMU with status 33
make run-bash        # solo image: an interactive -bash login shell on
                     # the serial console — type into the terminal
make run-apt         # real apt-get update + install hello-traditional
                     # over slirp; dpkg unpacks under a kernel pty
make run-iso         # builds rustux-demo.iso, installs it to target.img
                     # in one QEMU session, then boots the installed disk
./boot-demo.sh iso   # same ISO demo with a visible QEMU window
make run-ttout       # solo image: the TOSTOP/SIGTTOU write-gate test
                     # (must own the machine; see HANDOVER run-91)
```

The kernel prints its boot proofs to COM1 and to a GOP framebuffer text
console (VGA 8x16 font from `lib/fonts/font_8x16.c`), runs its NIC
datapath and protocol self-tests live (ARP round-trip, IPv4 ping against
QEMU slirp, MSI-X receive interrupt), then exits via `isa-debug-exit` —
a `-display gtk` QEMU window shows the boot logo and the kernel's own
console output.

Rustux is GPL-2.0-only (`LICENSE`): its ported units are derivative
works of GPL-2.0-only kernel code.
