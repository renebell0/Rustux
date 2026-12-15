// surgeond — Ring 0 Surgeon verdict daemon (Phase D; deterministic
// cut run-647, patch-bytes + host channel run-655). Decisions in
// userspace, mechanism in kernel: the daemon poll()s /dev/surgeon,
// reads CrashRecord v2s, and installs byte-exact policy rules
// (rip + expected insn bytes) back through the channel. The kernel
// whitelist (plain store, General class, no LOCK, not
// frame-relative) remains the enforcement boundary — a verdict can
// never unlock an action the instruction class forbids, and an
// explicit KILL rule is a deny verdict that overrides even an armed
// one-shot test mode.
//
// run-655 closes the Phase D follow-up without faking a model:
//   --action patch-bytes  the daemon itself proposes replacement
//     bytes (xor eax,eax + NOP sled, exact insn length) through the
//     op-7 channel command. The kernel validates every proposal
//     before installing it and re-validates against the live bytes
//     at apply time; this daemon's bytes are untrusted input like
//     any model's would be.
//   --host PATH / --host-fd N  host-agent channel: each CrashRecord
//     is forwarded verbatim (256 B v2) to the host transport
//     (/dev/hvc0 virtio-console in production, an inherited socket
//     in surgeontest), and one verdict line is read back with a
//     timeout: "kill" | "skip" | "patch" | "patch-bytes <hex>".
//     Timeout, EOF, a malformed line, or a proposal the kernel
//     refuses (EINVAL) all fall back to the local --action policy —
//     the host can only ever select inside the kernel's action
//     space, and silence never blocks recovery.
// The verdict table is ports/surgeon-verdict's surgeond_verdict /
// surgeon_host_verdict: install only for decodable (1..15 byte),
// non-LOCK records; otherwise log and install nothing.
//
// Usage: surgeond [--once N] [--action skip|patch|patch-bytes|kill]
//                 [--policy FILE] [--host PATH | --host-fd N]
//                 [--host-timeout-ms N]
//   --once N       exit 0 after handling N records (default: run
//                  forever; N is how surgeontest drives it)
//   --action A     local verdict per record / host fallback
//                  (default skip)
//   --policy FILE  static rules installed at startup, one per line:
//                  "skip|patch|kill <rip-hex> <insn-hex>" or
//                  "patch-bytes <rip-hex> <insn-hex> <patch-hex>"
//                  ('#' comments and blank lines ignored)
//   --host PATH    host-agent transport to open (e.g. /dev/hvc0)
//   --host-fd N    inherited host-agent fd (socketpair in tests)
//   --host-timeout-ms N  verdict wait budget (default 2000)
// Root only in practice: /dev/surgeon is 0600 and the channel
// re-checks euid on every read/write.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <time.h>

#define RECORD_LEN 256
#define RECORD_MAGIC 0x53555247u
// Local/host verdict encodings (ports/surgeon-verdict):
// 0 kill, 1 skip, 2 patch (kernel sled), 3 patch-bytes, 4 nothing.
#define ACT_NOTHING 4

static const char *action_name(int a) {
    return a == 0 ? "kill" : a == 1 ? "skip" : a == 2 ? "patch"
           : a == 3 ? "patch-bytes" : "none";
}
static int parse_action(const char *s) {
    if (!strcmp(s, "kill")) return 0;
    if (!strcmp(s, "skip")) return 1;
    if (!strcmp(s, "patch")) return 2;
    if (!strcmp(s, "patch-bytes")) return 3;
    return -1;
}

// ports/surgeon-verdict surgeond_verdict(): ACT_NOTHING = install
// nothing (undecodable or LOCK record, or a bogus local action).
static int verdict_for(int action, int insn_len, int flags) {
    if (insn_len == 0 || insn_len > 15) return ACT_NOTHING;
    if (flags & 1) return ACT_NOTHING; // LOCK prefix: never ask
    if (action < 0 || action > 3) return ACT_NOTHING;
    return action;
}

static int install_rule(int fd, int action, uint64_t rip,
                        const uint8_t *insn, int insn_len) {
    uint8_t cmd[32] = {0};
    cmd[0] = 1; // add/replace rule
    cmd[1] = (uint8_t)action;
    cmd[2] = (uint8_t)insn_len;
    memcpy(cmd + 8, &rip, 8);
    memcpy(cmd + 16, insn, insn_len);
    return write(fd, cmd, sizeof cmd) == 32 ? 0 : -1;
}

// Op 7 (run-655): propose replacement bytes. The kernel validates
// (exact length, NOP/xor-idiom tiling, General skip-safe store,
// single site in .text) before installing; EINVAL = refused.
static int install_patch_rule(int fd, uint64_t rip, const uint8_t *insn,
                              int insn_len, const uint8_t *patch,
                              int patch_len) {
    uint8_t cmd[64] = {0};
    cmd[0] = 7; // add/replace patch-bytes rule
    cmd[1] = 2; // action patch
    cmd[2] = (uint8_t)insn_len;
    cmd[3] = (uint8_t)patch_len;
    memcpy(cmd + 8, &rip, 8);
    memcpy(cmd + 16, insn, insn_len);
    memcpy(cmd + 32, patch, patch_len);
    return write(fd, cmd, sizeof cmd) == 64 ? 0 : -1;
}

// The deterministic local proposal: xor eax,eax (31 c0, the
// zeroing idiom) + 0x90 sled to the exact instruction length.
// Distinct from the kernel's canonical multi-byte NOP fill, so a
// boot log / record proves whose bytes landed. Needs len >= 2.
static int build_local_patch(int insn_len, uint8_t *patch) {
    if (insn_len < 2 || insn_len > 15) return -1;
    patch[0] = 0x31;
    patch[1] = 0xC0;
    for (int i = 2; i < insn_len; i++) patch[i] = 0x90;
    return 0;
}

// Install one verdict (local or host). Returns 0 on success
// (including ACT_NOTHING), -1 with errno preserved on refusal.
static int install_verdict(int fd, int verdict, uint64_t rip,
                           const uint8_t *insn, int insn_len,
                           const uint8_t *patch) {
    if (verdict == ACT_NOTHING) return 0;
    if (verdict == 3) {
        uint8_t local[15];
        if (!patch) {
            if (build_local_patch(insn_len, local) != 0) {
                errno = EINVAL;
                return -1;
            }
            patch = local;
        }
        return install_patch_rule(fd, rip, insn, insn_len, patch,
                                  insn_len);
    }
    return install_rule(fd, verdict, rip, insn, insn_len);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Parse a hex string of exactly 2*len digits into out[len].
static int parse_hex(const char *s, uint8_t *out, int len) {
    if ((int)strlen(s) != 2 * len) return -1;
    for (int i = 0; i < len; i++) {
        int hi = hexval((uint8_t)s[2 * i]);
        int lo = hexval((uint8_t)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int load_policy(int fd, const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        printf("surgeond: cannot open policy %s: %s\n", path, strerror(errno));
        return -1;
    }
    char line[256];
    int installed = 0, lineno = 0;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == '\0') continue;
        char act[16], riphex[32], insnhex[64], patchhex[64] = {0};
        int fields = sscanf(p, "%15s %31s %63s %63s", act, riphex,
                            insnhex, patchhex);
        int action = fields >= 3 ? parse_action(act) : -1;
        if (fields < 3 || action < 0 ||
            (action == 3 && fields != 4) || (action != 3 && fields != 3)) {
            printf("surgeond: policy %s:%d: malformed line\n", path, lineno);
            fclose(f);
            return -1;
        }
        char *end = 0;
        uint64_t rip = strtoull(riphex, &end, 0);
        size_t hl = strlen(insnhex);
        if (!end || *end || hl == 0 || hl % 2 || hl > 30) {
            printf("surgeond: policy %s:%d: bad rip/insn\n", path, lineno);
            fclose(f);
            return -1;
        }
        uint8_t insn[15], patch[15];
        int insn_len = (int)(hl / 2);
        if (parse_hex(insnhex, insn, insn_len) != 0 ||
            (action == 3 && parse_hex(patchhex, patch, insn_len) != 0)) {
            printf("surgeond: policy %s:%d: bad hex\n", path, lineno);
            fclose(f);
            return -1;
        }
        if (install_verdict(fd, action, rip, insn, insn_len,
                            action == 3 ? patch : 0) != 0) {
            printf("surgeond: policy %s:%d: install failed: %s\n",
                   path, lineno, strerror(errno));
            fclose(f);
            return -1;
        }
        installed++;
    }
    fclose(f);
    printf("surgeond: installed %d static policy rule(s) from %s\n",
           installed, path);
    return 0;
}

// Host channel: forward the record, read one verdict line within
// the timeout. Returns the host verdict (0..3, patch filled for 3)
// or -1 for timeout/EOF/malformed — the caller falls back local.
// The reply is untrusted: shape-checked here, byte-validated by
// the kernel at install, re-validated at apply.
static int host_verdict(int hfd, const uint8_t *rec, int insn_len,
                        long timeout_ms, uint8_t *patch) {
    size_t sent = 0;
    while (sent < RECORD_LEN) {
        long w = write(hfd, rec + sent, RECORD_LEN - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    char line[128];
    size_t got = 0;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (got + 1 < sizeof line) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed = (now.tv_sec - t0.tv_sec) * 1000 +
                       (now.tv_nsec - t0.tv_nsec) / 1000000;
        long remain = timeout_ms - elapsed;
        if (remain <= 0) return -1; // timeout: fall back local
        struct pollfd pfd = {.fd = hfd, .events = POLLIN};
        int pr = poll(&pfd, 1, (int)remain);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) return -1;
        char c;
        long n = read(hfd, &c, 1);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            return -1;
        }
        if (n == 0) return -1; // EOF
        if (c == '\n') break;
        if (c != '\r') line[got++] = c;
    }
    line[got] = '\0';
    if (!strcmp(line, "kill")) return 0;
    if (!strcmp(line, "skip")) return 1;
    if (!strcmp(line, "patch")) return 2;
    if (!strncmp(line, "patch-bytes ", 12) &&
        parse_hex(line + 12, patch, insn_len) == 0)
        return 3;
    return -1; // malformed: fall back local
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    long once = 0;
    int action = 1; // skip
    const char *policy = 0;
    const char *host_path = 0;
    int host_fd = -1;
    long host_timeout_ms = 2000;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--once") && i + 1 < argc) {
            once = strtol(argv[++i], 0, 10);
            if (once <= 0) { printf("surgeond: --once needs N > 0\n"); return 2; }
        } else if (!strcmp(argv[i], "--action") && i + 1 < argc) {
            action = parse_action(argv[++i]);
            if (action < 0) { printf("surgeond: bad --action\n"); return 2; }
        } else if (!strcmp(argv[i], "--policy") && i + 1 < argc) {
            policy = argv[++i];
        } else if (!strcmp(argv[i], "--host") && i + 1 < argc) {
            host_path = argv[++i];
        } else if (!strcmp(argv[i], "--host-fd") && i + 1 < argc) {
            host_fd = (int)strtol(argv[++i], 0, 10);
            if (host_fd < 0) { printf("surgeond: bad --host-fd\n"); return 2; }
        } else if (!strcmp(argv[i], "--host-timeout-ms") && i + 1 < argc) {
            host_timeout_ms = strtol(argv[++i], 0, 10);
            if (host_timeout_ms <= 0) {
                printf("surgeond: bad --host-timeout-ms\n");
                return 2;
            }
        } else {
            printf("usage: surgeond [--once N] "
                   "[--action skip|patch|patch-bytes|kill] [--policy FILE] "
                   "[--host PATH | --host-fd N] [--host-timeout-ms N]\n");
            return 2;
        }
    }
    int fd = open("/dev/surgeon", O_RDWR);
    if (fd < 0) {
        printf("surgeond: open /dev/surgeon: %s\n", strerror(errno));
        return 1;
    }
    if (host_path) {
        host_fd = open(host_path, O_RDWR);
        if (host_fd < 0) {
            printf("surgeond: open host %s: %s\n", host_path,
                   strerror(errno));
            return 1;
        }
    }
    if (policy && load_policy(fd, policy) != 0) return 1;
    printf("surgeond: watching /dev/surgeon (action=%s%s%s)\n",
           action_name(action), once ? ", once" : "",
           host_fd >= 0 ? ", host" : "");
    long handled = 0;
    while (!once || handled < once) {
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        int pr = poll(&pfd, 1, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            printf("surgeond: poll: %s\n", strerror(errno));
            return 1;
        }
        if (!(pfd.revents & POLLIN)) continue;
        uint8_t rec[RECORD_LEN];
        long n = read(fd, rec, sizeof rec);
        if (n < 0) {
            if (errno == EAGAIN || errno == EINTR) continue;
            printf("surgeond: read: %s\n", strerror(errno));
            return 1;
        }
        if (n != RECORD_LEN) {
            printf("surgeond: short record %ld\n", n);
            return 1;
        }
        uint32_t magic;
        uint16_t ver, len;
        uint64_t seq, vec, rip, cr2, pid;
        memcpy(&magic, rec, 4);
        memcpy(&ver, rec + 4, 2);
        memcpy(&len, rec + 6, 2);
        memcpy(&seq, rec + 8, 8);
        memcpy(&vec, rec + 16, 8);
        memcpy(&rip, rec + 32, 8);
        memcpy(&cr2, rec + 40, 8);
        memcpy(&pid, rec + 48, 8);
        if (magic != RECORD_MAGIC || ver != 2 || len != RECORD_LEN) {
            printf("surgeond: bad record magic=%#x ver=%u len=%u\n",
                   magic, ver, len);
            return 1;
        }
        int taken = rec[56], insn_len = rec[57], flags = rec[59];
        char comm[17] = {0};
        memcpy(comm, rec + 75, 16);
        int local = verdict_for(action, insn_len, flags);
        int verdict = local;
        uint8_t patch[15] = {0};
        const uint8_t *patch_arg = 0;
        const char *source = "local";
        if (local != ACT_NOTHING && host_fd >= 0) {
            int hv = host_verdict(host_fd, rec, insn_len,
                                  host_timeout_ms, patch);
            if (hv >= 0) {
                verdict = hv;
                patch_arg = hv == 3 ? patch : 0;
                source = "host";
            } else {
                source = "host-fallback";
            }
        }
        printf("surgeond: seq=%llu vec=%llu rip=%#llx cr2=%#llx pid=%llu "
               "comm=%s taken=%s verdict=%s source=%s\n",
               (unsigned long long)seq, (unsigned long long)vec,
               (unsigned long long)rip, (unsigned long long)cr2,
               (unsigned long long)pid, comm,
               taken == 3 ? "patch-bytes" : action_name(taken),
               action_name(verdict), source);
        if (install_verdict(fd, verdict, rip, rec + 60, insn_len,
                            patch_arg) != 0) {
            int e = errno;
            // A host proposal the kernel refused (or a local
            // patch-bytes the site cannot take) falls back to the
            // local policy once; only a fallback failure is fatal.
            if (verdict != local || local == 3) {
                int fb = local == 3 ? 1 : local;
                printf("surgeond: verdict %s refused (%s), "
                       "falling back to %s\n",
                       action_name(verdict), strerror(e),
                       action_name(fb));
                if (install_verdict(fd, fb, rip, rec + 60, insn_len,
                                    0) != 0) {
                    printf("surgeond: fallback install: %s\n",
                           strerror(errno));
                    return 1;
                }
            } else {
                printf("surgeond: install rule: %s\n", strerror(e));
                return 1;
            }
        }
        handled++;
    }
    printf("surgeond: handled %ld record(s), exiting\n", handled);
    close(fd);
    return 0;
}
