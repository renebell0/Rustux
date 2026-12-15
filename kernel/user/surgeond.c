// surgeond — Ring 0 Surgeon verdict daemon (Phase D, deterministic
// cut, run-647). Decisions in userspace, mechanism in kernel: the
// daemon poll()s /dev/surgeon, reads CrashRecord v2s, and installs
// byte-exact policy rules (rip + expected insn bytes) back through
// the channel. The kernel whitelist (plain store, General class, no
// LOCK, not frame-relative) remains the enforcement boundary — a
// verdict can never unlock an action the instruction class forbids,
// and an explicit KILL rule is a deny verdict that overrides even
// an armed one-shot test mode.
//
// This is deliberately the dumb policy daemon first (docs/
// ring0-surgeon.md Phase C/D): no model, no serial host channel.
// The verdict table is ports/surgeon-verdict's surgeond_verdict:
// install the configured action only for decodable (1..15 byte),
// non-LOCK records; otherwise log and install nothing.
//
// Usage: surgeond [--once N] [--action skip|patch|kill]
//                 [--policy FILE]
//   --once N       exit 0 after handling N records (default: run
//                  forever; N is how surgeontest drives it)
//   --action A     verdict installed per record (default skip)
//   --policy FILE  static rules installed at startup, one per line:
//                  "skip|patch|kill <rip-hex> <insn-hex>"
//                  ('#' comments and blank lines ignored)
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

#define RECORD_LEN 256
#define RECORD_MAGIC 0x53555247u

static const char *action_name(int a) {
    return a == 0 ? "kill" : a == 1 ? "skip" : a == 2 ? "patch" : "none";
}
static int parse_action(const char *s) {
    if (!strcmp(s, "kill")) return 0;
    if (!strcmp(s, "skip")) return 1;
    if (!strcmp(s, "patch")) return 2;
    return -1;
}

// ports/surgeon-verdict surgeond_verdict(): 3 = install nothing.
static int verdict_for(int action, int insn_len, int flags) {
    if (insn_len == 0 || insn_len > 15) return 3;
    if (flags & 1) return 3; // LOCK prefix: never ask
    if (action < 0 || action > 2) return 3;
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
        char act[16], riphex[32], insnhex[64];
        if (sscanf(p, "%15s %31s %63s", act, riphex, insnhex) != 3) {
            printf("surgeond: policy %s:%d: malformed line\n", path, lineno);
            fclose(f);
            return -1;
        }
        int action = parse_action(act);
        char *end = 0;
        uint64_t rip = strtoull(riphex, &end, 0);
        size_t hl = strlen(insnhex);
        if (action < 0 || !end || *end || hl == 0 || hl % 2 || hl > 30) {
            printf("surgeond: policy %s:%d: bad action/rip/insn\n", path, lineno);
            fclose(f);
            return -1;
        }
        uint8_t insn[15];
        int ok = 1;
        for (size_t i = 0; i < hl / 2; i++) {
            char b[3] = {insnhex[2 * i], insnhex[2 * i + 1], 0};
            char *e2 = 0;
            long v = strtol(b, &e2, 16);
            if (!e2 || *e2) { ok = 0; break; }
            insn[i] = (uint8_t)v;
        }
        if (!ok || install_rule(fd, action, rip, insn, (int)(hl / 2)) != 0) {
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

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    long once = 0;
    int action = 1; // skip
    const char *policy = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--once") && i + 1 < argc) {
            once = strtol(argv[++i], 0, 10);
            if (once <= 0) { printf("surgeond: --once needs N > 0\n"); return 2; }
        } else if (!strcmp(argv[i], "--action") && i + 1 < argc) {
            action = parse_action(argv[++i]);
            if (action < 0) { printf("surgeond: bad --action\n"); return 2; }
        } else if (!strcmp(argv[i], "--policy") && i + 1 < argc) {
            policy = argv[++i];
        } else {
            printf("usage: surgeond [--once N] [--action skip|patch|kill] "
                   "[--policy FILE]\n");
            return 2;
        }
    }
    int fd = open("/dev/surgeon", O_RDWR);
    if (fd < 0) {
        printf("surgeond: open /dev/surgeon: %s\n", strerror(errno));
        return 1;
    }
    if (policy && load_policy(fd, policy) != 0) return 1;
    printf("surgeond: watching /dev/surgeon (action=%s%s)\n",
           action_name(action), once ? ", once" : "");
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
        int verdict = verdict_for(action, insn_len, flags);
        printf("surgeond: seq=%llu vec=%llu rip=%#llx cr2=%#llx pid=%llu "
               "comm=%s taken=%s verdict=%s\n",
               (unsigned long long)seq, (unsigned long long)vec,
               (unsigned long long)rip, (unsigned long long)cr2,
               (unsigned long long)pid, comm, action_name(taken),
               action_name(verdict));
        if (verdict != 3 &&
            install_rule(fd, verdict, rip, rec + 60, insn_len) != 0) {
            printf("surgeond: install rule: %s\n", strerror(errno));
            return 1;
        }
        handled++;
    }
    printf("surgeond: handled %ld record(s), exiting\n", handled);
    close(fd);
    return 0;
}
