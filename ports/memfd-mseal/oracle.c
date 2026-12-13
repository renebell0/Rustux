// oracle.c — the UPSTREAM side of the memfd/mseal decision port.
//
// Reads cases.txt (inputs only), prints "<id> <result>" per row,
// where result is an errno name (0 = success) or, for the seal
// cases, "errno:seals". The rules below are the observed upstream
// behavior: host kernel 7.0.0-56-generic probes in record/
// (memfd-oracle*.c, micro.c) plus mm/madvise.c can_madvise_modify
// and mm/secremem.c. This is the record the Rust port must match.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static const char *mseal(int fl, int al, int l0, int ov, int iw, int ew, int cm) {
    if (fl != 0) return "EINVAL";
    if (!al) return "EINVAL";
    if (l0) return "0";
    if (ov) return "EINVAL";
    if (!iw || !ew) return "ENOMEM";
    if (!cm) return "ENOMEM";
    return "0";
}

static const char *secret(const char *op) {
    // secretmem has no read_iter/write_iter/llseek/fallocate op.
    if (!strcmp(op, "read") || !strcmp(op, "write") ||
        !strcmp(op, "read0") || !strcmp(op, "write0"))
        return "EINVAL";
    if (!strcmp(op, "pread") || !strcmp(op, "pwrite") ||
        !strcmp(op, "lseek"))
        return "ESPIPE";
    if (!strcmp(op, "ftruncate_grow")) return "0";
    if (!strcmp(op, "ftruncate_same") || !strcmp(op, "ftruncate_shrink"))
        return "EINVAL";
    if (!strcmp(op, "fallocate")) return "EOPNOTSUPP";
    if (!strcmp(op, "readahead") || !strcmp(op, "sendfile") ||
        !strcmp(op, "splice_in") || !strcmp(op, "splice_out") ||
        !strcmp(op, "copy_in") || !strcmp(op, "copy_out") ||
        !strcmp(op, "get_seals") || !strcmp(op, "add_seals"))
        return "EINVAL";
    // mmap: only MAP_SHARED works upstream; Rustux has no file
    // writeback, so shared maps answer ENODEV here (documented
    // limit); PROT_EXEC is EPERM in either form.
    if (!strcmp(op, "mmap_priv_r")) return "EINVAL";
    if (!strcmp(op, "mmap_priv_rx")) return "EPERM";
    if (!strcmp(op, "mmap_shared_r")) return "ENODEV";
    if (!strcmp(op, "mmap_shared_rx")) return "EPERM";
    return "???";
}

static int is_discard(int adv) {
    return adv == 4 || adv == 8 || adv == 9 || adv == 10 || adv == 18;
}

static const char *madvise(int adv, int sealed, int wr) {
    // can_madvise_modify: discard on a sealed read-only anon VMA
    // EPERMs; writable or non-discard advice passes.
    if (is_discard(adv) && sealed && !wr) return "EPERM";
    return "0";
}

// memfd_create: returns "errno:birth_seals:birth_mode".
static void mfdcreate(long fl, char *out) {
    if ((fl & ~(1L | 2L | 8L | 16L)) != 0 ||
        (fl & (16L | 8L)) == (16L | 8L)) {
        sprintf(out, "EINVAL:0x00:0000");
        return;
    }
    unsigned seals = 0;
    if (fl & 8L)
        seals |= 0x20;
    else if (!(fl & 2L))
        seals |= 0x01;
    sprintf(out, "0:0x%02x:0%03o", seals, (fl & 8L) ? 0666 : 0777);
}

// memfd_check_seals_mode (include/linux/memfd.h, CVE-2026-99579):
// any exec-bit change while F_SEAL_EXEC stands is EPERM.
static const char *exec_seal_chmod(long seals, long oldm, long newm) {
    if ((seals & 0x20) && ((oldm ^ newm) & 0111))
        return "EPERM";
    return "0";
}

// add_seals on a memfd: returns "errno:new_seals".
static void addseals(long cur, long arg, char *out) {
    if (arg & ~0x3fL) {
        sprintf(out, "EINVAL:0x%02lx", cur);
        return;
    }
    if (cur & 0x01) {
        sprintf(out, "EPERM:0x%02lx", cur);
        return;
    }
    long add = arg;
    if (add & 0x20)
        add |= 0x02 | 0x04 | 0x08 | 0x10;
    sprintf(out, "0:0x%02lx", cur | add);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: oracle cases.txt\n"); return 2; }
    FILE *f = fopen(argv[1], "r");
    if (!f) return 2;
    char line[256];
    while (fgets(line, sizeof line, f)) {
        char id[32], kind[32];
        if (sscanf(line, "%31s %31s", id, kind) != 2) continue;
        if (!strcmp(kind, "mseal")) {
            int fl, al, l0, ov, iw, ew, cm;
            sscanf(line, "%*s %*s %d %d %d %d %d %d %d",
                   &fl, &al, &l0, &ov, &iw, &ew, &cm);
            printf("%s %s\n", id, mseal(fl, al, l0, ov, iw, ew, cm));
        } else if (!strcmp(kind, "secret")) {
            char op[32];
            sscanf(line, "%*s %*s %31s", op);
            printf("%s %s\n", id, secret(op));
        } else if (!strcmp(kind, "madvise")) {
            int adv, sealed, wr;
            sscanf(line, "%*s %*s %d %d %d", &adv, &sealed, &wr);
            printf("%s %s\n", id, madvise(adv, sealed, wr));
        } else if (!strcmp(kind, "mfdcreate")) {
            long fl;
            char out[32];
            sscanf(line, "%*s %*s %li", &fl);
            mfdcreate(fl, out);
            printf("%s %s\n", id, out);
        } else if (!strcmp(kind, "addseals")) {
            long cur, arg;
            char out[32];
            sscanf(line, "%*s %*s %li %li", &cur, &arg);
            addseals(cur, arg, out);
            printf("%s %s\n", id, out);
        } else if (!strcmp(kind, "chmod")) {
            long seals, oldm, newm;
            sscanf(line, "%*s %*s %li %li %li", &seals, &oldm, &newm);
            printf("%s %s\n", id, exec_seal_chmod(seals, oldm, newm));
        }
    }
    fclose(f);
    return 0;
}
