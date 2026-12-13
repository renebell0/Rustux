/* ref_evdev.c — independent C implementation of the evdev model
 * specified in ports/evdev/README.md (framing, key/LED state,
 * repeat, grab, read chunking, bit queries, keycode map).
 *
 * Written from the spec summary, NOT by translating the kernel
 * Rust. Reads the op stream (cases.txt) on stdin, prints one
 * result line per op on stdout; diff.py compares against the
 * Python model's expected.txt. Op grammar (one per line):
 *   PS2 <code> <val> | VIN <ty> <code> <val> | VIN_SYNC
 *   READ <len> <pid> <nb|blk> | FIONREAD <pid>
 *   GRAB <pid> <arg> | DIE <pid> | KEYSTATE | LED
 *   BIT <ev> <len> | REPGET | REPSET <d> <p> | KEYCODE <sc>
 *   WRITE <n> + n lines REC <ty> <code> <val> | WRITE_BAD_LEN
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CAP 128
#define KEY_MAX 0x2ff
#define LED_MAX 0x0f

static unsigned char ring_ty[CAP], ring_code_hi[CAP];
/* records: sec,usec,ty,code,val — kept in parallel arrays */
static long r_sec[CAP], r_usec[CAP];
static int r_ty[CAP], r_code[CAP], r_val[CAP];
static int r_len;
static long tick_ctr;
static unsigned char keybits_state[96];
static int led_state;
static unsigned int rep_d = 250, rep_p = 33;
static int grab_owner;
static int need_syn;

static const unsigned char EVBITS[4] = {0x03, 0, 0x12, 0};
static const unsigned char LEDBITS[2] = {0x07, 0};

static void keybits_default(unsigned char *b) {
    static const int ranges[][2] = {{1, 0x46}, {0x57, 0x58}, {96, 111}, {125, 126}};
    int i, c;
    memset(b, 0, 96);
    for (i = 0; i < 4; i++)
        for (c = ranges[i][0]; c <= ranges[i][1]; c++)
            b[c / 8] |= (unsigned char)(1u << (c % 8));
}

static void key_set(int code, int val) {
    if (code > KEY_MAX) return;
    if (val == 0) keybits_state[code / 8] &= (unsigned char)~(1u << (code % 8));
    else keybits_state[code / 8] |= (unsigned char)(1u << (code % 8));
}

static int push_rec(int ty, int code, int val) {
    long t;
    if (r_len >= CAP) return 0;
    t = tick_ctr++;
    r_sec[r_len] = t / 100;
    r_usec[r_len] = (t % 100) * 10000;
    r_ty[r_len] = ty;
    r_code[r_len] = code;
    r_val[r_len] = val;
    r_len++;
    return 1;
}

static const char *ps2(int code, int val) {
    if (r_len + 2 > CAP) return "drop";
    key_set(code, val);
    push_rec(1, code, val);
    push_rec(0, 0, 0);
    return "ok";
}

static const char *ext(int ty, int code, int val) {
    switch (ty) {
    case 1:
        if (code > KEY_MAX || val < 0 || val > 2) return "drop";
        key_set(code, val);
        push_rec(1, code, val);
        need_syn = 1;
        break;
    case 0:
        if (code > 2) return "drop";
        push_rec(0, code, 0);
        need_syn = 0;
        break;
    case 4:
        push_rec(4, code, val);
        need_syn = 1;
        break;
    case 0x11:
        if (code > LED_MAX || val < 0 || val > 1) return "drop";
        if (val) led_state |= 1 << code;
        else led_state &= ~(1 << code);
        push_rec(0x11, code, val);
        need_syn = 1;
        break;
    default:
        return "drop";
    }
    return "ok";
}

static int keycode(int sc) {
    static const int e0[][2] = {{0x1c, 96}, {0x1d, 97}, {0x35, 98}, {0x38, 100},
        {0x47, 102}, {0x48, 103}, {0x49, 104}, {0x4b, 105}, {0x4d, 106},
        {0x4f, 107}, {0x50, 108}, {0x51, 109}, {0x52, 110}, {0x53, 111},
        {0x5b, 125}, {0x5c, 126}};
    int i, c;
    if (sc & 0x100) {
        c = sc & 0xff;
        for (i = 0; i < 16; i++)
            if (e0[i][0] == c) return e0[i][1];
        return -1;
    }
    c = sc & 0xff;
    if ((c >= 1 && c <= 0x46) || (c >= 0x57 && c <= 0x58)) return c;
    return -1;
}

static void print_hex(const unsigned char *b, int n) {
    int i;
    for (i = 0; i < n; i++) printf("%02x", b[i]);
}

int main(void) {
    char line[256];
    while (fgets(line, sizeof(line), stdin)) {
        char op[32];
        if (sscanf(line, "%31s", op) != 1) continue;
        if (!strcmp(op, "PS2")) {
            int c, v;
            sscanf(line, "%*s %d %d", &c, &v);
            puts(ps2(c, v));
        } else if (!strcmp(op, "VIN")) {
            int t, c, v;
            sscanf(line, "%*s %d %d %d", &t, &c, &v);
            puts(ext(t, c, v));
        } else if (!strcmp(op, "VIN_SYNC")) {
            if (need_syn) {
                push_rec(0, 0, 0);
                need_syn = 0;
            }
            puts("ok");
        } else if (!strcmp(op, "READ")) {
            int len, pid, nb = 0, n, i, j;
            char mode[8];
            sscanf(line, "%*s %d %d %7s", &len, &pid, mode);
            nb = !strcmp(mode, "nb");
            if (len < 24) {
                puts("EINVAL");
                continue;
            }
            if (grab_owner != 0 && grab_owner != pid) {
                puts(nb ? "EAGAIN" : "BLOCK");
                continue;
            }
            n = len / 24;
            if (n > r_len) n = r_len;
            if (n == 0) {
                puts(nb ? "EAGAIN" : "BLOCK");
                continue;
            }
            printf("OK %d", n * 24);
            for (i = 0; i < n; i++)
                printf(" %ld,%ld,%d,%d,%d", r_sec[i], r_usec[i], r_ty[i], r_code[i], r_val[i]);
            printf("\n");
            memmove(r_sec, r_sec + n, (r_len - n) * sizeof(long));
            memmove(r_usec, r_usec + n, (r_len - n) * sizeof(long));
            memmove(r_ty, r_ty + n, (r_len - n) * sizeof(int));
            memmove(r_code, r_code + n, (r_len - n) * sizeof(int));
            memmove(r_val, r_val + n, (r_len - n) * sizeof(int));
            r_len -= n;
            (void)j;
        } else if (!strcmp(op, "FIONREAD")) {
            int pid;
            sscanf(line, "%*s %d", &pid);
            printf("%d\n", (grab_owner != 0 && grab_owner != pid) ? 0 : r_len * 24);
        } else if (!strcmp(op, "GRAB")) {
            int pid, arg;
            sscanf(line, "%*s %d %d", &pid, &arg);
            if (arg == 1) {
                if (grab_owner != 0 && grab_owner != pid) puts("EBUSY");
                else { grab_owner = pid; puts("ok"); }
            } else if (arg == 0) {
                if (grab_owner != 0 && grab_owner != pid) puts("EINVAL");
                else { grab_owner = 0; puts("ok"); }
            } else puts("EINVAL");
        } else if (!strcmp(op, "DIE")) {
            int pid;
            sscanf(line, "%*s %d", &pid);
            if (grab_owner == pid) grab_owner = 0;
            puts("ok");
        } else if (!strcmp(op, "KEYSTATE")) {
            print_hex(keybits_state, 96);
            printf("\n");
        } else if (!strcmp(op, "LED")) {
            printf("%02x\n", led_state);
        } else if (!strcmp(op, "BIT")) {
            int ev, len, i;
            unsigned char kb[96];
            sscanf(line, "%*s %d %d", &ev, &len);
            if (ev > 0x1f) {
                puts("EINVAL");
                continue;
            }
            if (ev == 0) print_hex(EVBITS, len < 4 ? len : 4);
            else if (ev == 1) {
                keybits_default(kb);
                print_hex(kb, len < 96 ? len : 96);
            } else if (ev == 0x11) print_hex(LEDBITS, len < 2 ? len : 2);
            else if (ev == 0x14) {
                static const unsigned char rb[4] = {0x03, 0, 0, 0};
                print_hex(rb, len < 4 ? len : 4);
            } else
                for (i = 0; i < len; i++) printf("00");
            printf("\n");
        } else if (!strcmp(op, "REPGET")) {
            printf("%u %u\n", rep_d, rep_p);
        } else if (!strcmp(op, "REPSET")) {
            unsigned int d, p;
            sscanf(line, "%*s %u %u", &d, &p);
            rep_d = d;
            rep_p = p;
            puts("ok");
        } else if (!strcmp(op, "KEYCODE")) {
            int sc, kc;
            sscanf(line, "%*s %d", &sc);
            kc = keycode(sc);
            if (kc < 0) puts("EINVAL");
            else printf("%d\n", kc);
        } else if (!strcmp(op, "WRITE")) {
            int n, i, bad = 0;
            sscanf(line, "%*s %d", &n);
            for (i = 0; i < n; i++) {
                char rl[256];
                int ty, c, v;
                if (!fgets(rl, sizeof(rl), stdin)) { bad = 1; break; }
                sscanf(rl, "%*s %d %d %d", &ty, &c, &v);
                if (bad) continue;
                if (ty == 0) {
                    if (c > 2) { bad = 1; continue; }
                    ext(0, c, 0);
                } else if (ty == 1) {
                    if (c > KEY_MAX || v < 0 || v > 2) { bad = 1; continue; }
                    ext(1, c, v);
                } else if (ty == 0x11) {
                    if (c > LED_MAX || v < 0 || v > 1) { bad = 1; continue; }
                    ext(0x11, c, v);
                } else if (ty == 4) {
                    ext(4, c, v);
                } else bad = 1;
            }
            puts(bad ? "EINVAL" : "ok");
        } else if (!strcmp(op, "WRITE_BAD_LEN")) {
            puts("EINVAL");
        } else if (!strcmp(op, "REC")) {
            /* consumed by the WRITE branch; never standalone */
            puts("ok");
        }
    }
    (void)ring_ty;
    (void)ring_code_hi;
    return 0;
}
