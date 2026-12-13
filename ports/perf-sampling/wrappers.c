/* Digest harness for the perf-sampling port: a deterministic
 * PRNG-driven op sequence (emit samples with random
 * sample_types, consume records like the userspace reader,
 * flush LOST records, re-init the mmap page) over the C
 * reference in perf_ring.c. The Rust port
 * (rust/wrappers-rs/src/lib.rs + port.rs) replays the
 * identical sequence; `rust-anything diff` compares digests.
 * The ring protocol is wrap-with-zero-gap: a record that
 * would cross the ring end wraps the head to the next ring
 * start (gap zeroed, reader skips it); a record that does
 * not fit even after wrapping is dropped and counted as lost
 * (see perf_ring.h). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "perf_ring.h"

static uint64_t xs;
static uint64_t fnv;

static uint64_t xnext(void) {
    xs ^= xs << 13;
    xs ^= xs >> 7;
    xs ^= xs << 17;
    return xs;
}

static void fold_byte(uint8_t b) {
    fnv ^= b;
    fnv *= 1099511628211ULL;
}

static void fold_u64(uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) {
        fold_byte((uint8_t)(v >> (i * 8)));
    }
}

static void fold_buf(const uint8_t *p, uint64_t n) {
    uint64_t i;
    for (i = 0; i < n; i++) {
        fold_byte(p[i]);
    }
}

/* One digest case: seed drives the PRNG, nops_i the op count,
 * seed2 the event id / stream id. */
uint64_t wrap_perf_seq(int64_t seed, int64_t nops_i, int64_t seed2) {
    uint32_t pages = 1u << (uint32_t)(seed & 3); /* 1/2/4/8 pages */
    uint64_t data_size = (uint64_t)pages * 4096;
    uint8_t *data = (uint8_t *)calloc(1, (size_t)data_size);
    uint8_t page[4096];
    uint8_t rec[256];
    uint64_t head = 0, tail = 0, lost_pending = 0;
    uint64_t written = 0, dropped = 0, time_now = 1000;
    uint32_t sample_type = PS_IP | PS_TID | PS_TIME;
    int sample_id_all = 0;
    uint64_t ev_id = (uint64_t)(seed2 == 0 ? 42 : seed2);
    int64_t nops = nops_i < 0 ? 0 : (nops_i > 512 ? 512 : nops_i);
    int64_t i;
    if (!data) {
        return 0;
    }
    xs = (uint64_t)seed ^ (uint64_t)seed2 ^ 0x9e3779b97f4a7c15ULL;
    if (xs == 0) {
        xs = 0x9e3779b97f4a7c15ULL;
    }
    fnv = 14695981039346656037ULL;
    perf_mmap_page_init(page, pages);

    for (i = 0; i < nops; i++) {
        uint64_t r = xnext() % 10;
        if (r <= 5) {
            /* Emit one sample (sometimes with an invalid type). */
            perf_sample_t s;
            uint32_t n;
            uint32_t t = sample_type;
            if ((xnext() % 8) == 0) {
                t |= PERF_SAMPLE_CALLCHAIN; /* invalid -> size 0 */
            }
            s.ip = xnext();
            s.pid = (uint32_t)xnext();
            s.tid = (uint32_t)xnext();
            time_now += xnext() % 1000000;
            s.time = time_now;
            s.addr = xnext();
            s.id = ev_id;
            s.stream_id = ev_id;
            s.cpu = (uint32_t)(xnext() % 2);
            s.period = 1000 + (xnext() % 1000000);
            s.misc = (uint16_t)((xnext() % 2) ? PERF_MISC_USER
                                               : PERF_MISC_KERNEL);
            /* Flush a pending LOST first, like the kernel does. */
            if (lost_pending > 0) {
                uint32_t ln = perf_encode_lost(rec, sizeof(rec), ev_id,
                                               lost_pending);
                uint64_t nh;
                uint32_t gap;
                if (perf_ring_reserve(head, tail, data_size, ln, &nh,
                                      &gap)) {
                    perf_ring_put(data, data_size, head, rec, ln, gap);
                    head = nh;
                    lost_pending = 0;
                }
            }
            n = perf_encode_sample(rec, sizeof(rec), t, sample_id_all,
                                   &s);
            if (n == 0) {
                dropped++;
            } else {
                uint64_t nh;
                uint32_t gap;
                if (perf_ring_reserve(head, tail, data_size, n, &nh,
                                      &gap)) {
                    perf_ring_put(data, data_size, head, rec, n, gap);
                    head = nh;
                    written++;
                } else {
                    lost_pending++;
                    dropped++;
                }
            }
        } else if (r == 6) {
            /* Consume one record, skipping zero gaps. */
            uint32_t sz = perf_ring_peek(data, data_size, tail, head);
            if (sz == 0 && head > tail &&
                perf_ring_is_gap(data, data_size, tail, head)) {
                tail = perf_ring_skip_gap(tail, data_size);
                sz = perf_ring_peek(data, data_size, tail, head);
            }
            if (sz > 0) {
                tail += sz;
            }
        } else if (r == 7) {
            /* Drain everything available. */
            uint32_t sz;
            int guard = 0;
            while (head > tail && guard++ < 1000) {
                sz = perf_ring_peek(data, data_size, tail, head);
                if (sz == 0) {
                    if (perf_ring_is_gap(data, data_size, tail, head)) {
                        tail = perf_ring_skip_gap(tail, data_size);
                        continue;
                    }
                    break;
                }
                tail += sz;
            }
        } else if (r == 8) {
            /* Re-init the mmap page (data ring untouched). */
            perf_mmap_page_init(page, pages);
        } else {
            /* Change the sample mix / toggle id_all. */
            uint32_t bits = 0;
            if (xnext() % 2) {
                bits |= PS_IP;
            }
            if (xnext() % 2) {
                bits |= PS_TID;
            }
            if (xnext() % 2) {
                bits |= PS_TIME;
            }
            if (xnext() % 2) {
                bits |= PS_ADDR;
            }
            if (xnext() % 2) {
                bits |= PS_ID;
            }
            if (xnext() % 2) {
                bits |= PS_STREAM_ID;
            }
            if (xnext() % 2) {
                bits |= PS_CPU;
            }
            if (xnext() % 2) {
                bits |= PS_PERIOD;
            }
            sample_type = bits;
            sample_id_all = (int)(xnext() % 2);
        }
    }
    fold_buf(data, data_size);
    fold_buf(page, 4096);
    fold_u64(head);
    fold_u64(tail);
    fold_u64(lost_pending);
    fold_u64(written);
    fold_u64(dropped);
    free(data);
    return fnv;
}
