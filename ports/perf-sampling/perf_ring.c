/* perf_ring.c — C reference for the perf_event sampling ring.
 * Pure functions, no kernel deps. The Rust port
 * (rust/wrappers-rs/src/port.rs) mirrors this file function
 * for function; `rust-anything diff` replays the digest
 * harness (wrappers.c) against both. */
#include "perf_ring.h"

#include <string.h>

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put64(uint8_t *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (i * 8));
    }
}

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t perf_sample_size(uint32_t sample_type, int sample_id_all) {
    uint32_t n;
    if (sample_type & ~PS_SUPPORTED) {
        return 0;
    }
    n = 8; /* perf_event_header */
    if (sample_type & PS_IP) {
        n += 8;
    }
    if (sample_type & PS_TID) {
        n += 8;
    }
    if (sample_type & PS_TIME) {
        n += 8;
    }
    if (sample_type & PS_ADDR) {
        n += 8;
    }
    if (sample_type & PS_ID) {
        n += 8;
    }
    if (sample_type & PS_STREAM_ID) {
        n += 8;
    }
    if (sample_type & PS_CPU) {
        n += 8;
    }
    if (sample_type & PS_PERIOD) {
        n += 8;
    }
    if (sample_id_all) {
        n += 8;
    }
    return n;
}

uint32_t perf_encode_sample(uint8_t *out, uint32_t cap, uint32_t sample_type,
                            int sample_id_all, const perf_sample_t *s) {
    uint32_t n = perf_sample_size(sample_type, sample_id_all);
    uint32_t off;
    if (n == 0 || cap < n) {
        return 0;
    }
    put32(out + 0, PERF_RECORD_SAMPLE);
    put16(out + 4, s->misc);
    put16(out + 6, (uint16_t)n);
    off = 8;
    if (sample_type & PS_IP) {
        put64(out + off, s->ip);
        off += 8;
    }
    if (sample_type & PS_TID) {
        put32(out + off, s->pid);
        put32(out + off + 4, s->tid);
        off += 8;
    }
    if (sample_type & PS_TIME) {
        put64(out + off, s->time);
        off += 8;
    }
    if (sample_type & PS_ADDR) {
        put64(out + off, s->addr);
        off += 8;
    }
    if (sample_type & PS_ID) {
        put64(out + off, s->id);
        off += 8;
    }
    if (sample_type & PS_STREAM_ID) {
        put64(out + off, s->stream_id);
        off += 8;
    }
    if (sample_type & PS_CPU) {
        put32(out + off, s->cpu);
        put32(out + off + 4, 0); /* reserved */
        off += 8;
    }
    if (sample_type & PS_PERIOD) {
        put64(out + off, s->period);
        off += 8;
    }
    if (sample_id_all) {
        put64(out + off, s->id);
        off += 8;
    }
    return off; /* == n */
}

uint32_t perf_encode_lost(uint8_t *out, uint32_t cap, uint64_t id,
                          uint64_t lost) {
    if (cap < 24) {
        return 0;
    }
    put32(out + 0, PERF_RECORD_LOST);
    put16(out + 4, 0);
    put16(out + 6, 24);
    put64(out + 8, id);
    put64(out + 16, lost);
    return 24;
}

int perf_ring_reserve(uint64_t head, uint64_t tail, uint64_t data_size,
                      uint32_t rec_len, uint64_t *out_head,
                      uint32_t *out_gap) {
    uint64_t off, base, gap;
    if (data_size == 0 || (data_size & (data_size - 1)) != 0) {
        return 0;
    }
    if (rec_len == 0 || rec_len > data_size) {
        return 0;
    }
    if (head < tail) {
        return 0;
    }
    off = head & (data_size - 1);
    gap = 0;
    base = head;
    if (off + rec_len > data_size) {
        /* Wrap: skip the tail-end gap (perf_ring_put zeroes it)
         * so the record starts at offset 0. Without the wrap the
         * ring would wedge: a head parked at an offset where the
         * next record straddles could never advance again. */
        gap = data_size - off;
        base = head + gap;
    }
    if (base - tail + rec_len > data_size) {
        return 0; /* ring full even after wrapping: drop, count lost */
    }
    *out_head = base + rec_len;
    *out_gap = (uint32_t)gap;
    return 1;
}

void perf_ring_put(uint8_t *data, uint64_t data_size, uint64_t head,
                   const uint8_t *rec, uint32_t rec_len, uint32_t gap) {
    uint64_t off = head & (data_size - 1);
    if (gap > 0) {
        /* off + gap == data_size by construction of reserve. */
        memset(data + off, 0, gap);
        off = 0;
    }
    memcpy(data + off, rec, rec_len);
}

uint32_t perf_ring_peek(const uint8_t *data, uint64_t data_size,
                        uint64_t tail, uint64_t head) {
    uint64_t off;
    uint16_t size;
    uint32_t type;
    if (head <= tail || data_size == 0) {
        return 0;
    }
    if (head - tail < 8) {
        return 0; /* partial header */
    }
    off = tail & (data_size - 1);
    if (off + 8 > data_size) {
        return 0; /* header would straddle: no record starts here */
    }
    type = (uint32_t)data[off] | ((uint32_t)data[off + 1] << 8) |
           ((uint32_t)data[off + 2] << 16) | ((uint32_t)data[off + 3] << 24);
    if (type != PERF_RECORD_SAMPLE && type != PERF_RECORD_LOST) {
        return 0; /* zero gap / corrupt header */
    }
    size = get16(data + off + 6);
    if (size < 8 || size > data_size) {
        return 0;
    }
    if (off + size > data_size) {
        return 0; /* record would straddle: writer never emits these */
    }
    if (head - tail < size) {
        return 0; /* partial record */
    }
    return size;
}

int perf_ring_is_gap(const uint8_t *data, uint64_t data_size,
                     uint64_t tail, uint64_t head) {
    uint64_t off;
    int i;
    if (head <= tail || data_size == 0) {
        return 0;
    }
    off = tail & (data_size - 1);
    if (off + 8 > data_size) {
        return 1; /* no header fits here: must be the ring end */
    }
    for (i = 0; i < 8; i++) {
        if (data[off + i] != 0) {
            return 0;
        }
    }
    return 1;
}

uint64_t perf_ring_skip_gap(uint64_t tail, uint64_t data_size) {
    uint64_t off = tail & (data_size - 1);
    return tail + (data_size - off);
}

void perf_mmap_page_init(uint8_t page[4096], uint32_t data_pages) {
    memset(page, 0, 4096);
    put32(page + 0, 1); /* version */
    put32(page + 72, 4096); /* size */
    put64(page + 1040, 4096); /* data_offset */
    put64(page + 1048, (uint64_t)data_pages * 4096); /* data_size */
}
