/* selftest for the perf_ring C reference.
 * 1) uapi ground truth: struct offsets from linux/perf_event.h
 *    (host-record.txt) — the mmap page and sample field order.
 * 2) Fixed table checks: exact record bytes, ring fit/peek rules,
 *    mmap-page init, wrap + lost round-trips.
 * Exit 0 = all pass. Run: gcc -O2 -o /tmp/perf_ring_selftest
 * selftest.c && /tmp/perf_ring_selftest */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <linux/perf_event.h>
#include "perf_ring.h"

static int fails;

#define CHECK(c, ...) do { \
    if (!(c)) { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

int main(void) {
    /* --- uapi ground truth -------------------------------------- */
    CHECK(sizeof(struct perf_event_mmap_page) == 1088,
          "mmap_page sizeof 1088 (got %zu)",
          sizeof(struct perf_event_mmap_page));
    CHECK(offsetof(struct perf_event_mmap_page, data_head) == 1024,
          "data_head @1024");
    CHECK(offsetof(struct perf_event_mmap_page, data_tail) == 1032,
          "data_tail @1032");
    CHECK(offsetof(struct perf_event_mmap_page, data_offset) == 1040,
          "data_offset @1040");
    CHECK(offsetof(struct perf_event_mmap_page, data_size) == 1048,
          "data_size @1048");
    CHECK(sizeof(struct perf_event_attr) == 136,
          "attr sizeof 136 (got %zu)", sizeof(struct perf_event_attr));
    CHECK(offsetof(struct perf_event_attr, wakeup_events) == 48,
          "wakeup_events @48");
    CHECK(offsetof(struct perf_event_attr, sig_data) == 120,
          "sig_data @120");
    CHECK(PERF_SAMPLE_IP == 1 && PERF_SAMPLE_TID == 2 &&
          PERF_SAMPLE_TIME == 4 && PERF_SAMPLE_ADDR == 8 &&
          PERF_SAMPLE_ID == 64 && PERF_SAMPLE_STREAM_ID == 512 &&
          PERF_SAMPLE_CPU == 128 && PERF_SAMPLE_PERIOD == 256,
          "sample bits");
    CHECK(PERF_RECORD_SAMPLE == 9 && PERF_RECORD_LOST == 2,
          "record types");
    CHECK(PERF_RECORD_MISC_USER == 2 && PERF_RECORD_MISC_KERNEL == 1,
          "misc bits");

    /* --- sample sizes ------------------------------------------- */
    CHECK(perf_sample_size(0, 0) == 8, "empty type -> header only");
    CHECK(perf_sample_size(PS_IP | PS_TID | PS_TIME | PS_CPU |
                           PS_PERIOD | PS_ID, 0) == 56,
          "6 fields -> 56");
    CHECK(perf_sample_size(PS_IP | PS_TID | PS_TIME | PS_ADDR |
                           PS_ID | PS_STREAM_ID | PS_CPU | PS_PERIOD,
                           0) == 72,
          "all 8 fields -> 72");
    CHECK(perf_sample_size(PS_IP, 1) == 24, "ip + id_all -> 24");
    CHECK(perf_sample_size(PS_IP | PERF_SAMPLE_CALLCHAIN, 0) == 0,
          "callchain -> unsupported (0)");
    CHECK(perf_sample_size(PS_IP | PERF_SAMPLE_RAW, 0) == 0,
          "raw -> unsupported (0)");

    /* --- exact sample encoding ---------------------------------- */
    {
        /* type IP|TID|TIME|ID|CPU|PERIOD, misc=USER. Hand-computed:
         * hdr type=9 misc=2 size=56; ip; pid=123 tid=456;
         * time=999; id=42; cpu=1 + reserved; period=1000000. */
        static const uint8_t want[56] = {
            0x09, 0x00, 0x00, 0x00, 0x02, 0x00, 0x38, 0x00,
            0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
            0x7b, 0x00, 0x00, 0x00, 0xc8, 0x01, 0x00, 0x00,
            0xe7, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x40, 0x42, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00,
        };
        uint8_t buf[64];
        perf_sample_t s = {0};
        uint32_t n;
        s.ip = 0x1122334455667788ULL;
        s.pid = 123; s.tid = 456;
        s.time = 999; s.id = 42; s.stream_id = 42;
        s.cpu = 1; s.period = 1000000; s.misc = PERF_MISC_USER;
        n = perf_encode_sample(buf, sizeof(buf),
                               PS_IP | PS_TID | PS_TIME | PS_ID |
                               PS_CPU | PS_PERIOD, 0, &s);
        CHECK(n == 56, "encode sample len 56 (got %u)", n);
        CHECK(memcmp(buf, want, 56) == 0, "encode sample bytes exact");
        CHECK(perf_encode_sample(buf, 55,
                                 PS_IP | PS_TID | PS_TIME | PS_ID |
                                 PS_CPU | PS_PERIOD, 0, &s) == 0,
              "encode sample cap< size -> 0");
    }
    /* sample_id_all appends the trailing id even with PS_ID set. */
    {
        uint8_t buf[64];
        perf_sample_t s = {0};
        uint32_t n;
        s.ip = 0x100; s.id = 7; s.misc = PERF_MISC_KERNEL;
        n = perf_encode_sample(buf, sizeof(buf), PS_IP | PS_ID, 1, &s);
        CHECK(n == 32, "ip+id+id_all -> 32 (got %u)", n);
        /* trailing id at offset 24 must be 7. */
        CHECK(buf[24] == 7 && buf[25] == 0, "trailing id present");
    }
    /* stream_id + addr order: ADDR before ID before STREAM_ID. */
    {
        uint8_t buf[64];
        perf_sample_t s = {0};
        uint32_t n;
        s.addr = 0xdead; s.id = 5; s.stream_id = 6;
        n = perf_encode_sample(buf, sizeof(buf),
                               PS_ADDR | PS_ID | PS_STREAM_ID, 0, &s);
        CHECK(n == 32, "addr+id+stream -> 32 (got %u)", n);
        CHECK(buf[8] == 0xad && buf[9] == 0xde, "addr first");
        CHECK(buf[16] == 5, "id second");
        CHECK(buf[24] == 6, "stream_id third");
    }

    /* --- exact lost encoding ------------------------------------ */
    {
        static const uint8_t want[24] = {
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00,
            0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };
        uint8_t buf[24];
        CHECK(perf_encode_lost(buf, sizeof(buf), 7, 3) == 24,
              "lost len 24");
        CHECK(memcmp(buf, want, 24) == 0, "lost bytes exact");
        CHECK(perf_encode_lost(buf, 23, 7, 3) == 0, "lost cap<24 -> 0");
    }

    /* --- ring reserve rules ------------------------------------- */
    {
        uint64_t nh;
        uint32_t gap;
        CHECK(perf_ring_reserve(0, 0, 4096, 56, &nh, &gap) == 1 &&
              nh == 56 && gap == 0,
              "reserve empty ring");
        CHECK(perf_ring_reserve(0, 0, 4096, 8192, &nh, &gap) == 0,
              "rec > ring never fits");
        CHECK(perf_ring_reserve(4040, 0, 4096, 56, &nh, &gap) == 1 &&
              nh == 4096 && gap == 0,
              "rec ending exactly at ring end fits, no wrap");
        /* Straddle wraps: head 4064 + 56 crosses 4096 -> gap 32,
         * record lands at 0, new head 4096+56 = 4152. tail=4000
         * so the wrapped space is actually free (with tail=0 the
         * 32-byte gap is still owed to the reader and it drops). */
        CHECK(perf_ring_reserve(4064, 4000, 4096, 56, &nh, &gap) == 1 &&
              nh == 4152 && gap == 32,
              "straddle wraps (nh=%llu gap=%u)",
              (unsigned long long)nh, gap);
        CHECK(perf_ring_reserve(4064, 0, 4096, 56, &nh, &gap) == 0,
              "straddle + no free space -> drop");
        CHECK(perf_ring_reserve(4000, 0, 4096, 96, &nh, &gap) == 1 &&
              nh == 4096 && gap == 0,
              "fills ring exactly");
        /* Full even after wrap: 4000 used, 96-byte record wraps
         * (gap 96) -> base 4096, 4096-0+96 > 4096 -> drop. */
        CHECK(perf_ring_reserve(4000, 0, 4096, 96 + 1, &nh, &gap) == 0,
              "full after wrap -> drop");
        CHECK(perf_ring_reserve(8096, 64, 4096, 96, &nh, &gap) == 0,
              "used 8032 + 96 > 4096 -> drop");
        CHECK(perf_ring_reserve(8096, 0, 4096, 200, &nh, &gap) == 0,
              "straddle + full -> drop");
        CHECK(perf_ring_reserve(0, 4000, 4096, 56, &nh, &gap) == 0,
              "head<tail corrupt");
        CHECK(perf_ring_reserve(0, 0, 4095, 56, &nh, &gap) == 0,
              "non-pow2 size rejected");
        CHECK(perf_ring_reserve(0, 0, 0, 56, &nh, &gap) == 0,
              "zero size rejected");
        CHECK(perf_ring_reserve(0, 0, 4096, 0, &nh, &gap) == 0,
              "zero rec rejected");
        /* No wedge: a head parked 8 bytes from the end still takes
         * the next record by wrapping (gap 8), again and again. */
        {
            uint64_t h = 4088, t = 4088;
            int k;
            for (k = 0; k < 5; k++) {
                CHECK(perf_ring_reserve(h, t, 4096, 56, &nh, &gap) == 1,
                      "no-wedge reserve #%d", k);
                h = nh;
                t = h - 56; /* reader drains each record at once */
            }
        }
        /* skip_gap / is_gap agree with reserve's wrap. */
        CHECK(perf_ring_skip_gap(4064, 4096) == 4096, "skip_gap lands 4096");
        CHECK(perf_ring_skip_gap(4096, 4096) == 8192, "skip_gap at 0 off");
    }

    /* --- mmap page init ----------------------------------------- */
    {
        uint8_t page[4096];
        memset(page, 0xAA, sizeof(page));
        perf_mmap_page_init(page, 2);
        CHECK(page[0] == 1 && page[1] == 0, "mmap page version=1");
        CHECK(page[72] == 0 && page[73] == 16,
              "mmap page size=4096 (LE @72)");
        {
            uint64_t off = 0, sz = 0;
            int i;
            for (i = 0; i < 8; i++) {
                off |= (uint64_t)page[1040 + i] << (i * 8);
                sz |= (uint64_t)page[1048 + i] << (i * 8);
            }
            CHECK(off == 4096, "data_offset=4096");
            CHECK(sz == 8192, "data_size=2 pages");
        }
        CHECK(page[1024] == 0 && page[1032] == 0, "head/tail zero");
        CHECK(page[100] == 0, "rest of page zeroed");
    }

    /* --- round-trip: write, peek, consume, wrap ----------------- */
    {
        uint8_t data[8192];
        uint8_t rec[256];
        perf_sample_t s = {0};
        uint64_t head = 0, tail = 0;
        uint32_t n, peek;
        uint64_t nh;
        uint32_t gap;
        int i;
        memset(data, 0, sizeof(data));
        s.ip = 0x1234; s.pid = 9; s.tid = 9; s.time = 100;
        s.id = 3; s.stream_id = 3; s.cpu = 0; s.period = 1000;
        s.misc = PERF_MISC_USER;
        /* Reader helper: consume one record, skipping zero gaps. */
        for (i = 0; i < 100; i++) {
            s.time = 100 + i;
            n = perf_encode_sample(rec, sizeof(rec),
                                   PS_IP | PS_TID | PS_TIME | PS_ID |
                                   PS_CPU | PS_PERIOD, 0, &s);
            if (!perf_ring_reserve(head, tail, 8192, n, &nh, &gap)) {
                /* ring full: consume one, retry. */
                peek = perf_ring_peek(data, 8192, tail, head);
                CHECK(peek > 0, "peek finds a record to drain");
                tail += peek;
                CHECK(perf_ring_reserve(head, tail, 8192, n, &nh,
                                        &gap) == 1,
                      "fits after drain");
            }
            perf_ring_put(data, 8192, head, rec, n, gap);
            head = nh;
        }
        /* Consume everything; times must be nondecreasing 100..199. */
        {
            uint64_t expect = 100;
            int got = 0;
            while (head > tail) {
                peek = perf_ring_peek(data, 8192, tail, head);
                if (peek == 0) {
                    CHECK(perf_ring_is_gap(data, 8192, tail, head) == 1,
                          "zero peek is a gap, not corruption");
                    tail = perf_ring_skip_gap(tail, 8192);
                    continue;
                }
                {
                    uint64_t tm = 0;
                    int j;
                    uint64_t off = tail & 8191;
                    /* time field at 8+8+8 = offset 24 in this layout. */
                    for (j = 0; j < 8; j++) {
                        tm |= (uint64_t)data[off + 24 + j] << (j * 8);
                    }
                    CHECK(tm == expect, "time %llu == %llu",
                          (unsigned long long)tm,
                          (unsigned long long)expect);
                    expect++;
                }
                tail += peek;
                got++;
            }
            CHECK(got == 100, "consumed 100 samples (got %d)", got);
            CHECK(tail == head, "tail catches head");
            CHECK(perf_ring_peek(data, 8192, tail, head) == 0,
                  "peek empty at end");
        }
        /* Wrap: head is at 100*56 = 5600; keep writing until the
         * writer wraps past 8192 — the reader must still agree,
         * skipping the zeroed gap. */
        for (i = 0; i < 200; i++) {
            s.time = 1000 + i;
            n = perf_encode_sample(rec, sizeof(rec),
                                   PS_IP | PS_TID | PS_TIME | PS_ID |
                                   PS_CPU | PS_PERIOD, 0, &s);
            if (!perf_ring_reserve(head, tail, 8192, n, &nh, &gap)) {
                /* Full: drain one record and retry; if it still
                 * does not fit, count it lost (diff leg covers it). */
                peek = perf_ring_peek(data, 8192, tail, head);
                if (peek == 0) {
                    CHECK(perf_ring_is_gap(data, 8192, tail, head) == 1,
                          "drain peek is a gap");
                    tail = perf_ring_skip_gap(tail, 8192);
                    peek = perf_ring_peek(data, 8192, tail, head);
                    CHECK(peek > 0, "peek after gap-skip");
                }
                tail += peek;
                if (!perf_ring_reserve(head, tail, 8192, n, &nh, &gap)) {
                    continue;
                }
            }
            perf_ring_put(data, 8192, head, rec, n, gap);
            head = nh;
        }
        /* Drain the rest without error. */
        {
            int got = 0;
            while (head > tail) {
                peek = perf_ring_peek(data, 8192, tail, head);
                if (peek == 0) {
                    CHECK(perf_ring_is_gap(data, 8192, tail, head) == 1,
                          "final drain peek is a gap");
                    tail = perf_ring_skip_gap(tail, 8192);
                    continue;
                }
                tail += peek;
                got++;
                if (got > 400) {
                    break;
                }
            }
            CHECK(got > 0, "wrapped records drain (got %d)", got);
            CHECK(tail == head, "tail catches head after wrap");
        }
        /* A gap really is zeroed: force a wrap and check the bytes. */
        {
            uint64_t h2 = 8192 - 24, t2 = 8192 - 24;
            uint64_t nh2;
            uint32_t g2;
            CHECK(perf_ring_reserve(h2, t2, 8192, 56, &nh2, &g2) == 1 &&
                  g2 == 24 && nh2 == 8192 + 56,
                  "wrap reserves gap 24");
            memset(data, 0xAA, sizeof(data));
            perf_ring_put(data, 8192, h2, rec, 56, g2);
            CHECK(data[8192 - 24] == 0 && data[8192 - 1] == 0,
                  "gap bytes zeroed");
            CHECK(perf_ring_is_gap(data, 8192, t2, nh2) == 1,
                  "gap detected by reader");
            CHECK(perf_ring_skip_gap(t2, 8192) == 8192,
                  "gap skip lands on boundary");
        }
    }

    printf("perf_ring selftest: %d failures\n", fails);
    return fails != 0;
}
