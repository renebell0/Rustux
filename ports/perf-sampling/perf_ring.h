/* perf_ring.h — pure ring-buffer + sample-record logic for
 * perf_event sampling (ports/perf-sampling).
 *
 * ABI ground truth: uapi/linux/perf_event.h on this host
 * (see host-record.txt — offsetof dump + constants). The live
 * host oracle could NOT run: perf_event_open returns EACCES
 * here (perf_event_paranoid=4, read-only sysctl), so the
 * record leg is the uapi header, not a live kernel.
 *
 * Ring protocol (wrap-with-zero-gap): records are written
 * contiguously and never straddle the ring end; a record that
 * would cross the end wraps the head to the next ring start
 * and the skipped gap bytes are zeroed, so the reader (which
 * skips an all-zero header to the next boundary) never
 * misparses stale bytes. A record that does not fit in the
 * free space even after wrapping is dropped and counted as
 * lost; a PERF_RECORD_LOST is emitted before the next sample
 * once space frees. The reader consumes contiguous records
 * and wraps its tail only at record boundaries.
 * The exact Linux wrap-vs-drop corner at the ring end could
 * not be verified live on this host and is needs_validation;
 * the observable behaviour (records contiguous, lost
 * accounting, no wedge) is identical either way.
 */
#ifndef PERF_RING_H
#define PERF_RING_H

#include <stdint.h>

#define PERF_RING_PAGE 4096u

/* PERF_SAMPLE_* bits (uapi). Supported subset — everything else
 * (CALLCHAIN, REGS_USER, STACK_USER, REGS_INTR, BRANCH_STACK,
 * DATA_SRC, WEIGHT, PHYS_ADDR, AUX, CGROUP, DATA_PAGE_SIZE,
 * CODE_PAGE_SIZE, RAW, ...) is rejected by the kernel. */
#define PS_IP 1u
#define PS_TID 2u
#define PS_TIME 4u
#define PS_ADDR 8u
#define PS_ID 64u
#define PS_STREAM_ID 512u
#define PS_CPU 128u
#define PS_PERIOD 256u
#define PS_SUPPORTED (1u | 2u | 4u | 8u | 64u | 512u | 128u | 256u)

/* Unsupported sample bits, named for the harness (uapi values). */
#define PERF_SAMPLE_CALLCHAIN 32u
#define PERF_SAMPLE_RAW 1024u

#define PERF_RECORD_SAMPLE 9u
#define PERF_RECORD_LOST 2u
#define PERF_MISC_USER 2u
#define PERF_MISC_KERNEL 1u

typedef struct {
    uint64_t ip, time, addr, id, stream_id, period;
    uint32_t pid, tid, cpu;
    uint16_t misc; /* PERF_RECORD_MISC_* for the sample header */
} perf_sample_t;

/* Size of a PERF_RECORD_SAMPLE for sample_type (0 = unsupported
 * bits present). Includes the 8-byte header. */
uint32_t perf_sample_size(uint32_t sample_type, int sample_id_all);

/* Encode one sample record at out[0..cap]; returns bytes written
 * (== perf_sample_size) or 0 when it does not fit / type invalid.
 * Field order is the uapi order: IP, TID, TIME, ADDR, ID,
 * STREAM_ID, CPU, PERIOD, then a trailing ID when sample_id_all. */
uint32_t perf_encode_sample(uint8_t *out, uint32_t cap, uint32_t sample_type,
                            int sample_id_all, const perf_sample_t *s);

/* Encode a PERF_RECORD_LOST ({type=2, misc=0, size=24, id, lost});
 * returns 24 or 0 when cap < 24. */
uint32_t perf_encode_lost(uint8_t *out, uint32_t cap, uint64_t id,
                          uint64_t lost);

/* Ring placement: 1 when a record of rec_len bytes fits with
 * head + rec_len - tail <= data_size after wrapping past the
 * ring end if needed; *out_head is the head after the record
 * (rounded up past the gap when wrapped) and *out_gap the
 * skipped gap bytes (0 when no wrap). 0 = ring full: drop the
 * record and count it lost. data_size must be a nonzero power
 * of two; rec_len must be nonzero and <= data_size. */
int perf_ring_reserve(uint64_t head, uint64_t tail, uint64_t data_size,
                      uint32_t rec_len, uint64_t *out_head,
                      uint32_t *out_gap);

/* Copy rec[0..rec_len] at the head offset, zeroing the gap when
 * gap > 0 (from perf_ring_reserve). The caller advances its head
 * to out_head only after this returns. */
void perf_ring_put(uint8_t *data, uint64_t data_size, uint64_t head,
                   const uint8_t *rec, uint32_t rec_len, uint32_t gap);

/* Reader: size of the record at tail, or 0 when no complete
 * valid record is available (empty ring, partial record, or a
 * zero/corrupt header — use perf_ring_is_gap to tell a wrapped
 * gap from corruption). */
uint32_t perf_ring_peek(const uint8_t *data, uint64_t data_size,
                        uint64_t tail, uint64_t head);

/* True when the 8-byte header at tail is all zero — a wrapped
 * gap the reader must skip (see perf_ring_skip_gap). */
int perf_ring_is_gap(const uint8_t *data, uint64_t data_size,
                     uint64_t tail, uint64_t head);

/* tail advanced past a gap to the next ring boundary. */
uint64_t perf_ring_skip_gap(uint64_t tail, uint64_t data_size);

/* Zero a 4096-byte mmap page and fill the perf_event_mmap_page
 * fields the kernel publishes: version=1, size=4096,
 * data_offset=4096, data_size=data_pages*4096. */
void perf_mmap_page_init(uint8_t page[4096], uint32_t data_pages);

#endif /* PERF_RING_H */
