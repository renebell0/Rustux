/* Independent C reference for the Rustux virtio-snd PCM engine
 * (klib/src/snd_pcm.rs): hw_params refine + the PCM runtime state
 * machine, written from the ALSA UAPI (sound/asound.h) and the
 * OASIS virtio-snd spec (include/uapi/linux/virtio_snd.h).
 *
 * There is no Linux reference tree on this machine (~/linux-ref
 * does not exist), so this file IS the reference: every rule below
 * cites the spec value it implements, and `wrappers.c` diffs it
 * against the Rust port case by case (rust-anything record/diff).
 * The two sides were written independently from the same tables;
 * any transcription slip shows up as a diff failure, not a silent
 * agreement.
 *
 * Conventions: refine/runtime return 0 or a negative errno
 * (-EINVAL = -22, -EBADFD = -77, -EPIPE = -32). Chosen values are
 * the ALSA ids; virtio wire values ride alongside.
 */
#include <stdint.h>
#include <string.h>

#define SND_EINVAL 22
#define SND_EBADFD 77
#define SND_EPIPE 32

#define SND_ST_OPEN 0
#define SND_ST_SETUP 1
#define SND_ST_PREPARED 2
#define SND_ST_RUNNING 3
#define SND_ST_XRUN 4
#define SND_ST_DRAINING 5
#define SND_ST_PAUSED 6
#define SND_ST_SUSPENDED 7
#define SND_ST_DISCONNECTED 8

#define SND_PLAYBACK 0
#define SND_CAPTURE 1

/* virtio_snd_pcm_fmt values (VIRTIO_SND_PCM_FMT_*). */
#define SND_VFMT_S8 3
#define SND_VFMT_U8 4
#define SND_VFMT_S16 5
#define SND_VFMT_U16 6
#define SND_VFMT_S18_3 7
#define SND_VFMT_U18_3 8
#define SND_VFMT_S20_3 9
#define SND_VFMT_U20_3 10
#define SND_VFMT_S24_3 11
#define SND_VFMT_U24_3 12
#define SND_VFMT_S20 13
#define SND_VFMT_U20 14
#define SND_VFMT_S24 15
#define SND_VFMT_U24 16
#define SND_VFMT_S32 17
#define SND_VFMT_U32 18
#define SND_VFMT_FLOAT 19
#define SND_VFMT_FLOAT64 20
#define SND_VFMT_DSD_U8 21
#define SND_VFMT_DSD_U16 22
#define SND_VFMT_DSD_U32 23
#define SND_VFMT_IEC958 24

/* virtio_snd_pcm_rate values index this table (Hz). */
static const uint32_t snd_rates_hz[14] = {
    5512, 8000, 11025, 16000, 22050, 32000, 44100, 48000,
    64000, 88200, 96000, 176400, 192000, 384000,
};

/* One ALSA format: id (SNDRV_PCM_FORMAT_*), virtio format,
 * sample bits, physical bytes per sample. Only little-endian
 * interleaved formats map — a big-endian request has no virtio
 * counterpart and refines to EINVAL.
 */
typedef struct {
    uint32_t alsa;
    uint8_t virtio;
    uint32_t bits;
    uint32_t phys;
} snd_fmt;

static const snd_fmt snd_fmts[22] = {
    { 0, SND_VFMT_S8, 8, 1 },       /* S8 */
    { 1, SND_VFMT_U8, 8, 1 },       /* U8 */
    { 2, SND_VFMT_S16, 16, 2 },     /* S16_LE */
    { 4, SND_VFMT_U16, 16, 2 },     /* U16_LE */
    { 6, SND_VFMT_S24, 24, 4 },     /* S24_LE (24 in 32) */
    { 8, SND_VFMT_U24, 24, 4 },     /* U24_LE */
    { 10, SND_VFMT_S32, 32, 4 },    /* S32_LE */
    { 12, SND_VFMT_U32, 32, 4 },    /* U32_LE */
    { 14, SND_VFMT_FLOAT, 32, 4 },  /* FLOAT_LE */
    { 16, SND_VFMT_FLOAT64, 64, 8 },/* FLOAT64_LE */
    { 25, SND_VFMT_S20, 20, 4 },    /* S20_LE */
    { 27, SND_VFMT_U20, 20, 4 },    /* U20_LE */
    { 32, SND_VFMT_S24_3, 24, 3 },  /* S24_3LE */
    { 34, SND_VFMT_U24_3, 24, 3 },  /* U24_3LE */
    { 36, SND_VFMT_S20_3, 20, 3 },  /* S20_3LE */
    { 38, SND_VFMT_U20_3, 20, 3 },  /* U20_3LE */
    { 40, SND_VFMT_S18_3, 18, 3 },  /* S18_3LE */
    { 42, SND_VFMT_U18_3, 18, 3 },  /* U18_3LE */
    { 48, SND_VFMT_DSD_U8, 8, 1 },  /* DSD_U8 */
    { 49, SND_VFMT_DSD_U16, 16, 2 },/* DSD_U16_LE */
    { 50, SND_VFMT_DSD_U32, 32, 4 },/* DSD_U32_LE */
    { 18, SND_VFMT_IEC958, 32, 4 }, /* IEC958_SUBFRAME_LE */
};

/* Refine preference order when several formats stay open: the
 * common LE workhorses first. A documented choice, not an
 * upstream rule — the diff only pins singleton picks.
 */
static const uint32_t snd_fmt_pref[22] = {
    2, 10, 14, 16, 6, 4, 1, 0, 12, 32, 25,
    8, 34, 36, 40, 27, 38, 42, 48, 49, 50, 18,
};

/* Refine ceilings — the device-independent part of the hardware
 * descriptor (the virtio driver's hw.* plus our staging limits).
 */
#define SND_PERIOD_MIN_FRAMES 16u
#define SND_PERIOD_MAX_FRAMES 16384u
#define SND_PERIOD_MAX_BYTES 65280u
#define SND_PERIODS_MIN 1u
#define SND_PERIODS_MAX 1024u
#define SND_BUFFER_MAX_BYTES (1024u * 1024u)
#define SND_DEFAULT_PERIOD_FRAMES 1024u
#define SND_DEFAULT_PERIODS 4u
#define SND_DEFAULT_RATE_HZ 48000u

/* virtio_snd_pcm_info caps, per direction. */
typedef struct {
    uint64_t formats; /* VIRTIO_SND_PCM_FMT_* bitmask */
    uint64_t rates;   /* VIRTIO_SND_PCM_RATE_* bitmask */
    uint8_t ch_min;
    uint8_t ch_max;
} snd_caps;

/* One snd_interval: min/max plus the openmin/openmax/integer/
 * empty flag bits (bits 0..3 of the third u32).
 */
typedef struct {
    uint32_t min;
    uint32_t max;
    int openmin;
    int openmax;
    int integer;
    int empty;
} snd_interval;

static uint64_t snd_iv_lo(const snd_interval *iv) {
    return iv->openmin ? (uint64_t)iv->min + 1 : (uint64_t)iv->min;
}

static uint64_t snd_iv_hi(const snd_interval *iv) {
    return iv->openmax ? (uint64_t)iv->max - (iv->max ? 1 : 0)
                       : (uint64_t)iv->max;
}

static int snd_iv_unset(const snd_interval *iv) {
    return iv->min == 0 && iv->max == 0xffffffffu && !iv->openmin
        && !iv->openmax && !iv->empty;
}

/* The parsed snd_pcm_hw_params request. Mask indices: 0 access,
 * 1 format, 2 subformat. Interval indices (param - 8): 0
 * sample_bits, 1 frame_bits, 2 channels, 3 rate, 4 period_time,
 * 5 period_size, 6 period_bytes, 7 periods, 8 buffer_time,
 * 9 buffer_size, 10 buffer_bytes, 11 tick_time.
 */
typedef struct {
    uint32_t access[8];
    uint32_t format[8];
    uint32_t subformat[8];
    snd_interval iv[12];
    uint32_t rmask;
} snd_hwreq;

static void snd_hwreq_parse(snd_hwreq *r, const uint8_t b[608]) {
    memset(r, 0, sizeof(*r));
    for (int m = 0; m < 3; m++) {
        for (int w = 0; w < 8; w++) {
            uint32_t v;
            memcpy(&v, b + 4 + m * 32 + w * 4, 4);
            if (m == 0) r->access[w] = v;
            else if (m == 1) r->format[w] = v;
            else r->subformat[w] = v;
        }
    }
    for (int i = 0; i < 12; i++) {
        uint32_t mn, mx, fl;
        memcpy(&mn, b + 260 + i * 12, 4);
        memcpy(&mx, b + 260 + i * 12 + 4, 4);
        memcpy(&fl, b + 260 + i * 12 + 8, 4);
        r->iv[i].min = mn;
        r->iv[i].max = mx;
        r->iv[i].openmin = (fl & 1) != 0;
        r->iv[i].openmax = (fl & 2) != 0;
        r->iv[i].integer = (fl & 4) != 0;
        r->iv[i].empty = (fl & 8) != 0;
    }
    memcpy(&r->rmask, b + 512, 4);
}

static int snd_mask_any(const uint32_t *m) {
    for (int i = 0; i < 8; i++)
        if (m[i]) return 1;
    return 0;
}

static int snd_mask_set(const uint32_t *m, uint32_t bit) {
    return (m[bit / 32] & (1u << (bit % 32))) != 0;
}

static const snd_fmt *snd_fmt_for_alsa(uint32_t id) {
    for (int i = 0; i < 22; i++)
        if (snd_fmts[i].alsa == id) return &snd_fmts[i];
    return NULL;
}

static int snd_fmt_supported(uint64_t formats, uint32_t alsa) {
    const snd_fmt *f = snd_fmt_for_alsa(alsa);
    if (!f) return 0;
    return (formats & (1ULL << f->virtio)) != 0;
}

static int snd_rate_idx(uint32_t hz) {
    for (int i = 0; i < 14; i++)
        if (snd_rates_hz[i] == hz) return i;
    return -1;
}

static int snd_rate_supported(uint64_t rates, uint32_t hz) {
    int i = snd_rate_idx(hz);
    return i >= 0 && (rates & (1ULL << i)) != 0;
}

/* The refined hardware choice — one concrete value per parameter. */
typedef struct {
    uint32_t format;
    uint32_t channels;
    uint32_t rate;
    uint32_t sample_bits;
    uint32_t frame_bits;
    uint32_t frame_bytes;
    uint32_t period_size;
    uint32_t period_bytes;
    uint32_t periods;
    uint32_t buffer_size;
    uint32_t buffer_bytes;
    uint8_t virtio_format;
    uint8_t virtio_rate;
} snd_chosen;

static uint32_t snd_sat_mul_u32(uint32_t a, uint32_t b) {
    uint64_t p = (uint64_t)a * b;
    return p > 0xffffffffu ? 0xffffffffu : (uint32_t)p;
}

/* Refine a hw_params request against the device caps, ALSA-style:
 * intersect every requested set with what the device offers and
 * pick one concrete value per parameter. -EINVAL when any
 * requested set is empty after intersection or a cross-parameter
 * relation cannot hold.
 *
 * Defaults when a parameter is unconstrained: format S16_LE (or
 * the preferred supported one), 48000 Hz (or the lowest supported
 * rate), channels = ch_min, period 1024 frames, 4 periods. Access
 * must be RW_INTERLEAVED (bit 3) — mmap access (bit 0) refines to
 * EINVAL: this kernel has no PCM mmap.
 */
static int snd_refine(const snd_caps *caps, const snd_hwreq *req,
                      snd_chosen *out) {
    /* Access: unset means "any" -> RW_INTERLEAVED; a set that
     * excludes it (e.g. MMAP-only) cannot be honoured. */
    if (snd_mask_any(req->access) && !snd_mask_set(req->access, 3))
        return -SND_EINVAL;
    /* Format: intersect with the supported set; pick by preference. */
    uint32_t format = 0;
    int found = 0;
    for (int i = 0; i < 22; i++) {
        uint32_t cand = snd_fmt_pref[i];
        if ((!snd_mask_any(req->format) || snd_mask_set(req->format, cand))
            && snd_fmt_supported(caps->formats, cand)) {
            format = cand;
            found = 1;
            break;
        }
    }
    if (!found) return -SND_EINVAL;
    const snd_fmt *fmt = snd_fmt_for_alsa(format);
    /* Subformat: STD (0) or unconstrained; anything else EINVAL. */
    if (snd_mask_any(req->subformat) && !snd_mask_set(req->subformat, 0))
        return -SND_EINVAL;
    /* Channels: interval intersected with [ch_min, ch_max]. */
    const snd_interval *ch_iv = &req->iv[2];
    if (ch_iv->empty) return -SND_EINVAL;
    uint64_t ch_lo = snd_iv_lo(ch_iv);
    if (ch_lo < caps->ch_min) ch_lo = caps->ch_min;
    uint64_t ch_hi = snd_iv_hi(ch_iv);
    if (ch_hi > caps->ch_max) ch_hi = caps->ch_max;
    if (ch_lo > ch_hi || ch_lo == 0) return -SND_EINVAL;
    /* An unconstrained interval picks ch_min; otherwise the lowest
     * requested channel count in range. */
    uint32_t channels = snd_iv_unset(ch_iv) ? caps->ch_min : (uint32_t)ch_lo;
    if (channels == 0 || channels > caps->ch_max) return -SND_EINVAL;
    /* Rate: interval intersected with the supported rates; pick the
     * lowest supported rate in the interval (ALSA's first-value
     * choice for intervals); unconstrained picks 48000 if
     * supported, else the lowest supported rate. */
    const snd_interval *rate_iv = &req->iv[3];
    if (rate_iv->empty) return -SND_EINVAL;
    uint32_t rate = 0;
    int rate_found = 0;
    if (snd_iv_unset(rate_iv) && snd_rate_supported(caps->rates, SND_DEFAULT_RATE_HZ)) {
        rate = SND_DEFAULT_RATE_HZ;
        rate_found = 1;
    }
    if (!rate_found) {
        for (int i = 0; i < 14; i++) {
            uint32_t hz = snd_rates_hz[i];
            if (snd_rate_supported(caps->rates, hz)
                && (uint64_t)hz >= snd_iv_lo(rate_iv)
                && (uint64_t)hz <= snd_iv_hi(rate_iv)) {
                rate = hz;
                rate_found = 1;
                break;
            }
        }
    }
    if (!rate_found) return -SND_EINVAL;
    /* sample_bits / frame_bits, when constrained, must agree with
     * the chosen format and channel count. */
    const snd_interval *sb_iv = &req->iv[0];
    if (!snd_iv_unset(sb_iv) && !sb_iv->empty) {
        if (snd_iv_lo(sb_iv) > fmt->bits || snd_iv_hi(sb_iv) < fmt->bits)
            return -SND_EINVAL;
    }
    if (sb_iv->empty) return -SND_EINVAL;
    uint32_t frame_bits = fmt->bits * channels;
    const snd_interval *fb_iv = &req->iv[1];
    if (!snd_iv_unset(fb_iv) && !fb_iv->empty) {
        if (snd_iv_lo(fb_iv) > frame_bits || snd_iv_hi(fb_iv) < frame_bits)
            return -SND_EINVAL;
    }
    if (fb_iv->empty) return -SND_EINVAL;
    uint32_t frame_bytes = channels * fmt->phys;
    /* Period / buffer / periods cross-constraints. */
    const snd_interval *ps_iv = &req->iv[5];
    const snd_interval *pb_iv = &req->iv[6];
    const snd_interval *pn_iv = &req->iv[7];
    const snd_interval *bs_iv = &req->iv[9];
    const snd_interval *bb_iv = &req->iv[10];
    const snd_interval *all5[5] = { ps_iv, pb_iv, pn_iv, bs_iv, bb_iv };
    for (int i = 0; i < 5; i++)
        if (all5[i]->empty) return -SND_EINVAL;
    int has_ps = 0, has_pn = 0, has_bs = 0;
    uint32_t period_size = 0, periods = 0, buffer_size = 0;
    if (!snd_iv_unset(ps_iv)) {
        if (snd_iv_lo(ps_iv) > 0xffffffffu) return -SND_EINVAL;
        period_size = (uint32_t)snd_iv_lo(ps_iv);
        has_ps = 1;
    }
    if (!snd_iv_unset(pn_iv)) {
        if (snd_iv_lo(pn_iv) > 0xffffffffu) return -SND_EINVAL;
        periods = (uint32_t)snd_iv_lo(pn_iv);
        has_pn = 1;
    }
    if (!snd_iv_unset(bs_iv)) {
        if (snd_iv_lo(bs_iv) > 0xffffffffu) return -SND_EINVAL;
        buffer_size = (uint32_t)snd_iv_lo(bs_iv);
        has_bs = 1;
    }
    if (!snd_iv_unset(pb_iv)) {
        uint64_t b = snd_iv_lo(pb_iv);
        if (b % frame_bytes != 0) return -SND_EINVAL;
        uint32_t f = (uint32_t)(b / frame_bytes);
        if (has_ps && period_size != f) return -SND_EINVAL;
        period_size = f;
        has_ps = 1;
    }
    if (!snd_iv_unset(bb_iv)) {
        uint64_t b = snd_iv_lo(bb_iv);
        if (b % frame_bytes != 0) return -SND_EINVAL;
        uint32_t f = (uint32_t)(b / frame_bytes);
        if (has_bs && buffer_size != f) return -SND_EINVAL;
        buffer_size = f;
        has_bs = 1;
    }
    if (!has_ps) period_size = SND_DEFAULT_PERIOD_FRAMES;
    if (!has_pn) periods = SND_DEFAULT_PERIODS;
    if (!has_bs) buffer_size = snd_sat_mul_u32(period_size, periods);
    if (period_size < SND_PERIOD_MIN_FRAMES
        || period_size > SND_PERIOD_MAX_FRAMES)
        return -SND_EINVAL;
    if (periods < SND_PERIODS_MIN || periods > SND_PERIODS_MAX)
        return -SND_EINVAL;
    if (buffer_size != snd_sat_mul_u32(period_size, periods))
        return -SND_EINVAL;
    uint32_t period_bytes = snd_sat_mul_u32(period_size, frame_bytes);
    uint32_t buffer_bytes = snd_sat_mul_u32(buffer_size, frame_bytes);
    if (period_bytes > SND_PERIOD_MAX_BYTES
        || buffer_bytes > SND_BUFFER_MAX_BYTES)
        return -SND_EINVAL;
    /* Time-based intervals must admit the chosen sizes: period
     * time in microseconds = period_size * 1e6 / rate. */
    uint64_t period_us = (uint64_t)period_size * 1000000u / rate;
    uint64_t buffer_us = (uint64_t)buffer_size * 1000000u / rate;
    const snd_interval *pt_iv = &req->iv[4];
    if (!snd_iv_unset(pt_iv) && !pt_iv->empty) {
        if (snd_iv_lo(pt_iv) > period_us || snd_iv_hi(pt_iv) < period_us)
            return -SND_EINVAL;
    }
    if (pt_iv->empty) return -SND_EINVAL;
    const snd_interval *bt_iv = &req->iv[8];
    if (!snd_iv_unset(bt_iv) && !bt_iv->empty) {
        if (snd_iv_lo(bt_iv) > buffer_us || snd_iv_hi(bt_iv) < buffer_us)
            return -SND_EINVAL;
    }
    if (bt_iv->empty) return -SND_EINVAL;
    /* tick_time is a driver hint; accept any non-empty interval. */
    if (req->iv[11].empty) return -SND_EINVAL;
    int ridx = snd_rate_idx(rate);
    out->format = format;
    out->channels = channels;
    out->rate = rate;
    out->sample_bits = fmt->bits;
    out->frame_bits = frame_bits;
    out->frame_bytes = frame_bytes;
    out->period_size = period_size;
    out->period_bytes = period_bytes;
    out->periods = periods;
    out->buffer_size = buffer_size;
    out->buffer_bytes = buffer_bytes;
    out->virtio_format = fmt->virtio;
    out->virtio_rate = ridx < 0 ? 0 : (uint8_t)ridx;
    return 0;
}

/* ------------------------------------------------------------------ */
/* sw_params (136 bytes)                                               */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t tstamp_mode;
    uint32_t period_step;
    uint32_t sleep_min;
    uint32_t avail_min;
    uint32_t xfer_align;
    uint64_t start_threshold;
    uint64_t stop_threshold;
    uint64_t silence_threshold;
    uint64_t silence_size;
    uint64_t boundary;
} snd_sw;

static uint32_t snd_rd32(const uint8_t *b, int off) {
    uint32_t v;
    memcpy(&v, b + off, 4);
    return v;
}

static uint64_t snd_rd64(const uint8_t *b, int off) {
    uint64_t v;
    memcpy(&v, b + off, 8);
    return v;
}

static int snd_sw_parse(snd_sw *s, const uint8_t b[136],
                        const snd_chosen *c, int stream) {
    uint32_t tstamp_mode = snd_rd32(b, 0);
    if (tstamp_mode > 3) return -SND_EINVAL;
    uint32_t period_step = snd_rd32(b, 4);
    if (period_step == 0) return -SND_EINVAL;
    uint32_t sleep_min = snd_rd32(b, 8);
    uint32_t avail_min = snd_rd32(b, 16);
    uint32_t xfer_align = snd_rd32(b, 24);
    if (xfer_align == 0) return -SND_EINVAL;
    uint64_t boundary;
    {
        uint64_t v = snd_rd64(b, 64);
        if (v == 0) {
            boundary = (uint64_t)c->buffer_size << 20;
        } else if (v % c->buffer_size != 0
                   || ((v / c->buffer_size)
                       & ((v / c->buffer_size) - 1)) != 0) {
            return -SND_EINVAL;
        } else {
            boundary = v;
        }
    }
    uint64_t start_threshold;
    {
        uint64_t v = snd_rd64(b, 32);
        if (v == 0)
            start_threshold = stream == SND_PLAYBACK
                ? c->period_size
                : 1;
        else
            start_threshold = v;
    }
    uint64_t stop_threshold;
    {
        uint64_t v = snd_rd64(b, 40);
        stop_threshold = v == 0 ? c->buffer_size : v;
    }
    uint64_t silence_threshold = snd_rd64(b, 48);
    uint64_t silence_size = snd_rd64(b, 56);
    if ((uint64_t)avail_min > c->buffer_size
        || start_threshold > boundary
        || stop_threshold > boundary
        || (start_threshold > stop_threshold && stop_threshold != boundary)
        || silence_threshold > boundary
        || silence_size > boundary)
        return -SND_EINVAL;
    s->tstamp_mode = tstamp_mode;
    s->period_step = period_step;
    s->sleep_min = sleep_min;
    s->avail_min = avail_min == 0 ? c->period_size : avail_min;
    s->xfer_align = xfer_align;
    s->start_threshold = start_threshold;
    s->stop_threshold = stop_threshold;
    s->silence_threshold = silence_threshold;
    s->silence_size = silence_size;
    s->boundary = boundary;
    return 0;
}

static void snd_sw_default(snd_sw *s, const snd_chosen *c, int stream) {
    s->tstamp_mode = 0;
    s->period_step = 1;
    s->sleep_min = 0;
    s->avail_min = c->period_size;
    s->xfer_align = 1;
    s->start_threshold = stream == SND_PLAYBACK ? c->period_size : 1;
    s->stop_threshold = c->buffer_size;
    s->silence_threshold = 0;
    s->silence_size = 0;
    s->boundary = (uint64_t)c->buffer_size << 20;
}

/* ------------------------------------------------------------------ */
/* Runtime state machine                                               */
/* ------------------------------------------------------------------ */

typedef struct {
    int stream;
    uint8_t state;
    int has_chosen;
    snd_chosen chosen;
    int has_sw;
    snd_sw sw;
    uint64_t appl;
    uint64_t hw;
    uint64_t avail_max;
    uint32_t tstamp_type;
    uint32_t trigger_tstamp_type;
    uint32_t user_pversion;
    uint64_t trig_sec;
    uint32_t trig_nsec;
} snd_runtime;

static void snd_rt_init(snd_runtime *rt, int stream) {
    memset(rt, 0, sizeof(*rt));
    rt->stream = stream;
    rt->state = SND_ST_OPEN;
    rt->user_pversion = 0x20012;
}

static void snd_rt_sw(const snd_runtime *rt, snd_sw *out) {
    if (rt->has_chosen && rt->has_sw) {
        *out = rt->sw;
    } else if (rt->has_chosen) {
        snd_sw_default(out, &rt->chosen, rt->stream);
    } else {
        memset(out, 0, sizeof(*out));
        out->period_step = 1;
        out->xfer_align = 1;
    }
}

static uint64_t snd_rt_avail(const snd_runtime *rt) {
    if (!rt->has_chosen) return 0;
    uint64_t used = rt->appl >= rt->hw ? rt->appl - rt->hw : 0;
    if (rt->stream == SND_PLAYBACK)
        return (uint64_t)rt->chosen.buffer_size - (used < rt->chosen.buffer_size ? used : (uint64_t)rt->chosen.buffer_size);
    return used;
}

static uint64_t snd_rt_delay(const snd_runtime *rt) {
    return rt->appl >= rt->hw ? rt->appl - rt->hw : 0;
}

static void snd_rt_note_avail(snd_runtime *rt) {
    uint64_t a = snd_rt_avail(rt);
    if (a > rt->avail_max) rt->avail_max = a;
}

static int snd_rt_hw_params(snd_runtime *rt, const snd_caps *caps,
                            const snd_hwreq *req) {
    if (rt->state != SND_ST_OPEN && rt->state != SND_ST_SETUP)
        return -SND_EBADFD;
    snd_chosen c;
    int r = snd_refine(caps, req, &c);
    if (r) return r;
    rt->chosen = c;
    rt->has_chosen = 1;
    snd_sw_default(&rt->sw, &c, rt->stream);
    rt->has_sw = 1;
    rt->appl = 0;
    rt->hw = 0;
    rt->avail_max = 0;
    rt->state = SND_ST_SETUP;
    return 0;
}

static int snd_rt_hw_free(snd_runtime *rt) {
    switch (rt->state) {
    case SND_ST_OPEN:
    case SND_ST_SETUP:
    case SND_ST_PREPARED:
    case SND_ST_XRUN:
        rt->has_chosen = 0;
        rt->has_sw = 0;
        rt->appl = 0;
        rt->hw = 0;
        rt->state = SND_ST_OPEN;
        return 0;
    default:
        return -SND_EBADFD;
    }
}

static int snd_rt_sw_params(snd_runtime *rt, const uint8_t b[136]) {
    if (!rt->has_chosen) return -SND_EBADFD;
    snd_sw s;
    int r = snd_sw_parse(&s, b, &rt->chosen, rt->stream);
    if (r) return r;
    rt->sw = s;
    rt->has_sw = 1;
    return 0;
}

static int snd_rt_prepare(snd_runtime *rt) {
    switch (rt->state) {
    case SND_ST_SETUP:
    case SND_ST_XRUN:
    case SND_ST_PAUSED:
        rt->appl = 0;
        rt->hw = 0;
        rt->state = SND_ST_PREPARED;
        return 0;
    default:
        return -SND_EBADFD;
    }
}

static int snd_rt_start(snd_runtime *rt, uint64_t sec, uint32_t nsec) {
    if (rt->state != SND_ST_PREPARED) return -SND_EBADFD;
    rt->trig_sec = sec;
    rt->trig_nsec = nsec;
    rt->state = SND_ST_RUNNING;
    return 0;
}

static int snd_rt_stop(snd_runtime *rt) {
    switch (rt->state) {
    case SND_ST_RUNNING:
    case SND_ST_PAUSED:
    case SND_ST_DRAINING:
    case SND_ST_PREPARED:
        rt->appl = 0;
        rt->hw = 0;
        rt->state = SND_ST_SETUP;
        return 0;
    default:
        return -SND_EBADFD;
    }
}

static int snd_rt_drain(snd_runtime *rt) {
    switch (rt->state) {
    case SND_ST_RUNNING:
    case SND_ST_PAUSED:
        rt->state = SND_ST_DRAINING;
        return 0;
    case SND_ST_PREPARED:
        rt->state = SND_ST_SETUP;
        return 0;
    default:
        return -SND_EBADFD;
    }
}

static int snd_rt_drain_done(const snd_runtime *rt) {
    return rt->state == SND_ST_DRAINING && rt->appl == rt->hw;
}

static int snd_rt_pause(snd_runtime *rt, int push) {
    if (push) {
        if (rt->state != SND_ST_RUNNING) return -SND_EBADFD;
        rt->state = SND_ST_PAUSED;
    } else {
        if (rt->state != SND_ST_PAUSED) return -SND_EBADFD;
        rt->state = SND_ST_RUNNING;
    }
    return 0;
}

static int snd_rt_xrun(snd_runtime *rt) {
    if (rt->state != SND_ST_XRUN) return -SND_EBADFD;
    rt->appl = 0;
    rt->hw = 0;
    rt->state = SND_ST_SETUP;
    return 0;
}

static int snd_rt_reset(snd_runtime *rt) {
    if (!rt->has_chosen) return -SND_EBADFD;
    rt->appl = 0;
    rt->hw = 0;
    rt->state = SND_ST_SETUP;
    return 0;
}

static int snd_rt_resume(snd_runtime *rt) {
    (void)rt;
    return -SND_EINVAL; /* no suspend model */
}

static int64_t snd_rt_write_frames(snd_runtime *rt, uint64_t frames,
                                   uint64_t sec, uint32_t nsec) {
    switch (rt->state) {
    case SND_ST_OPEN:
    case SND_ST_SETUP:
        return -SND_EBADFD;
    case SND_ST_XRUN:
    case SND_ST_DRAINING:
        return -SND_EPIPE;
    case SND_ST_PREPARED:
    case SND_ST_RUNNING:
    case SND_ST_PAUSED:
        break;
    default:
        return -SND_EBADFD;
    }
    uint64_t avail = snd_rt_avail(rt);
    uint64_t n = frames < avail ? frames : avail;
    rt->appl += n;
    snd_rt_note_avail(rt);
    snd_sw sw;
    snd_rt_sw(rt, &sw);
    if (rt->state == SND_ST_PREPARED
        && snd_rt_delay(rt) >= sw.start_threshold) {
        rt->trig_sec = sec;
        rt->trig_nsec = nsec;
        rt->state = SND_ST_RUNNING;
    }
    return (int64_t)n;
}

static int64_t snd_rt_read_frames(snd_runtime *rt, uint64_t frames) {
    switch (rt->state) {
    case SND_ST_OPEN:
    case SND_ST_SETUP:
        return -SND_EBADFD;
    case SND_ST_XRUN:
    case SND_ST_DRAINING:
        return -SND_EPIPE;
    case SND_ST_PREPARED:
    case SND_ST_RUNNING:
    case SND_ST_PAUSED:
        break;
    default:
        return -SND_EBADFD;
    }
    uint64_t avail = snd_rt_avail(rt);
    uint64_t n = frames < avail ? frames : avail;
    rt->appl += n;
    snd_rt_note_avail(rt);
    return (int64_t)n;
}

static void snd_rt_hw_advance(snd_runtime *rt, uint64_t n) {
    if (!rt->has_chosen) return;
    rt->hw += n;
    if (rt->stream == SND_PLAYBACK) {
        if (rt->state == SND_ST_RUNNING && rt->hw > rt->appl)
            rt->state = SND_ST_XRUN;
    } else {
        uint64_t over = rt->hw >= rt->appl
            ? rt->hw - rt->appl
            : 0;
        if (over > rt->chosen.buffer_size
            && rt->state == SND_ST_RUNNING)
            rt->state = SND_ST_XRUN;
    }
    if (rt->state == SND_ST_DRAINING && rt->appl == rt->hw)
        rt->state = SND_ST_SETUP;
}

static int64_t snd_rt_rewind(snd_runtime *rt, uint64_t frames) {
    switch (rt->state) {
    case SND_ST_RUNNING:
    case SND_ST_PAUSED:
    case SND_ST_DRAINING:
    case SND_ST_PREPARED:
        break;
    default:
        return -SND_EBADFD;
    }
    if (!rt->has_chosen) return -SND_EBADFD;
    uint64_t back;
    if (rt->stream == SND_PLAYBACK) {
        back = rt->appl >= rt->hw ? rt->appl - rt->hw : 0;
    } else {
        uint64_t floor = rt->hw >= rt->chosen.buffer_size
            ? rt->hw - rt->chosen.buffer_size
            : 0;
        back = rt->appl >= floor ? rt->appl - floor : 0;
    }
    uint64_t n = frames < back ? frames : back;
    rt->appl -= n;
    return (int64_t)n;
}

static int64_t snd_rt_forward(snd_runtime *rt, uint64_t frames) {
    switch (rt->state) {
    case SND_ST_RUNNING:
    case SND_ST_PAUSED:
    case SND_ST_DRAINING:
    case SND_ST_PREPARED:
        break;
    default:
        return -SND_EBADFD;
    }
    if (!rt->has_chosen) return -SND_EBADFD;
    uint64_t fwd;
    if (rt->stream == SND_PLAYBACK) {
        uint64_t top = rt->hw + rt->chosen.buffer_size;
        fwd = top >= rt->appl ? top - rt->appl : 0;
    } else {
        fwd = rt->hw >= rt->appl ? rt->hw - rt->appl : 0;
    }
    uint64_t n = frames < fwd ? frames : fwd;
    rt->appl += n;
    return (int64_t)n;
}

/* Digest harness around ref.c for the rust-anything differential
 * port, same convention as ports/lib-kfifo: the wrappers take
 * scalar args (seed + table indices), build a deterministic
 * hw_params request + caps from them, run the C reference, and
 * fold every observable output through FNV-1a into a u64 digest.
 * The Rust port (rust/wrappers-rs/src/port.rs) reproduces this
 * file's harness byte for byte — same xorshift, same tables, same
 * draw order — so `rust-anything diff` compares the reference
 * against the real klib code, not against a second harness.
 *
 * Determinism: all content comes from the seed + the fixed
 * preset tables below. No malloc, no time, no I/O.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>


static uint64_t rng_state;

static uint64_t xs64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 2685821657736338717ULL;
}

/* FNV-1a, little-endian byte order. */
static uint64_t fnv(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t fold_u8(uint64_t h, uint8_t v) {
    return fnv(h, &v, 1);
}

static uint64_t fold_u32(uint64_t h, uint32_t v) {
    uint8_t b[4];
    memcpy(b, &v, 4);
    return fnv(h, b, 4);
}

static uint64_t fold_u64(uint64_t h, uint64_t v) {
    uint8_t b[8];
    memcpy(b, &v, 8);
    return fnv(h, b, 8);
}

static uint64_t fold_i64(uint64_t h, int64_t v) {
    return fold_u64(h, (uint64_t)v);
}

/* ((i % n) + n) % n — record generates negative indices too. */
static int64_t norm_idx(int64_t i, int64_t n) {
    int64_t r = i % n;
    return r < 0 ? r + n : r;
}

/* ------------------------------------------------------------------ */
/* Preset tables                                                       */
/* ------------------------------------------------------------------ */

static snd_caps build_caps(int64_t idx) {
    snd_caps c;
    switch (idx) {
    case 0: /* everyday stereo card */
        c.formats = (1ULL << 3) | (1ULL << 4) | (1ULL << 5) | (1ULL << 6)
            | (1ULL << 15) | (1ULL << 17) | (1ULL << 19);
        c.rates = (1ULL << 6) | (1ULL << 7) | (1ULL << 10);
        c.ch_min = 1;
        c.ch_max = 2;
        break;
    case 1: /* S16/48k/stereo only */
        c.formats = 1ULL << 5;
        c.rates = 1ULL << 7;
        c.ch_min = 2;
        c.ch_max = 2;
        break;
    case 2: /* everything */
        c.formats = ~0ULL;
        c.rates = ~0ULL;
        c.ch_min = 1;
        c.ch_max = 8;
        break;
    default: /* case 3: narrow odd set */
        c.formats = (1ULL << 11) | (1ULL << 17) | (1ULL << 21);
        c.rates = 0;
        for (int i = 1; i <= 12; i++) c.rates |= 1ULL << i;
        c.ch_min = 1;
        c.ch_max = 6;
        break;
    }
    return c;
}

static void w32(uint8_t *b, int off, uint32_t v) {
    memcpy(b + off, &v, 4);
}

static void set_mask(uint8_t *b, int which, uint32_t bit) {
    uint32_t cur;
    memcpy(&cur, b + 4 + which * 32 + (bit / 32) * 4, 4);
    cur |= 1u << (bit % 32);
    memcpy(b + 4 + which * 32 + (bit / 32) * 4, &cur, 4);
}

static void clear_mask(uint8_t *b, int which) {
    memset(b + 4 + which * 32, 0, 32);
}

static void set_iv(uint8_t *b, int idx, uint32_t mn, uint32_t mx) {
    w32(b, 260 + idx * 12, mn);
    w32(b, 260 + idx * 12 + 4, mx);
    w32(b, 260 + idx * 12 + 8, 0);
}

static void unset_iv(uint8_t *b, int idx) {
    set_iv(b, idx, 0, 0xffffffffu);
}

/* Build a 608-byte hw_params request: preset + seed perturbation.
 * The draw order is part of the contract — port.rs repeats it. */
static void build_req(int64_t preset, uint64_t seed, uint8_t out[608]) {
    memset(out, 0, 608);
    for (int i = 0; i < 12; i++) unset_iv(out, i);
    switch (preset) {
    case 0: /* broad valid */
        set_mask(out, 0, 3);
        set_mask(out, 1, 2);
        set_mask(out, 2, 0);
        break;
    case 1: /* constrained valid */
        set_mask(out, 0, 3);
        set_mask(out, 1, 2);
        set_mask(out, 1, 10);
        set_mask(out, 2, 0);
        set_iv(out, 2, 1, 2);
        set_iv(out, 3, 44100, 48000);
        set_iv(out, 5, 512, 2048);
        set_iv(out, 7, 2, 8);
        break;
    case 2: /* bad format: S16_BE has no LE peer */
        set_mask(out, 0, 3);
        set_mask(out, 1, 3);
        set_mask(out, 2, 0);
        break;
    default: /* case 3: bad rate */
        set_mask(out, 0, 3);
        set_mask(out, 1, 2);
        set_mask(out, 2, 0);
        set_iv(out, 3, 12345, 12345);
        break;
    }
    rng_state = seed;
    uint64_t d0 = xs64() % 4;
    if (d0 == 0) {
        clear_mask(out, 1);
    } else if (d0 == 1) {
        clear_mask(out, 1);
        set_mask(out, 1, snd_fmts[xs64() % 22].alsa);
    } else if (d0 == 2) {
        clear_mask(out, 1);
        set_mask(out, 1, 2);
        set_mask(out, 1, 10);
    }
    uint64_t d1 = xs64() % 3;
    if (d1 == 0) unset_iv(out, 2);
    else if (d1 == 1) set_iv(out, 2, 1, 2);
    else set_iv(out, 2, 2, 2);
    uint64_t d2 = xs64() % 4;
    if (d2 == 0) unset_iv(out, 3);
    else if (d2 == 1) set_iv(out, 3, 44100, 48000);
    else if (d2 == 2) set_iv(out, 3, 8000, 8000);
    else set_iv(out, 3, 12345, 12345);
    uint64_t d3 = xs64() % 3;
    if (d3 == 0) unset_iv(out, 5);
    else if (d3 == 1) set_iv(out, 5, 512, 2048);
    else set_iv(out, 5, 1024, 1024);
    uint64_t d4 = xs64() % 2;
    if (d4 == 1) set_iv(out, 7, 2, 8);
}

static void build_sw(int variant, const snd_chosen *c, uint8_t out[136]) {
    memset(out, 0, 136);
    w32(out, 4, 1);  /* period_step */
    w32(out, 24, 1); /* xfer_align */
    if (variant == 1 && c) {
        w32(out, 16, c->period_size); /* avail_min */
        uint64_t v = 1;
        memcpy(out + 32, &v, 8); /* start_threshold */
        v = c->buffer_size;
        memcpy(out + 40, &v, 8); /* stop_threshold */
        v = (uint64_t)c->buffer_size << 20;
        memcpy(out + 64, &v, 8); /* boundary */
    }
}

static uint64_t fold_chosen(uint64_t h, const snd_chosen *c) {
    h = fold_u32(h, c->format);
    h = fold_u32(h, c->channels);
    h = fold_u32(h, c->rate);
    h = fold_u32(h, c->sample_bits);
    h = fold_u32(h, c->frame_bits);
    h = fold_u32(h, c->frame_bytes);
    h = fold_u32(h, c->period_size);
    h = fold_u32(h, c->period_bytes);
    h = fold_u32(h, c->periods);
    h = fold_u32(h, c->buffer_size);
    h = fold_u32(h, c->buffer_bytes);
    h = fold_u8(h, c->virtio_format);
    h = fold_u8(h, c->virtio_rate);
    return h;
}

/* Refine one seeded request against one caps preset. */
uint64_t wrap_snd_refine(uint64_t seed, int64_t caps_i, int64_t req_i) {
    snd_caps caps = build_caps(norm_idx(caps_i, 4));
    uint8_t reqb[608];
    build_req(norm_idx(req_i, 4), seed, reqb);
    uint64_t h = 14695981039346656037ULL;
    h = fnv(h, reqb, 608);
    snd_hwreq req;
    snd_hwreq_parse(&req, reqb);
    snd_chosen c;
    int r = snd_refine(&caps, &req, &c);
    h = fold_i64(h, r);
    if (r == 0) h = fold_chosen(h, &c);
    return h;
}

/* Refine, then drive the runtime through a seeded 16-op sequence. */
uint64_t wrap_snd_runtime(uint64_t seed, int64_t caps_i, int64_t req_i,
                          int64_t stream_i) {
    snd_caps caps = build_caps(norm_idx(caps_i, 4));
    uint8_t reqb[608];
    build_req(norm_idx(req_i, 4), seed, reqb);
    uint64_t h = 14695981039346656037ULL;
    h = fnv(h, reqb, 608);
    snd_hwreq req;
    snd_hwreq_parse(&req, reqb);
    snd_chosen c;
    int r = snd_refine(&caps, &req, &c);
    h = fold_i64(h, r);
    if (r != 0) {
        h = fold_u32(h, 0xDEADu);
        return h;
    }
    h = fold_chosen(h, &c);
    snd_runtime rt;
    snd_rt_init(&rt, (int)norm_idx(stream_i, 2));
    int64_t rr = snd_rt_hw_params(&rt, &caps, &req);
    h = fold_i64(h, rr);
    /* The rng continues from build_req's draws — same order in Rust. */
    for (int i = 0; i < 16; i++) {
        uint64_t op = xs64() % 16;
        uint64_t n = 1 + xs64() % 2048;
        int64_t ret = 0;
        uint8_t swb[136];
        switch (op) {
        case 0:
            ret = snd_rt_prepare(&rt);
            break;
        case 1:
            ret = snd_rt_start(&rt, 1700000000ULL, 0);
            break;
        case 2:
            ret = snd_rt_write_frames(&rt, n, 1700000000ULL, 0);
            break;
        case 3:
            snd_rt_hw_advance(&rt, n);
            ret = 0;
            break;
        case 4:
            ret = snd_rt_read_frames(&rt, n);
            break;
        case 5:
            ret = snd_rt_pause(&rt, 1);
            break;
        case 6:
            ret = snd_rt_pause(&rt, 0);
            break;
        case 7:
            ret = snd_rt_drain(&rt);
            break;
        case 8:
            ret = snd_rt_stop(&rt);
            break;
        case 9:
            ret = snd_rt_rewind(&rt, n);
            break;
        case 10:
            ret = snd_rt_forward(&rt, n);
            break;
        case 11:
            ret = snd_rt_xrun(&rt);
            break;
        case 12:
            ret = snd_rt_reset(&rt);
            break;
        case 13:
            build_sw((int)(xs64() % 2), rt.has_chosen ? &rt.chosen : NULL, swb);
            ret = snd_rt_sw_params(&rt, swb);
            break;
        case 14:
            ret = snd_rt_resume(&rt);
            break;
        default: /* 15 */
            ret = snd_rt_hw_free(&rt);
            break;
        }
        snd_sw sw;
        snd_rt_sw(&rt, &sw);
        h = fold_u8(h, (uint8_t)op);
        h = fold_i64(h, ret);
        h = fold_u8(h, rt.state);
        h = fold_u64(h, rt.appl);
        h = fold_u64(h, rt.hw);
        h = fold_u64(h, snd_rt_avail(&rt));
        h = fold_u64(h, snd_rt_delay(&rt));
        h = fold_u64(h, rt.avail_max);
        h = fold_u32(h, sw.avail_min);
        h = fold_u64(h, sw.start_threshold);
        h = fold_u8(h, (uint8_t)snd_rt_drain_done(&rt));
    }
    return h;
}
