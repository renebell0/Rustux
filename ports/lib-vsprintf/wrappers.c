/* Scalar wrappers around lib/vsprintf.c (v7.4-rc3) so the standard
 * scalar bridge can drive it.
 *
 * Harness config (matches the stub headers in linux/, asm/, net/,
 * mm/, kunit/): LP64 x86-64, CONFIG_64BIT=y, and NO CONFIG_BLOCK,
 * CONFIG_KALLSYMS, CONFIG_HAVE_CLK, CONFIG_RUST, CONFIG_OF,
 * CONFIG_BINARY_PRINTF. The config-dependent behaviors that follow
 * from that are real upstream behavior for such a build:
 *   - %pS/%ps/%pB print the address as hex (no-kallsyms fallback)
 *   - %pg is not compiled; %pC -> "(%pC?)", %pA -> "(%pA?)",
 *     %pO -> "(%pO?)" / "(%pOF?)"
 *   - vbin_printf/bstr_printf are not compiled (binary printf is its
 *     own unit); vsscanf/sscanf ARE compiled but have no wrapper yet
 *     (follow-up unit; the C side is proven by selftest.c only)
 *   - %pG flag names are PLACEHOLDER tables (see mm/internal.h):
 *     format_flags()/format_page_flags() are exercised, but the
 *     symbolic name tables are empty until gen-flag-tables.py lands
 *
 * Determinism contract (the whole point of the harness):
 *   - Two pointer domains. VALUE pointers are small integers cast to
 *     pointers, (void *)(uintptr_t)v: they are never dereferenced,
 *     only hashed (%p/%pK), printed raw (%px, no_hash_pointers),
 *     symbolized (%pS, no-kallsyms hex) or err-decoded (%pe) — all
 *     deterministic. POOL pointers are real pointers into `data` /
 *     `strpool`: they are only dereferenced by extensions that print
 *     CONTENT (%pM/%pI/%ph/%pb/%pE/%pU/%p4/%pa/%pN/%pG/%pt/%pR/%pra/
 *     %pd/%pD/%pf/%pus/%pks/%s), never the address itself. Mixing the
 *     domains would print an ASLR address or fault; the corpus keeps
 *     them apart by construction.
 *   - The %p hash key is filled once at .so load by the real
 *     vsprintf_init_hashval path (subsys_initcall -> constructor ->
 *     execute_with_initialized_rng -> fill_ptr_key ->
 *     get_random_bytes). get_random_bytes() is a fixed-seed xorshift
 *     stream reset on every call, so the key is identical on every
 *     run; the Rust port derives the same 16 bytes.
 *   - kptr_restrict / no_hash_pointers are set explicitly by every
 *     wrapper case that prints through them, and reset by reset_all().
 *   - Every wrapper returns one order-sensitive FNV-1a digest folded
 *     over each call's return value, then the whole output buffer
 *     (stale bytes included, like the seq_buf port), then klog.
 *
 * Out of scope (need other subsystems, documented skips):
 *   symbol_string %pS/%ps/%pB with kallsyms (CONFIG_KALLSYMS off)
 *   dentry/file names are IN scope via fake dentries (see below)
 *   bdev_name %pg (CONFIG_BLOCK off), clock %pC (CONFIG_HAVE_CLK off),
 *   device_node %pO (CONFIG_OF off), rust_fmt_argument %pA
 *   (CONFIG_RUST off), vbin_printf/bstr_printf (CONFIG_BINARY_PRINTF
 *   off), vsscanf/sscanf (separate unit, no wrapper yet)
 * The stubs below keep the .so self-contained; reaching one folds a
 * marker so an accidental call diverges loudly instead of silently.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdarg.h>
#include <linux/types.h>
#include <linux/compiler.h>
#include <linux/sprintf.h>
#include <linux/printk.h>
#include "mm/internal.h"

extern int kptr_restrict;
#include <linux/errno.h>
#include <linux/err.h>
#include <linux/ctype.h>
#include <linux/hex.h>
#include <linux/property.h>
#include <linux/dcache.h>
#include <linux/ioport.h>
#include <linux/rtc.h>
#include <linux/time.h>
#include <linux/uuid.h>
#include <linux/notifier.h>
#include <linux/random.h>
#include <linux/cred.h>
#include <net/addrconf.h>

struct device;

/* ---- exported kernel API under test (declared by the shims) ---- */
unsigned long long simple_strtoull(const char *cp, char **endp, unsigned int base);
unsigned long simple_strtoul(const char *cp, char **endp, unsigned int base);
long simple_strtol(const char *cp, char **endp, unsigned int base);
long long simple_strtoll(const char *cp, char **endp, unsigned int base);
int num_to_str(char *buf, int size, unsigned long long num, unsigned int width);

#define OUTSZ 512		/* vsnprintf destination */
#define SPSZ 1024		/* string pool */
#define DSZ 256			/* data pool for deref extensions */
#define KLOG 4096		/* printk sink */
#define FNODES 3		/* fake fwnode chain depth */
#define DENTS 4			/* fake dentry chain depth */

static char out[OUTSZ];
static char strpool[SPSZ];
static char data[DSZ];
static char klog[KLOG];
static size_t klog_len;
static uint64_t g_h;

/* fake objects, rebuilt from the rng per wrapper call */
static struct fwnode_handle fwnodes[FNODES];
static struct dentry dents[DENTS];
static struct file fake_file;
static struct sockaddr_in sa4;
static struct sockaddr_in6 sa6;
static struct resource fake_res;
static struct range fake_range;
static struct rtc_time fake_rtc;
static struct timespec64 fake_ts;
static time64_t fake_t64;

/* ---- deterministic kernel-environment shims ---- */

/* Fixed-seed stream: the %p hash key is identical on every run.
 * Rust mirrors this exact stream (see port.rs PTR_KEY_STREAM_SEED). */
void get_random_bytes(void *buf, size_t nbytes)
{
	uint64_t s = 0x7673707269665f6bULL; /* "vsprintfk" */
	uint8_t *b = buf;
	size_t i;
	for (i = 0; i < nbytes; i++) {
		s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
		s *= 2685821657736338717ULL;
		b[i] = (uint8_t)(s >> 32);
	}
}

int execute_with_initialized_rng(struct notifier_block *nb)
{
	return nb->notifier_call(nb, 0, NULL);
}

static const struct cred kshim_cred = { 0, 0, 0, 0 };
const struct cred *current_cred(void)
{
	return &kshim_cred;
}

bool has_capability_noaudit(const struct task_struct *t, int cap)
{
	(void)t; (void)cap;
	return false;
}

/* printk via the real vsnprintf under test (recursion is safe: the
 * exercised paths never printk). Captured into klog and folded. */
int printk(const char *fmt, ...)
{
	va_list ap;
	size_t rem = KLOG - klog_len;
	int ret;
	va_start(ap, fmt);
	ret = vsnprintf(klog + klog_len, rem, fmt, ap);
	va_end(ap);
	klog_len += (size_t)ret < rem ? (size_t)ret : (rem ? rem - 1 : 0);
	return ret;
}

/* ---- unreachable / link-only stubs (fold a marker if reached) ---- */
static void fold(uint64_t v);

int get_options(const char *str, int nints, int *ints)
{
	(void)str; (void)nints; (void)ints;
	fold(0xdead0001);
	return 0;
}

int get_cmdline(struct task_struct *task, char *buffer, int buflen)
{
	(void)task; (void)buffer; (void)buflen;
	fold(0xdead0002);
	return -ENOSYS;
}

char *file_path(struct file *filp, char *buf, int buflen)
{
	(void)filp; (void)buf; (void)buflen;
	fold(0xdead0003);
	return ERR_PTR(-ENOSYS);
}

char *kasprintf(gfp_t gfp, const char *fmt, ...)
{
	(void)gfp; (void)fmt;
	fold(0xdead0004);
	return NULL;
}

typedef void (*dr_release_t)(struct device *dev, void *res);
void *devres_alloc(dr_release_t release, size_t size, gfp_t gfp)
{
	(void)release; (void)size; (void)gfp;
	fold(0xdead0005);
	return NULL;
}

void devres_free(void *res)
{
	(void)res;
	fold(0xdead0006);
}

void devres_add(struct device *dev, void *res)
{
	(void)dev; (void)res;
	fold(0xdead0007);
}

/* OF stubs: unreachable with CONFIG_OF off (device_node_string
 * returns "(%pOF?)" first); they exist so the dead branches link. */
bool of_node_check_flag(const struct device_node *n, unsigned long flag)
{
	(void)n; (void)flag;
	fold(0xdead0008);
	return false;
}

int of_property_read_string(const struct device_node *np,
			    const char *propname, const char **out_string)
{
	(void)np; (void)propname; (void)out_string;
	fold(0xdead0009);
	return -ENOENT;
}

struct property *of_find_property(const struct device_node *np,
				  const char *name, int *lenp)
{
	(void)np; (void)name; (void)lenp;
	fold(0xdead000a);
	return NULL;
}

const char *of_prop_next_string(struct property *prop, const char *cur)
{
	(void)prop; (void)cur;
	fold(0xdead000b);
	return NULL;
}

/* %pA fallback: unreachable with CONFIG_RUST off (pointer() returns
 * "(%pA?)" first); mirrors that error string if ever linked in. */
char *rust_fmt_argument(char *buf, char *end, const void *ptr)
{
	const char *s = "(%pA?)";
	(void)ptr;
	while (*s && buf < end)
		*buf++ = *s++;
	return buf;
}

/* %pG placeholder tables (see mm/internal.h): empty until
 * gen-flag-tables.py lands. */
const struct trace_print_flags pageflag_names[] = { { 0, NULL } };
const struct trace_print_flags gfpflag_names[] = { { 0, NULL } };
const struct trace_print_flags vmaflag_names[] = { { 0, NULL } };

/* ---- fwnode callbacks: real walk over the fake chain ---- */
int fwnode_count_parents(const struct fwnode_handle *fwnode)
{
	int depth = 0;
	while (fwnode && fwnode->parent) {
		depth++;
		fwnode = fwnode->parent;
	}
	return depth;
}

struct fwnode_handle *fwnode_get_nth_parent(struct fwnode_handle *fwnode,
					    unsigned int depth)
{
	while (depth-- > 0 && fwnode)
		fwnode = fwnode->parent;
	return fwnode;
}

const char *fwnode_get_name(const struct fwnode_handle *fwnode)
{
	return fwnode ? fwnode->name : "";
}

const char *fwnode_get_name_prefix(const struct fwnode_handle *fwnode)
{
	return fwnode ? fwnode->prefix : "";
}

void fwnode_handle_put(struct fwnode_handle *fwnode)
{
	(void)fwnode;
}

/* ---- rng / checksum plumbing (same scheme as the other ports) ---- */

static uint64_t rng_state;
static uint64_t xs64(void)
{
	uint64_t x = rng_state;
	x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
	rng_state = x;
	return x * 2685821657736338717ULL;
}

static uint64_t iabs(int64_t v)
{
	return v < 0 ? 0ULL - (uint64_t)v : (uint64_t)v;
}

static void fold(uint64_t v)
{
	g_h = (g_h ^ v) * 0x100000001b3ULL;
}

static uint64_t fnv1a(const void *p, size_t n)
{
	const uint8_t *b = p;
	uint64_t h = 14695981039346656037ULL;
	size_t i;
	for (i = 0; i < n; i++) {
		h ^= b[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static void fold_all(void)
{
	fold(fnv1a(out, OUTSZ));
	fold(fnv1a(klog, klog_len));
	fold(klog_len);
}

/* lay a string of `n` body bytes + NUL into strpool at off; returns off */
static size_t lay_str(size_t off, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++)
		strpool[off + i] = (char)('A' + (xs64() % 58));
	strpool[off + n] = '\0';
	return off;
}

static void reset_all(void)
{
	int i;
	/* NB: the caller sets rng_state = seed | 1 BEFORE this runs, so
	 * the pool bytes vary per seed. */
	memset(out, 0, sizeof out);
	memset(data, 0, sizeof data);
	memset(strpool, 0, sizeof strpool);
	memset(klog, 0, sizeof klog);
	klog_len = 0;
	g_h = 0x9e3779b97f4a7c15ULL;
	kptr_restrict = 0;
	no_hash_pointers = false;
	for (i = 0; i < OUTSZ; i++)
		out[i] = (char)(0x40 + (i * 37 % 59));	/* deterministic stale bytes */
	for (i = 0; i < DSZ; i++)
		data[i] = (char)xs64();
	for (i = 0; i < SPSZ; i++)
		strpool[i] = (char)xs64();
	strpool[SPSZ - 1] = 0;		/* bound stray scans in-pool */
}

/* rebuild the fake objects from the rng stream (same order the Rust
 * port mirrors). Names are laid into strpool; the chain links are
 * fixed shapes, the names/values are seeded. */
static void build_fakes(void)
{
	int i;
	/* fwnode chain: leaf fwnodes[0] -> parent [1] -> root [2] */
	for (i = FNODES - 1; i >= 0; i--) {
		size_t off = lay_str((size_t)(i * 29 + 7) % (SPSZ - 64),
				     (size_t)(3 + xs64() % 10));
		fwnodes[i].name = strpool + off;
		fwnodes[i].prefix = (xs64() & 1) ? "/" : "";
		fwnodes[i].parent = (i == FNODES - 1) ? NULL : &fwnodes[i + 1];
	}
	/* dentry chain: root dents[0] (parent=self, name="") then children */
	dents[0].d_parent = &dents[0];
	dents[0].d_name.name = (const unsigned char *)"";
	dents[0].d_name.len = 0;
	for (i = 1; i < DENTS; i++) {
		size_t off = lay_str((size_t)(i * 41 + 13) % (SPSZ - 64),
				     (size_t)(2 + xs64() % 8));
		dents[i].d_parent = &dents[i - 1];
		dents[i].d_name.name = (const unsigned char *)(strpool + off);
		dents[i].d_name.len = (u32)strlen(strpool + off);
	}
	fake_file.f_path.dentry = &dents[DENTS - 1];
	fake_file.f_path.mnt = NULL;
	/* sockaddrs */
	sa4.sin_family = (sa_family_t)(xs64() % 3 == 0 ? AF_INET6 : AF_INET);
	if (xs64() % 5 == 0)
		sa4.sin_family = 99;	/* unknown family -> "(einval)" */
	sa4.sin_port = (u16)xs64();
	sa4.sin_addr.s_addr = (u32)xs64();
	sa6.sin6_family = sa4.sin_family;
	sa6.sin6_port = (u16)xs64();
	sa6.sin6_flowinfo = (u32)xs64();
	for (i = 0; i < 16; i++)
		sa6.sin6_addr.s6_addr[i] = (u8)xs64();
	sa6.sin6_scope_id = (u32)xs64();
	/* resource / range */
	fake_res.start = xs64();
	fake_res.end = fake_res.start + (xs64() % 4096);
	fake_res.flags = (unsigned long)xs64();
	fake_range.start = xs64();
	fake_range.end = fake_range.start + (xs64() % 4096);
	/* time */
	fake_rtc.tm_sec = (int)(xs64() % 60);
	fake_rtc.tm_min = (int)(xs64() % 60);
	fake_rtc.tm_hour = (int)(xs64() % 24);
	fake_rtc.tm_mday = (int)(1 + xs64() % 28);
	fake_rtc.tm_mon = (int)(xs64() % 12);
	fake_rtc.tm_year = (int)(xs64() % 200);
	fake_rtc.tm_wday = (int)(xs64() % 7);
	fake_rtc.tm_yday = (int)(xs64() % 365);
	fake_rtc.tm_isdst = 0;
	fake_ts.tv_sec = (time64_t)xs64();
	fake_ts.tv_nsec = (long)(xs64() % 1000000000L);
	fake_t64 = (time64_t)xs64();
}

/* The %pV case needs a struct va_format whose va points at a live
 * va_list: build it inside this helper (same function that calls
 * the outer vsnprintf, so the list is alive). */
static int do_pV(char *buf, size_t size, uint64_t a, uint64_t b,
		 size_t soff, unsigned int which)
{
	struct va_format vf;
	/* inner format + args are fixed per `which`; capture the list
	 * by calling a variadic helper that fills vf and formats. */
	extern int kshim_vformat_inner(char *buf, size_t size,
				       struct va_format *vf,
				       const char *inner_fmt, ...);
	switch (which % 3) {
	case 0:
		return kshim_vformat_inner(buf, size, &vf, "in=%d/%x",
					   (int)a, (unsigned)b);
	case 1:
		return kshim_vformat_inner(buf, size, &vf, "s=%s",
					   strpool + soff);
	default:
		return kshim_vformat_inner(buf, size, &vf, "%5.2s|%c",
					   strpool + soff, (int)(a & 0x7f));
	}
}

/* variadic forwarders so the corpus can drive the va_list entries */
int kshim_vsnprintf(char *buf, size_t size, const char *fmt, ...)
{
	va_list ap;
	int ret;
	va_start(ap, fmt);
	ret = vsnprintf(buf, size, fmt, ap);
	va_end(ap);
	return ret;
}

int kshim_vsprintf(char *buf, const char *fmt, ...)
{
	va_list ap;
	int ret;
	va_start(ap, fmt);
	ret = vsprintf(buf, fmt, ap);
	va_end(ap);
	return ret;
}

int kshim_vscnprintf(char *buf, size_t size, const char *fmt, ...)
{
	va_list ap;
	int ret;
	va_start(ap, fmt);
	ret = vscnprintf(buf, size, fmt, ap);
	va_end(ap);
	return ret;
}

int kshim_vformat_inner(char *buf, size_t size, struct va_format *vf,
			const char *inner_fmt, ...)
{
	va_list ap;
	int ret;
	va_start(ap, inner_fmt);
	vf->fmt = inner_fmt;
	vf->va = &ap;
	ret = snprintf(buf, size, "V[%pV]", vf);
	va_end(ap);
	return ret;
}

/* ---- printf format table -------------------------------------------
 * fidx selects the call site; arg types differ per fmt, so each is
 * spelled out (the Rust port mirrors every site). `size` is the
 * vsnprintf buffer size for this call; `safe` restricts to formats
 * whose output is bounded (for the unbounded vsprintf/sprintf ops).
 * Pointers: VALUE pointers (small ints) for %p/%px/%pK/%pe/%pS,
 * POOL pointers (data/strpool/fakes) for everything dereferenced.
 */
static int do_printf(unsigned int fidx, uint64_t a, uint64_t b,
		     size_t soff, size_t doff, size_t size, int safe)
{
	char *o = out;
	switch (fidx % 48) {
	case 0: return snprintf(o, size, "%d", (int)a);
	case 1: return snprintf(o, size, "%5d|%-8x|%c",
				 (int)a, (unsigned)b, (int)(a & 0x7f));
	case 2: return snprintf(o, size, "s=%s n=%x",
				 strpool + soff, (unsigned)b);
	case 3: return snprintf(o, size, "%.3s:%.*s",
				 strpool + soff, (int)(b % 40), strpool + soff);
	case 4: return snprintf(o, size, "p=%p",
				 (void *)(uintptr_t)(a & 0xffff));
	case 5: return snprintf(o, size, "%08lx", (unsigned long)(a | 1));
	case 6: return snprintf(o, size, "%%done %04u",
				 (unsigned)(b % 10000));
	case 7: return snprintf(o, size, "%*d", (int)(b % 12), (int)a);
	case 8: return snprintf(o, size, "%-+6i", (int)a);
	case 9: return snprintf(o, size, "%#x %#o",
				 (unsigned)a, (unsigned)b);
	case 10: return snprintf(o, size, "%llu/%llx", a, b);
	case 11: return snprintf(o, size, "%.8x:%-10.5s|",
				  (unsigned)b, strpool + soff);
	case 12: return snprintf(o, size, "%hhd %hd %ld %lld %zd %td",
				  (int)(signed char)a, (int)(short)a,
				  (long)a, (long long)a,
				  (size_t)a, (ptrdiff_t)(int64_t)a);
	case 13: return snprintf(o, size, "%u %o %X",
				  (unsigned)a, (unsigned)b,
				  (unsigned)(a ^ b));
	case 14: return snprintf(o, size, "%#08x|%#o|% 6d|%+d",
				  (unsigned)a, (unsigned)b, (int)a, (int)b);
	case 15: return snprintf(o, size, "%*.*d",
				  (int)(a % 20) - 10, (int)(b % 10) - 5,
				  (int)a);
	case 16: /* width clamped to FIELD_WIDTH_MAX; vsnprintf truncates */
		if (safe)
			return snprintf(o, size, "%100d", (int)a);
		return snprintf(o, size, "%10000000d", (int)a);
	case 17: /* precision clamped to PRECISION_MAX */
		if (safe)
			return snprintf(o, size, "%.40s", strpool + soff);
		return snprintf(o, size, "%.40000s", strpool + soff);
	case 18: /* %n is INVALID: output stops, args stay unread */
		return snprintf(o, size, "ab%ncd%d", (int)a);
	case 19: /* %f is INVALID in the kernel */
		return snprintf(o, size, "ab%fcd%d", (int)a);
	case 20: /* trailing % */
		return snprintf(o, size, "abc%");
	case 21: /* unknown conversion %q */
		return snprintf(o, size, "ab%qcd%d", (int)a);
	case 22: /* %p / %px / %pK; restrict + no-hash from args */
		kptr_restrict = (int)(a % 3);
		no_hash_pointers = (b & 1) != 0;
		return snprintf(o, size, "%p|%px|%pK",
				 (void *)(uintptr_t)(a & 0xffff),
				 (void *)(uintptr_t)(b & 0xffff),
				 (void *)(uintptr_t)((a >> 16) & 0xffff));
	case 23: /* %pe: ERR_PTR decodes, plain ptr hashes */
		if ((a & 1) == 0)
			return snprintf(o, size, "%pe",
					 (void *)(uintptr_t)
					 (-(int64_t)(b % 300) - 1));
		return snprintf(o, size, "%pe",
				 (void *)(uintptr_t)(a & 0xffff));
	case 24: /* symbols without kallsyms: plain hex */
		return snprintf(o, size, "%pS|%ps|%pB",
				 (void *)(uintptr_t)(a & 0xffff),
				 (void *)(uintptr_t)(b & 0xffff),
				 (void *)(uintptr_t)((a >> 32) & 0xffff));
	case 25: /* MAC: M/m + F/R/U variants */
		return snprintf(o, size, "%pM|%pm|%pMF|%pMR|%pMRU|%pmU",
				 data + doff, data + doff, data + doff,
				 data + doff, data + doff, data + doff);
	case 26: /* IPv4: I/i + byte orders */
		return snprintf(o, size,
				 "%pI4|%pi4|%pI4h|%pI4l|%pI4n|%pI4b",
				 data + doff, data + doff, data + doff,
				 data + doff, data + doff, data + doff);
	case 27: /* IPv6: I/i + compressed */
		return snprintf(o, size, "%pI6|%pi6|%pI6c",
				 data + doff, data + doff, data + doff);
	case 28: /* sockaddr: struct must match the family (build_fakes
		 * sets sa4/sa6 to the same family) */
		if (sa4.sin_family == AF_INET6)
			return snprintf(o, size,
					 "%pIS|%pISp|%pISf|%pISs|%pISpc",
					 &sa6, &sa6, &sa6, &sa6, &sa6);
		return snprintf(o, size, "%pIS|%pISp|%pISf|%pISs|%pISpc",
				 &sa4, &sa4, &sa4, &sa4, &sa4);
	case 29: /* escaped buffer; width is the length */
		return snprintf(o, size, "%*pE|%*pEa|%*pEch|%*pEo",
				 (int)(a % 12), data + doff,
				 (int)(b % 12), data + doff,
				 (int)((a >> 8) % 12), data + doff,
				 (int)((b >> 8) % 12), data + doff);
	case 30: /* UUID/GUID */
		return snprintf(o, size, "%pU|%pUb|%pUB|%pUl|%pUL",
				 data + doff, data + doff, data + doff,
				 data + doff, data + doff);
	case 31: /* hex dump; width is the length (0 prints nothing) */
		return snprintf(o, size, "%*ph|%*phC|%*phD|%*phN",
				 (int)(a % 10), data + doff,
				 (int)(b % 10), data + doff,
				 (int)((a >> 8) % 10), data + doff,
				 (int)((b >> 8) % 10), data + doff);
	case 32: /* bitmap hex / list; width is the bit count */
		return snprintf(o, size, "%*pb|%*pbl",
				 (int)(a % 70), data + doff,
				 (int)(b % 70), data + doff);
	case 33: /* FourCC */
		return snprintf(o, size, "%p4c|%p4ch|%p4chl|%p4chR|%p4cb",
				 data + doff, data + doff, data + doff,
				 data + doff, data + doff);
	case 34: /* phys / dma address by reference */
		return snprintf(o, size, "%pa|%pad",
				 data + doff, data + doff);
	case 35: /* netdev features */
		return snprintf(o, size, "%pNF", data + doff);
	case 36: /* rtc time/date */
		return snprintf(o, size,
				 "%ptR|%ptRd|%ptRt|%ptRr|%ptRs",
				 &fake_rtc, &fake_rtc, &fake_rtc,
				 &fake_rtc, &fake_rtc);
	case 37: /* timespec64 */
		return snprintf(o, size, "%ptS|%ptSp",
				 &fake_ts, &fake_ts);
	case 38: /* time64 */
		return snprintf(o, size, "%ptT", &fake_t64);
	case 39: /* resource / raw resource / range */
		return snprintf(o, size, "%pR|%pr|%pra",
				 &fake_res, &fake_res, &fake_range);
	case 40: /* dentry / file names */
		return snprintf(o, size, "%pd|%pd2|%pd3|%pd4|%pD",
				 &dents[DENTS - 1], &dents[DENTS - 1],
				 &dents[DENTS - 1], &dents[DENTS - 1],
				 &fake_file);
	case 41: /* fwnode full name / name */
		return snprintf(o, size, "%pf|%pfP|%pff",
				 &fwnodes[0], &fwnodes[0], &fwnodes[0]);
	case 42: /* device tree: CONFIG_OF off -> error strings */
		return snprintf(o, size, "%pOF|%pOx",
				 data + doff, data + doff);
	case 43: /* clock / Rust fmt / flags (placeholder tables) */
		return snprintf(o, size, "%pC|%pA|%pGp|%pGg|%pGv",
				 data + doff, data + doff,
				 data + doff, data + doff, data + doff);
	case 44: /* kernel/user strings via %p */
		return snprintf(o, size, "%pus|%pks",
				 strpool + soff, strpool + soff);
	case 45: /* recursive vsnprintf */
		return do_pV(o, size, a, b, soff, (unsigned)(a >> 16));
	case 46: /* %s with NULL / low / ERR pointers */
		switch (a % 3) {
		case 0:
			return snprintf(o, size, "[%s]", (char *)NULL);
		case 1:
			return snprintf(o, size, "[%s]",
					 (char *)(uintptr_t)0x100);
		default:
			return snprintf(o, size, "[%s]",
					 (char *)(uintptr_t)(uint64_t)-14);
		}
	case 47:
	default:
		return snprintf(o, size, "%5c|%-5c|%3.0s|%0*d",
				 (int)(a & 0x7f), (int)(b & 0x7f),
				 strpool + soff, (int)(b % 8), (int)a);
	}
}

/* ---- op drivers ------------------------------------------------------- */

/* seq: op mix over the printf family + direct helpers. */
uint64_t wrap_vsprintf_seq(uint64_t seed, int64_t bsz_i, int64_t nops_i)
{
	size_t size = iabs(bsz_i) % (OUTSZ + 1);
	int nops = (int)(iabs(nops_i) % 150);
	int i;

	rng_state = seed | 1;
	reset_all();
	build_fakes();

	for (i = 0; i < nops; i++) {
		uint64_t r = xs64();
		int op = (int)(r % 20);
		uint64_t a = xs64(), b = xs64();
		size_t soff = (r >> 8) % (SPSZ - 64);
		size_t doff = (r >> 16) % (DSZ - 32);
		size_t sz = (r >> 24) % (OUTSZ + 1);

		switch (op) {
		case 0: case 1: case 2: case 3:	/* vsnprintf, full table */
			fold(do_printf((unsigned)((r >> 28) % 48),
				       a, b, soff, doff, sz, 0));
			break;
		case 4:	/* vscnprintf */
			fold(kshim_vscnprintf(out, sz, "%d-%s-%x",
					(int)a, strpool + soff, (unsigned)b));
			break;
		case 5: /* snprintf */
			fold(snprintf(out, sz, "%5.3s|%#o",
				      strpool + soff, (unsigned)b));
			break;
		case 6: /* scnprintf */
			fold(scnprintf(out, sz, "x=%llu", a));
			break;
		case 7: /* vsprintf via forwarder */
			fold(kshim_vsprintf(out, "%d/%.20s",
					    (int)a, strpool + soff));
			break;
		case 8: /* sprintf: precision-bounded %s (no overflow) */
			fold(sprintf(out, "%d/%.20s", (int)a, strpool + soff));
			break;
		case 9: /* num_to_str direct */
			{
				char tmp[64];
				int n = num_to_str(tmp, (int)(sz % 64),
						   a, (unsigned)(b % 30));
				fold(n);
				fold(fnv1a(tmp, (size_t)n));
			}
			break;
		case 10: case 11: /* simple_strtoul(l) */
			{
				size_t off = lay_str((r >> 32) % (SPSZ - 64),
						     (size_t)(b % 24));
				char *end = NULL;
				unsigned long v = simple_strtoul(
					strpool + off, &end,
					(unsigned int)(a % 37));
				fold(v);
				fold(end ? (uint64_t)(end - (strpool + off)) : 0xffffu);
			}
			break;
		case 12: /* simple_strtol(l) */
			{
				size_t off = lay_str((r >> 32) % (SPSZ - 64),
						     (size_t)(b % 24));
				char *end = NULL;
				long v = simple_strtol(strpool + off, &end,
						       (unsigned int)(a % 37));
				fold((uint64_t)v);
				fold(end ? (uint64_t)(end - (strpool + off)) : 0xffffu);
			}
			break;
		case 13: /* %pK sweep: restrict 0..2, hash on/off */
			kptr_restrict = (int)(a % 3);
			no_hash_pointers = (b & 1) != 0;
			fold(snprintf(out, sz, "%pK",
				       (void *)(uintptr_t)(a & 0xffff)));
			break;
		case 14: /* zero-size destination */
			fold(snprintf(out, 0, "%d-%s", (int)a, strpool + soff));
			break;
		case 15: /* size-1 destination (NUL only) */
			fold(snprintf(out, 1, "%d-%s", (int)a, strpool + soff));
			break;
		case 16: /* %pV sweep */
			fold(do_pV(out, sz, a, b, soff, (unsigned)(a >> 16)));
			break;
		case 17: /* sockaddr sweep (struct matches the family) */
			if (sa4.sin_family == AF_INET6)
				fold(snprintf(out, sz,
					       "%pISp|%pISf|%pISs|%pISc",
					       &sa6, &sa6, &sa6, &sa6));
			else
				fold(snprintf(out, sz,
					       "%pISp|%pISf|%pISs|%pISc",
					       &sa4, &sa4, &sa4, &sa4));
			break;
		case 18: /* %s precision/width edges */
			fold(snprintf(out, sz, "%*.*s|%-*.*s",
				       (int)(a % 30) - 5, (int)(b % 12) - 2,
				       strpool + soff,
				       (int)((a >> 8) % 30) - 5,
				       (int)((b >> 8) % 12) - 2,
				       strpool + soff));
			break;
		default: /* vsnprintf via forwarder: huge width, tiny buffer */
			fold(kshim_vsnprintf(out, sz, "%*d",
					     (int)(a % 5000), (int)b));
			break;
		}
	}
	fold_all();
	return g_h;
}

/* fmt: printf-family focus — every table entry, many sizes. */
uint64_t wrap_vsprintf_fmt(uint64_t seed, int64_t bsz_i)
{
	size_t size = iabs(bsz_i) % (OUTSZ + 1);
	int i;

	rng_state = seed | 1;
	reset_all();
	build_fakes();

	for (i = 0; i < 48; i++) {
		uint64_t a = xs64(), b = xs64();
		size_t soff = (size_t)(i * 17) % (SPSZ - 64);
		size_t doff = (size_t)(i * 13) % (DSZ - 32);
		size_t sz = size ? size : (size_t)((i * 7) % (OUTSZ + 1));
		fold(do_printf((unsigned)i, a, b, soff, doff, sz, 0));
	}
	fold_all();
	return g_h;
}

/* strtox: simple_strto* focus — numeric strings in every base. */
uint64_t wrap_vsprintf_strtox(uint64_t seed, int64_t bsz_i)
{
	int i;
	(void)bsz_i;

	rng_state = seed | 1;
	reset_all();

	for (i = 0; i < 48; i++) {
		uint64_t r = xs64();
		static const char *const prefixes[] = {
			"", "", "", "0x", "0X", "0", "-", "+", "  ", "0b"
		};
		/* 17 entries: indexed % 17. The 17th ("0") was missing, so
		 * index 16 read out of bounds (whatever followed the array
		 * in .rodata, currently ""); the Rust port has 17 entries. */
		static const char *const bodies[] = {
			"0", "1", "42", "123456789", "99999999999999999999999999",
			"ff", "FF", "deadBEEF", "777", "101010", "12a34",
			"z", "", "  17  ", "18446744073709551616", "7fffffff",
			"0",
		};
		const char *pre = prefixes[(r >> 8) % 10];
		const char *body = bodies[(r >> 16) % 17];
		unsigned int base = (unsigned int)((r >> 24) % 37);
		char *end = NULL;
		char tmp[96];
		size_t used = 0;
		size_t pl = strlen(pre), bl = strlen(body);
		memcpy(tmp, pre, pl);
		memcpy(tmp + pl, body, bl);
		used = pl + bl;
		tmp[used] = '\0';

		switch ((r >> 32) % 4) {
		case 0:
			fold(simple_strtoull(tmp, &end, base));
			break;
		case 1:
			fold(simple_strtoul(tmp, &end, base));
			break;
		case 2:
			fold((uint64_t)simple_strtol(tmp, &end, base));
			break;
		default:
			fold((uint64_t)simple_strtoll(tmp, &end, base));
			break;
		}
		fold(end ? (uint64_t)(end - tmp) : 0xffffu);
	}
	fold_all();
	return g_h;
}
