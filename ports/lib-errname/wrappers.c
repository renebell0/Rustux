#include <stdint.h>
#include <string.h>
/* lib/errname.c — verbatim logic; table generated from the reference
   errno headers (x86-64, asm-generic) by resolving each upstream E()
   name — EDEADLOCK deduped per upstream's `#if EDEADLK != EDEADLOCK`. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

static const char *const names_0[301] = {
	[7] = "-E2BIG",
	[13] = "-EACCES",
	[98] = "-EADDRINUSE",
	[99] = "-EADDRNOTAVAIL",
	[68] = "-EADV",
	[97] = "-EAFNOSUPPORT",
	[11] = "-EAGAIN",
	[114] = "-EALREADY",
	[52] = "-EBADE",
	[9] = "-EBADF",
	[77] = "-EBADFD",
	[74] = "-EBADMSG",
	[53] = "-EBADR",
	[56] = "-EBADRQC",
	[57] = "-EBADSLT",
	[59] = "-EBFONT",
	[16] = "-EBUSY",
	[125] = "-ECANCELED",
	[10] = "-ECHILD",
	[44] = "-ECHRNG",
	[70] = "-ECOMM",
	[103] = "-ECONNABORTED",
	[111] = "-ECONNREFUSED",
	[104] = "-ECONNRESET",
	[35] = "-EDEADLK",
	[89] = "-EDESTADDRREQ",
	[33] = "-EDOM",
	[73] = "-EDOTDOT",
	[122] = "-EDQUOT",
	[17] = "-EEXIST",
	[14] = "-EFAULT",
	[27] = "-EFBIG",
	[112] = "-EHOSTDOWN",
	[113] = "-EHOSTUNREACH",
	[133] = "-EHWPOISON",
	[43] = "-EIDRM",
	[84] = "-EILSEQ",
	[115] = "-EINPROGRESS",
	[4] = "-EINTR",
	[22] = "-EINVAL",
	[5] = "-EIO",
	[106] = "-EISCONN",
	[21] = "-EISDIR",
	[120] = "-EISNAM",
	[127] = "-EKEYEXPIRED",
	[129] = "-EKEYREJECTED",
	[128] = "-EKEYREVOKED",
	[51] = "-EL2HLT",
	[45] = "-EL2NSYNC",
	[46] = "-EL3HLT",
	[47] = "-EL3RST",
	[79] = "-ELIBACC",
	[80] = "-ELIBBAD",
	[83] = "-ELIBEXEC",
	[82] = "-ELIBMAX",
	[81] = "-ELIBSCN",
	[48] = "-ELNRNG",
	[40] = "-ELOOP",
	[124] = "-EMEDIUMTYPE",
	[24] = "-EMFILE",
	[31] = "-EMLINK",
	[90] = "-EMSGSIZE",
	[72] = "-EMULTIHOP",
	[36] = "-ENAMETOOLONG",
	[119] = "-ENAVAIL",
	[100] = "-ENETDOWN",
	[102] = "-ENETRESET",
	[101] = "-ENETUNREACH",
	[23] = "-ENFILE",
	[55] = "-ENOANO",
	[105] = "-ENOBUFS",
	[50] = "-ENOCSI",
	[61] = "-ENODATA",
	[19] = "-ENODEV",
	[2] = "-ENOENT",
	[8] = "-ENOEXEC",
	[126] = "-ENOKEY",
	[37] = "-ENOLCK",
	[67] = "-ENOLINK",
	[123] = "-ENOMEDIUM",
	[12] = "-ENOMEM",
	[42] = "-ENOMSG",
	[64] = "-ENONET",
	[65] = "-ENOPKG",
	[92] = "-ENOPROTOOPT",
	[28] = "-ENOSPC",
	[63] = "-ENOSR",
	[60] = "-ENOSTR",
	[38] = "-ENOSYS",
	[15] = "-ENOTBLK",
	[107] = "-ENOTCONN",
	[20] = "-ENOTDIR",
	[39] = "-ENOTEMPTY",
	[118] = "-ENOTNAM",
	[131] = "-ENOTRECOVERABLE",
	[88] = "-ENOTSOCK",
	[25] = "-ENOTTY",
	[76] = "-ENOTUNIQ",
	[6] = "-ENXIO",
	[95] = "-EOPNOTSUPP",
	[75] = "-EOVERFLOW",
	[130] = "-EOWNERDEAD",
	[1] = "-EPERM",
	[96] = "-EPFNOSUPPORT",
	[32] = "-EPIPE",
	[71] = "-EPROTO",
	[93] = "-EPROTONOSUPPORT",
	[91] = "-EPROTOTYPE",
	[34] = "-ERANGE",
	[78] = "-EREMCHG",
	[66] = "-EREMOTE",
	[121] = "-EREMOTEIO",
	[85] = "-ERESTART",
	[132] = "-ERFKILL",
	[30] = "-EROFS",
	[108] = "-ESHUTDOWN",
	[94] = "-ESOCKTNOSUPPORT",
	[29] = "-ESPIPE",
	[3] = "-ESRCH",
	[69] = "-ESRMNT",
	[116] = "-ESTALE",
	[86] = "-ESTRPIPE",
	[62] = "-ETIME",
	[110] = "-ETIMEDOUT",
	[109] = "-ETOOMANYREFS",
	[26] = "-ETXTBSY",
	[117] = "-EUCLEAN",
	[49] = "-EUNATCH",
	[87] = "-EUSERS",
	[18] = "-EXDEV",
	[54] = "-EXFULL",
};

static const char *const names_512[39] = {
	[0] = "-ERESTARTSYS",
	[1] = "-ERESTARTNOINTR",
	[2] = "-ERESTARTNOHAND",
	[3] = "-ENOIOCTLCMD",
	[4] = "-ERESTART_RESTARTBLOCK",
	[5] = "-EPROBE_DEFER",
	[6] = "-EOPENSTALE",
	[7] = "-ENOPARAM",
	[9] = "-EBADHANDLE",
	[10] = "-ENOTSYNC",
	[11] = "-EBADCOOKIE",
	[12] = "-ENOTSUPP",
	[13] = "-ETOOSMALL",
	[14] = "-ESERVERFAULT",
	[15] = "-EBADTYPE",
	[16] = "-EJUKEBOX",
	[17] = "-EIOCBQUEUED",
	[18] = "-ERECALLCONFLICT",
};

#define EDQUOT_VAL 0  /* EDQUOT=122 on x86; the MIPS-only 1133 special case is dead here */

static const char *__errname(unsigned err)
{
	if (err < ARRAY_SIZE(names_0))
		return names_0[err];
	if (err >= 512 && err - 512 < ARRAY_SIZE(names_512))
		return names_512[err - 512];
	/* But why? */
	return NULL;
}

/* errname(EIO) -> "EIO"; errname(-EIO) -> "-EIO" */
static const char *errname(int err)
{
	unsigned aerr = err < 0 ? (unsigned)-(long)err : (unsigned)err;
	const char *name = __errname(aerr);
	if (!name)
		return NULL;

	return err > 0 ? name + 1 : name;
}

static uint64_t D;
static void mix(uint64_t v){ D ^= v + 0x9e3779b97f4a7c15ULL + (D<<6) + (D>>2); }
static uint32_t R;
static uint32_t xr(void){ R ^= R<<13; R ^= R>>17; R ^= R<<5; return R; }

static uint64_t mixstr(const char *s){
    uint64_t h = 0xcbf29ce484222325ULL;
    if (!s) return h ^ 0xdeadbeefULL;
    for (; *s; s++) { h ^= (unsigned char)*s; h *= 0x100000001b3ULL; }
    return h;
}

/* sel: 0=directed full sweep -600..600, 1=512-table sweep + boundaries,
   2=fuzz random ints; n=iterations; seed=prng; spare=unused */
int64_t wrap_errname(int64_t sel, int64_t n, int64_t seed, int64_t spare) {
    D = 0xcbf29ce484222325ULL; R = (uint32_t)seed | 1; mix((uint64_t)seed);
    int ncase = (int)(n < 0 ? -(n % 16) : n % 16);
    mix(sel); mix(ncase);
    for (int i = 0; i < ncase; i++) {
        switch (sel) {
        case 0: {
            for (int e = -600; e <= 600; e++)
                mix(mixstr(errname(e)));
            break; }
        case 1: {
            for (int e = 495; e <= 560; e++) {
                mix(mixstr(errname(e)));
                mix(mixstr(errname(-e)));
            }
            mix(mixstr(errname(0)));
            mix(mixstr(errname(2147483647)));
            mix(mixstr(errname(-2147483647 - 1)));
            break; }
        default: {
            for (int k = 0; k < 64; k++) {
                int e;
                switch (xr() % 4) {
                case 0: e = (int)xr(); break;
                case 1: e = -(int)xr(); break;
                case 2: e = (int)(xr() % 1200) - 600; break;
                default: e = (int)(xr() % 64) - 32; break;
                }
                mix(mixstr(errname(e)));
            }
            break; }
        }
    }
    return (int64_t)D;
}
