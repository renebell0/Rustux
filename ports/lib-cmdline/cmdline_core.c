/* lib/cmdline.c extraction — verbatim, shims below. */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <limits.h>

#define noinline __attribute__((noinline))
#define fallthrough __attribute__((fallthrough))
#define likely(x) (x)
#define unlikely(x) (x)
#define KSTRTOX_OVERFLOW (1U << 31)
#define ULLONG_MAX_K ULLONG_MAX

static int k_isspace(int c) {
    return c==' '||c=='\t'||c=='\n'||c=='\v'||c=='\f'||c=='\r';
}
#define isspace k_isspace
static int k_isdigit(int c) { return c>='0'&&c<='9'; }
#define isdigit k_isdigit
static int k_isxdigit(int c) { return isdigit(c)||(c>='a'&&c<='f')||(c>='A'&&c<='F'); }
#define isxdigit k_isxdigit
static int k_tolower(int c) { return (c>='A'&&c<='Z')?c+32:c; }
#define _tolower k_tolower

static char *skip_spaces(const char *str) {
    while (isspace(*str)) ++str;
    return (char *)str;
}

static int check_mul_overflow_u64(unsigned long long a, unsigned int b, unsigned long long *d) {
    unsigned long long r = a * b;
    *d = r;
    return b && r / b != a;
}
static int check_add_overflow_u64(unsigned long long a, unsigned int b, unsigned long long *d) {
    *d = a + b;
    return *d < a;
}
static int check_sub_overflow_i(int a, int b, int *d) {
    /* a - b with signed wrap detection, upstream semantics */
    long long r = (long long)a - b;
    *d = (int)r;
    return r != *d;
}
static int check_shl_overflow_u64(unsigned long long a, unsigned int s, unsigned long long *d) {
    if (s >= 64 || (a >> (64 - s)) != 0) { *d = ULLONG_MAX; return 1; }
    *d = a << s;
    return 0;
}
#define check_mul_overflow check_mul_overflow_u64
#define check_add_overflow check_add_overflow_u64
#define check_sub_overflow check_sub_overflow_i
#define check_shl_overflow check_shl_overflow_u64

noinline
static const char *_parse_integer_fixup_radix(const char *s, unsigned int *base)
{
	if (*base == 0) {
		if (s[0] == '0') {
			if (_tolower(s[1]) == 'x' && isxdigit(s[2]))
				*base = 16;
			else
				*base = 8;
		} else
			*base = 10;
	}
	if (*base == 16 && s[0] == '0' && _tolower(s[1]) == 'x')
		s += 2;
	return s;
}

noinline
static unsigned int _parse_integer_limit(const char *s, unsigned int base, unsigned long long *p,
				  size_t max_chars, unsigned long long init)
{
	unsigned int rv, overflow = 0;
	unsigned long long res;

	res = init;
	for (rv = 0; rv < max_chars; rv++, s++) {
		unsigned int c = (unsigned char)*s;
		unsigned int lc = _tolower(c);
		unsigned int val;

		if (isdigit(c))
			val = c - '0';
		else if ('a' <= lc && lc <= 'f')
			val = lc - 'a' + 10;
		else
			break;

		if (val >= base)
			break;
		if (unlikely(res & (~0ull << 60))) {
			if (check_mul_overflow(res, base, &res) ||
			    check_add_overflow(res, val, &res)) {
				res = ULLONG_MAX;
				overflow = KSTRTOX_OVERFLOW;
			}
		} else {
			res = res * base + val;
		}
	}
	*p = res;
	return rv | overflow;
}

#define _parse_integer(s, base, res, max_chars) \
	_parse_integer_limit(s, base, res, max_chars, 0)

noinline
static unsigned long long simple_strntoull(const char *startp, char **endp, unsigned int base, size_t max_chars)
{
	const char *cp;
	unsigned long long result = 0ULL;
	size_t prefix_chars;
	unsigned int rv;

	cp = _parse_integer_fixup_radix(startp, &base);
	prefix_chars = cp - startp;
	if (prefix_chars < max_chars) {
		rv = _parse_integer(cp, base, &result, max_chars - prefix_chars);
		/* FIXME */
		cp += (rv & ~KSTRTOX_OVERFLOW);
	} else {
		cp = startp + max_chars;
	}

	if (endp)
		*endp = (char *)cp;

	return result;
}

noinline
static unsigned long long simple_strtoull(const char *cp, char **endp, unsigned int base)
{
	return simple_strntoull(cp, endp, base, INT_MAX);
}

static unsigned long simple_strtoul(const char *cp, char **endp, unsigned int base)
{
	return simple_strtoull(cp, endp, base);
}

static long simple_strtol(const char *cp, char **endp, unsigned int base)
{
	if (*cp == '-')
		return -(long)simple_strtoul(cp + 1, endp, base);

	return simple_strtoul(cp, endp, base);
}

static int get_range(char **str, int *pint, int n)
{
	int x, inc_counter, upper_range;

	(*str)++;
	upper_range = simple_strtol((*str), NULL, 0);
	/* Keep the sign of the result when the difference doesn't fit */
	if (check_sub_overflow(upper_range, *pint, &inc_counter))
		inc_counter = upper_range < *pint ? -1 : INT_MAX;
	for (x = *pint; n && x < upper_range; x++, n--)
		*pint++ = x;
	return inc_counter;
}

static int get_option(char **str, int *pint)
{
	char *cur = *str;
	int value;

	if (!cur || !(*cur))
		return 0;
	if (*cur == '-')
		value = -(int)simple_strtoull(++cur, str, 0);
	else
		value = (int)simple_strtoull(cur, str, 0);
	if (pint)
		*pint = value;
	if (cur == *str)
		return 0;
	if (**str == ',') {
		(*str)++;
		return 2;
	}
	if (**str == '-')
		return 3;

	return 1;
}

static char *get_options(const char *str, int nints, int *ints)
{
	bool validate = (nints == 0);
	int res, i = 1;

	while (i < nints || validate) {
		int *pint = validate ? ints : ints + i;

		res = get_option((char **)&str, pint);
		if (res == 0)
			break;
		if (res == 3) {
			int n = validate ? 0 : nints - i;
			int range_nums;

			range_nums = get_range((char **)&str, pint, n);
			if (range_nums < 0)
				break;
			/* The range didn't fit, so the array is full */
			if (!validate && range_nums > n) {
				i = nints;
				break;
			}
			/* Leave room for the upper number of the range */
			if (range_nums >= INT_MAX - i)
				break;
			/*
			 * Decrement the result by one to leave out the
			 * last number in the range.  The next iteration
			 * will handle the upper number in the range
			 */
			i += (range_nums - 1);
		}
		i++;
		if (res == 1)
			break;
	}
	ints[0] = i - 1;
	return (char *)str;
}

static unsigned long long memparse(const char *ptr, char **retptr)
{
	char *endptr;	/* local pointer to end of parsed string */
	unsigned long long ret = simple_strtoull(ptr, &endptr, 0);
	unsigned int shl = 0;

	/* Consume valid suffix even in case of overflow. */
	switch (*endptr) {
	case 'E':
	case 'e':
		shl += 10;
		fallthrough;
	case 'P':
	case 'p':
		shl += 10;
		fallthrough;
	case 'T':
	case 't':
		shl += 10;
		fallthrough;
	case 'G':
	case 'g':
		shl += 10;
		fallthrough;
	case 'M':
	case 'm':
		shl += 10;
		fallthrough;
	case 'K':
	case 'k':
		shl += 10;
		fallthrough;
	default:
		break;
	}

	if (shl && likely(ptr != endptr)) {
		/* Have valid suffix with preceding number. */
		if (unlikely(check_shl_overflow(ret, shl, &ret)))
			ret = ULLONG_MAX;
		endptr++;
	}

	if (retptr)
		*retptr = endptr;

	return ret;
}

static bool parse_option_str(const char *str, const char *option)
{
	while (*str) {
		if (!strncmp(str, option, strlen(option))) {
			str += strlen(option);
			if (!*str || *str == ',')
				return true;
		}

		while (*str && *str != ',')
			str++;

		if (*str == ',')
			str++;
	}

	return false;
}

static char *next_arg(char *args, char **param, char **val)
{
	unsigned int i, equals = 0;
	int in_quote = 0, quoted = 0;

	if (*args == '"') {
		args++;
		in_quote = 1;
		quoted = 1;
	}

	for (i = 0; args[i]; i++) {
		if (isspace(args[i]) && !in_quote)
			break;
		if (equals == 0) {
			if (args[i] == '=')
				equals = i;
		}
		if (args[i] == '"')
			in_quote = !in_quote;
	}

	*param = args;
	if (!equals)
		*val = NULL;
	else {
		args[equals] = '\0';
		*val = args + equals + 1;

		/* Don't include quotes in value. */
		if (**val == '"') {
			(*val)++;
			if (args[i-1] == '"')
				args[i-1] = '\0';
		}
	}
	if (quoted && i > 0 && args[i-1] == '"')
		args[i-1] = '\0';

	if (args[i]) {
		args[i] = '\0';
		args += i + 1;
	} else
		args += i;

	/* Chew up trailing spaces. */
	return skip_spaces(args);
}
