/* lib/glob.c — verbatim logic. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

static bool glob_match_str(const char *pat, const char *str,
			   const char *str_end)
{
	const char *back_pat = NULL, *back_str = NULL;

	for (;;) {
		unsigned char c = (str_end && str >= str_end) ? '\0' : (unsigned char)*str;
		unsigned char d = (unsigned char)*pat++;

		str++;

		switch (d) {
		case '?':
			if (c == '\0')
				return false;
			break;
		case '*':
			if (*pat == '\0')
				return true;
			back_pat = pat;
			back_str = --str;
			break;
		case '[': {
			if (c == '\0')
				return false;
			bool match = false, inverted = (*pat == '!');
			const char *class = inverted ? pat + 1 : pat;
			unsigned char a = (unsigned char)*class++;

			do {
				unsigned char b = a;

				if (a == '\0')
					goto literal;

				if (class[0] == '-' && class[1] != ']') {
					b = (unsigned char)class[1];

					if (b == '\0')
						goto literal;

					class += 2;
				}
				if (a <= c && c <= b)
					match = true;
			} while ((a = (unsigned char)*class++) != ']');

			if (match == inverted)
				goto backtrack;
			pat = class;
			}
			break;
		case '\\':
			d = (unsigned char)*pat++;
			/* fallthrough */
		default:
literal:
			if (c == d) {
				if (d == '\0')
					return true;
				break;
			}
backtrack:
			if (c == '\0' || !back_pat)
				return false;
			pat = back_pat;
			str = ++back_str;
			break;
		}
	}
}

static bool glob_match(const char *pat, const char *str)
{
	return glob_match_str(pat, str, NULL);
}

static bool glob_match_len(const char *pat, const char *str, size_t len)
{
	return glob_match_str(pat, str, str + len);
}
