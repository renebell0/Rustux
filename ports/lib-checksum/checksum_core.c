/* lib/checksum.c + net/checksum.h csum_from32to16 — verbatim logic, little-endian. */
#include <stdint.h>
#include <stddef.h>

typedef uint16_t __sum16;
typedef uint32_t __wsum;
typedef uint32_t __be32;

static inline unsigned short csum_from32to16(unsigned int sum)
{
	sum += (sum >> 16) | (sum << 16);
	return (unsigned short)(sum >> 16);
}

static unsigned int do_csum(const unsigned char *buff, int len)
{
	int odd;
	unsigned int result = 0;

	if (len <= 0)
		goto out;
	odd = 1 & (unsigned long) buff;
	if (odd) {
		result += (*buff << 8);
		len--;
		buff++;
	}
	if (len >= 2) {
		if (2 & (unsigned long) buff) {
			result += *(unsigned short *) buff;
			len -= 2;
			buff += 2;
		}
		if (len >= 4) {
			const unsigned char *end = buff + ((unsigned)len & ~3);
			unsigned int carry = 0;
			do {
				unsigned int w = *(unsigned int *) buff;
				buff += 4;
				result += carry;
				result += w;
				carry = (w > result);
			} while (buff < end);
			result += carry;
			result = (result & 0xffff) + (result >> 16);
		}
		if (len & 2) {
			result += *(unsigned short *) buff;
			buff += 2;
		}
	}
	if (len & 1)
		result += *buff;
	result = csum_from32to16(result);
	if (odd)
		result = ((result >> 8) & 0xff) | ((result & 0xff) << 8);
out:
	return result;
}

static __sum16 ip_fast_csum(const void *iph, unsigned int ihl)
{
	return (__sum16)~do_csum(iph, ihl*4);
}

static __wsum csum_partial(const void *buff, int len, __wsum wsum)
{
	unsigned int sum = wsum;
	unsigned int result = do_csum(buff, len);

	result += sum;
	if (sum > result)
		result += 1;
	return result;
}

static __sum16 ip_compute_csum(const void *buff, int len)
{
	return (__sum16)~do_csum(buff, len);
}

static inline uint32_t from64to32(uint64_t x)
{
	x = (x & 0xffffffff) + (x >> 32);
	x = (x & 0xffffffff) + (x >> 32);
	return (uint32_t)x;
}

static __wsum csum_tcpudp_nofold(__be32 saddr, __be32 daddr,
			  unsigned int len, unsigned char proto, __wsum sum)
{
	uint64_t s = sum;

	s += saddr;
	s += daddr;
	s += (uint32_t)(proto + len) << 8;
	return from64to32(s);
}
