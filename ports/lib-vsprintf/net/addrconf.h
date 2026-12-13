/* SPDX-License-Identifier: GPL-2.0 */
/* lib-vsprintf harness: <net/addrconf.h> shim.
 * Only the address shapes and the two pure helpers vsprintf.c
 * (v7.4-rc3) uses for %pI/%pi. The helper bodies are the upstream
 * ones (include/net/ipv6.h, include/net/addrconf.h, v7.4-rc3);
 * sockaddr layouts are the stable UAPI ABI. */
#pragma once
#include <linux/types.h>
#include <asm/byteorder.h>

typedef unsigned short sa_family_t;

struct in6_addr {
	union {
		u8 s6_addr[16];
		u16 s6_addr16[8];
		u32 s6_addr32[4];
	} in6_u;
#define s6_addr			in6_u.s6_addr
#define s6_addr16		in6_u.s6_addr16
#define s6_addr32		in6_u.s6_addr32
};

struct in_addr {
	__be32 s_addr;
};

struct sockaddr {
	sa_family_t sa_family;
	char sa_data[14];
};

struct sockaddr_in {
	sa_family_t sin_family;
	__be16 sin_port;
	struct in_addr sin_addr;
	unsigned char __pad[8];
};

struct sockaddr_in6 {
	unsigned short sin6_family;
	__be16 sin6_port;
	__be32 sin6_flowinfo;
	struct in6_addr sin6_addr;
	u32 sin6_scope_id;
};

#define AF_INET		2
#define AF_INET6	10

#define IPV6_FLOWINFO_MASK	0x0fffffff

static inline bool ipv6_addr_v4mapped(const struct in6_addr *a)
{
	return ((__force unsigned long)(a->s6_addr32[0] | a->s6_addr32[1]) |
		(__force unsigned long)(a->s6_addr32[2] ^ htonl(0x0000ffff))) == 0;
}

static inline bool ipv6_addr_is_isatap(const struct in6_addr *addr)
{
	return (addr->s6_addr32[2] | htonl(0x02000000)) == htonl(0x02005EFE);
}
