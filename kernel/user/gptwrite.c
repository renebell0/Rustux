// gptwrite.c — GPT writer for the Rustux installer (livemenu).
//
// Included by kernel/user/livemenu.c (same pattern as mke2.c) and
// compiled standalone by ports/live-iso/gpt_harness.c for the
// record/diff gate. No livemenu symbols: only libc + unistd.
//
// Layout (mirrors tools/mkgpt.py, the kernel's own GPT test-disk
// builder, so the kernel's gpt_scan accepts it by construction):
//   LBA 0            protective MBR (single 0xEE entry — written
//                    LAST, so a failure earlier leaves no
//                    half-GPT behind for the kernel to trip on)
//   LBA 1            primary GPT header ("EFI PART", size 92, rev 1.0)
//   LBA 2..33        partition entries (128 x 128 B)
//   ... usable ...
//   LBA total-33..total-2  backup entries
//   LBA total-1      backup GPT header
// First usable LBA 34, last usable LBA total-34. The ESP entry
// carries the UEFI type GUID, the root entry the Linux-filesystem
// type GUID; both GUIDs are stored in GPT's mixed-endian order.
// Disk/partition unique GUIDs are FIXED constants (same choice as
// mkgpt.py): installs are byte-reproducible and the gate can diff
// them exactly. The kernel never reads unique GUIDs (gpt_scan keys
// on the type GUID's low u32 only), and OVMF finds the ESP by type
// GUID — duplicate disk GUIDs across installs are cosmetic.

#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define GPT_ENTRIES 128u
#define GPT_ENTRY_SIZE 128u
#define GPT_ENTRIES_LBA 2u
#define GPT_FIRST_USABLE 34u
#define GPT_BACKUP_SECTORS 33u /* 32 entries sectors + 1 header */
#define GPT_MIN_TOTAL 68u      /* first_usable 34 <= last_usable total-34 */
#define GPT_MAX_TOTAL ((uint64_t)INT64_MAX / 512) /* byte offsets stay in off_t */

// ESP type GUID C12A7328-F81F-11D2-BA4B-00A0C93EC93B, mixed-endian.
static const unsigned char GPT_ESP_TYPE[16] = {
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
    0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
};
// Linux filesystem type GUID 0FC63DAF-8483-4772-8E79-3D69D8477DE4,
// mixed-endian (same bytes as tools/mkgpt.py LINUX_FS_GUID).
static const unsigned char GPT_LINUX_TYPE[16] = {
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x47, 0x72,
    0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
};
// Disk GUID 00112233-4455-6677-8899-AABBCCDDEEFF (same as mkgpt.py).
static const unsigned char GPT_DISK_GUID[16] = {
    0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
};
// Unique partition GUIDs (fixed; see header comment).
static const unsigned char GPT_ESP_UNIQUE[16] = {
    0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
};
static const unsigned char GPT_ROOT_UNIQUE[16] = {
    0xaa, 0xf0, 0x3d, 0x42, 0x73, 0xa3, 0x4b, 0x00,
    0x8b, 0x1e, 0x5c, 0x9e, 0x0a, 0x0f, 0x9c, 0x05,
};

// zlib-compatible crc32 (reflected poly 0xEDB88320) — must match the
// manifest mkinitrd emits (zlib.crc32) and the kernel's crc32_le
// (klib::crc::crc32_le(!0, …) negated is the same standard CRC-32).
// Moved here from livemenu.c so the standalone harness shares the
// exact function the installer ships.
static uint32_t crc32_tab[256];
static int crc32_ready;
static uint32_t rx_crc32(uint32_t crc, const void *data, size_t len)
{
    if (!crc32_ready) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            crc32_tab[i] = c;
        }
        crc32_ready = 1;
    }
    crc = ~crc;
    const unsigned char *p = data;
    while (len--)
        crc = crc32_tab[(crc ^ *p++) & 0xff] ^ (crc >> 8);
    return ~crc;
}

static void gpt_put32(unsigned char *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (unsigned char)((v >> (8 * i)) & 0xff);
}

static void gpt_put64(unsigned char *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (unsigned char)((v >> (8 * i)) & 0xff);
}

// ASCII -> UTF-16LE into a 72-byte GPT name field (36 units max,
// NUL-terminated by the zeroed buffer).
static void gpt_put_name(unsigned char *dst, const char *s)
{
    for (int i = 0; i < 36 && s[i]; i++) {
        dst[2 * i] = (unsigned char)s[i];
        dst[2 * i + 1] = 0;
    }
}

// One entry: type + unique GUIDs, [first, last] inclusive, attrs 0,
// UTF-16LE name. `e` points at a zeroed 128-byte slot.
static void gpt_entry(unsigned char *e, const unsigned char *type,
                      const unsigned char *uniq, uint64_t first,
                      uint64_t last, const char *name)
{
    memcpy(e, type, 16);
    memcpy(e + 16, uniq, 16);
    gpt_put64(e + 32, first);
    gpt_put64(e + 40, last);
    gpt_put64(e + 48, 0); /* attributes */
    gpt_put_name(e + 56, name);
}

// Absolute write of `len` bytes at byte offset `off`: lseek + looped
// write, so a short write cannot truncate a table sector.
static int write_at(int fd, uint64_t off, const void *buf, uint64_t len)
{
    const unsigned char *p = buf;
    if (lseek(fd, (off_t)off, SEEK_SET) < 0)
        return -1;
    while (len > 0) {
        ssize_t w = write(fd, p, (size_t)len);
        if (w <= 0)
            return -1;
        p += w;
        len -= (uint64_t)w;
    }
    return 0;
}

// Root must end at or before last_usable = total-34: the last 33
// sectors hold the backup GPT. Clamp a root extent to what fits;
// returns 0 when nothing fits (disk too small, root starts past
// the usable range, or root_secs is 0).
uint64_t gpt_fit_root(uint64_t total, unsigned int root_lba,
                      uint64_t root_secs)
{
    if (total < 35 || root_secs == 0)
        return 0;
    uint64_t last_usable = total - 34;
    if ((uint64_t)root_lba > last_usable)
        return 0;
    uint64_t max_secs = last_usable - (uint64_t)root_lba + 1;
    return root_secs < max_secs ? root_secs : max_secs;
}

// Write a GPT for ESP@esp_lba+esp_secs and root@root_lba+root_secs
// (root_secs == 0 omits the root entry, like the MBR path) on the
// disk behind fd. total = disk size in 512-byte sectors. Returns 0
// or -1. Every range is validated with checked arithmetic before
// anything is written; writes go backup-first and the protective
// MBR last, so a failure leaves either no GPT signature at all
// (caller falls back to MBR) or a complete one — never a
// half-table the kernel's gpt_scan would have to reject.
int gpt_write(int fd, uint64_t total, unsigned int esp_lba,
              uint64_t esp_secs, unsigned int root_lba,
              uint64_t root_secs)
{
    if (total < GPT_MIN_TOTAL || total > GPT_MAX_TOTAL)
        return -1;
    uint64_t last_usable = total - 34;
    if (esp_secs == 0 || (uint64_t)esp_lba < GPT_FIRST_USABLE)
        return -1;
    uint64_t esp_end = (uint64_t)esp_lba + esp_secs; /* exclusive */
    if (esp_end <= (uint64_t)esp_lba || esp_end - 1 > last_usable)
        return -1;
    uint64_t root_end = 0;
    if (root_secs > 0) {
        if ((uint64_t)root_lba < esp_end)
            return -1; /* overlap or out of order */
        root_end = (uint64_t)root_lba + root_secs;
        if (root_end <= (uint64_t)root_lba || root_end - 1 > last_usable)
            return -1;
    }

    static unsigned char entries[GPT_ENTRIES * GPT_ENTRY_SIZE];
    memset(entries, 0, sizeof entries);
    gpt_entry(entries, GPT_ESP_TYPE, GPT_ESP_UNIQUE, esp_lba,
              esp_end - 1, "EFI System");
    if (root_secs > 0)
        gpt_entry(entries + GPT_ENTRY_SIZE, GPT_LINUX_TYPE,
                  GPT_ROOT_UNIQUE, root_lba, root_end - 1,
                  "Rustux root");
    uint32_t entries_crc = rx_crc32(0, entries, sizeof entries);

    unsigned char hdr[512];
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, "EFI PART", 8);
    gpt_put32(hdr + 8, 0x00010000);  /* revision 1.0 */
    gpt_put32(hdr + 12, 92);         /* header size */
    /* crc at +16 filled below */
    /* reserved at +20 stays 0 */
    gpt_put64(hdr + 24, 1);                    /* my LBA */
    gpt_put64(hdr + 32, total - 1);            /* alternate LBA */
    gpt_put64(hdr + 40, GPT_FIRST_USABLE);
    gpt_put64(hdr + 48, last_usable);
    memcpy(hdr + 56, GPT_DISK_GUID, 16);
    gpt_put64(hdr + 72, GPT_ENTRIES_LBA);
    gpt_put32(hdr + 80, GPT_ENTRIES);
    gpt_put32(hdr + 84, GPT_ENTRY_SIZE);
    gpt_put32(hdr + 88, entries_crc);
    gpt_put32(hdr + 16, rx_crc32(0, hdr, 92));

    unsigned char bhdr[512];
    memcpy(bhdr, hdr, sizeof bhdr);
    gpt_put64(bhdr + 24, total - 1);           /* my LBA */
    gpt_put64(bhdr + 32, 1);                   /* alternate LBA */
    gpt_put64(bhdr + 72, total - GPT_BACKUP_SECTORS);
    gpt_put32(bhdr + 16, 0);
    gpt_put32(bhdr + 16, rx_crc32(0, bhdr, 92));

    unsigned char mbr[512];
    memset(mbr, 0, sizeof mbr);
    mbr[446 + 4] = 0xEE; /* protective */
    uint64_t pmbr_secs = total - 1;
    if (pmbr_secs > 0xFFFFFFFFull)
        pmbr_secs = 0xFFFFFFFFull;
    gpt_put32(mbr + 446 + 8, 1);
    gpt_put32(mbr + 446 + 12, (uint32_t)pmbr_secs);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    /* Backup first, primary second, protective MBR last. */
    if (write_at(fd, (total - GPT_BACKUP_SECTORS) * 512, entries,
                 sizeof entries) < 0)
        return -1;
    if (write_at(fd, (total - 1) * 512, bhdr, 512) < 0)
        return -1;
    if (write_at(fd, GPT_ENTRIES_LBA * 512, entries,
                 sizeof entries) < 0)
        return -1;
    if (write_at(fd, 512, hdr, 512) < 0)
        return -1;
    if (write_at(fd, 0, mbr, 512) < 0)
        return -1;
    return 0;
}
