// gpt_harness.c — host harness for kernel/user/gptwrite.c.
//
//   gpt_harness write <total> <esp_lba> <esp_secs> <root_lba> <root_secs> <out>
//       zero-fill <out> to total*512, run gpt_write(), exit 0 on
//       success, 1 when gpt_write() rejects the layout.
//   gpt_harness clamp <total> <root_lba> <root_secs>
//       print gpt_fit_root() as decimal, exit 0.
//
// The writer is compiled in directly (same #include pattern as
// livemenu.c), so the gate tests the exact code the installer ships.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../kernel/user/gptwrite.c"

static int write_cmd(int argc, char **argv)
{
    if (argc != 8)
        return 2;
    unsigned long long total = strtoull(argv[2], NULL, 10);
    unsigned int esp_lba = (unsigned int)strtoul(argv[3], NULL, 10);
    unsigned long long esp_secs = strtoull(argv[4], NULL, 10);
    unsigned int root_lba = (unsigned int)strtoul(argv[5], NULL, 10);
    unsigned long long root_secs = strtoull(argv[6], NULL, 10);
    int fd = open(argv[7], O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return 2;
    // A too-large total fails ftruncate (EFBIG) — ignore it and let
    // gpt_write() itself reject the layout; its -1 is the verdict.
    int tr = ftruncate(fd, (off_t)(total * 512));
    (void)tr;
    int rc = gpt_write(fd, total, esp_lba, esp_secs, root_lba, root_secs);
    close(fd);
    return rc == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "write") == 0)
        return write_cmd(argc, argv);
    if (argc == 5 && strcmp(argv[1], "clamp") == 0) {
        unsigned long long total = strtoull(argv[2], NULL, 10);
        unsigned int root_lba = (unsigned int)strtoul(argv[3], NULL, 10);
        unsigned long long root_secs = strtoull(argv[4], NULL, 10);
        printf("%llu\n", (unsigned long long)gpt_fit_root(total, root_lba, root_secs));
        return 0;
    }
    fprintf(stderr,
            "usage: %s write <total> <esp_lba> <esp_secs> <root_lba> "
            "<root_secs> <out>\n"
            "       %s clamp <total> <root_lba> <root_secs>\n",
            argv[0], argv[0]);
    return 2;
}
